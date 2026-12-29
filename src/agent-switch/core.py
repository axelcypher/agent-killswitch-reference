"""agent-switch core: state, tool classes, gateway rules and the files the other services read.

Nothing here talks HTTP to a browser; app.py is the web part, worker.py the background loop.
"""
import copy
import json
import logging
import os
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

log = logging.getLogger("agent-switch")

MODES = ("off", "read", "write")
DEVICE_MODES = ("off", "read", "root")
OVERRIDES = ("gesperrt", "bei-schreiben", "immer")
CLASSES = ("lesen", "schreiben", "ausfuehren", "immer", "root")


def env_path(name, default):
    return Path(os.environ.get(name, default))


BASE_CONFIG = env_path("AS_BASE_CONFIG", "/config/agentgateway.yaml")
TOOLSETS_FILE = env_path("AS_TOOLSETS", "/config/agent-switch/toolsets.yaml")
DEVICES_FILE = env_path("AS_DEVICES", "/config/agent-switch/devices.json")
OUT_CONFIG = env_path("AS_OUT", "/generated/agentgateway.yaml")
GRANTS_FILE = env_path("AS_GRANTS", "/grants/grants.json")
ROOT_CERT_FILE = env_path("AS_ROOT_CERT", "/grants/ssh/root-cert.pub")
SSH_PUB_FILE = env_path("AS_SSH_PUB", "/ssh-mcp/ssh-mcp.pub")
SSH_PINS_FILE = env_path("AS_SSH_PINS", "/ssh-mcp/known_hosts.json")
## kubeconfig of kubernetes-mcp (agent-switch writes it) and the read-only one vaultagent renders
KUBECONFIG_FILE = env_path("AS_KUBECONFIG", "/k3s/kubeconfig")
READ_KUBECONFIG_FILE = env_path("AS_READ_KUBECONFIG", "/run/secrets/kubeconfig")
DB_FILE = env_path("AS_DB", "/data/agent-switch.db")
CATALOG_PORT = int(os.environ.get("AS_CATALOG_PORT", "3001"))
GATEWAY_ROUTE = os.environ.get("AS_GATEWAY_ROUTE", "mcp")


def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def parse(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


### ----------------------------------------------- ###
### config files from the repo                      ###
### ----------------------------------------------- ###
def load_toolsets():
    return yaml.safe_load(TOOLSETS_FILE.read_text(encoding="utf-8"))


def load_devices():
    return json.loads(DEVICES_FILE.read_text(encoding="utf-8"))["devices"]


def load_base():
    return yaml.safe_load(BASE_CONFIG.read_text(encoding="utf-8"))


def mcp_route(config, name=GATEWAY_ROUTE):
    for bind in config.get("binds", []):
        for listener in bind.get("listeners", []):
            for route in listener.get("routes", []):
                if route.get("name") == name:
                    return route
    raise ValueError(f"route {name!r} not found in the gateway config")


def route_targets(route):
    for backend in route.get("backends", []):
        if "mcp" in backend:
            return backend["mcp"]["targets"]
    raise ValueError("route has no mcp backend")


def target_names(config):
    return [t["name"] for t in route_targets(mcp_route(config))]


def split_tool(full, targets):
    """('target', 'tool') for a prefixed tool name; the longest matching target wins (immich vs immich-extra)."""
    best = None
    for t in targets:
        if full.startswith(t + "_") and (best is None or len(t) > len(best)):
            best = t
    if best is None:
        return None, full
    return best, full[len(best) + 1:]


def classify(cfg, target, name, read_only_hint):
    """(class, source) of a tool: entry in toolsets.yaml, MCP annotation, name pattern, else schreiben."""
    fixed = ((cfg.get("classes") or {}).get(target) or {}).get(name)
    if fixed:
        return fixed, "festgelegt"
    if read_only_hint is True:
        return "lesen", "Annotation"
    if read_only_hint is False:
        return "schreiben", "Annotation"
    for pattern in cfg.get("read_patterns") or []:
        if re.search(pattern, name):
            return "lesen", "Name"
    return "schreiben", "Standard"


### ----------------------------------------------- ###
### state (SQLite)                                  ###
### ----------------------------------------------- ###
SCHEMA = """
CREATE TABLE IF NOT EXISTS toolsets (target TEXT PRIMARY KEY, mode TEXT NOT NULL, until TEXT,
    set_by TEXT, set_at TEXT);
CREATE TABLE IF NOT EXISTS devices (name TEXT PRIMARY KEY, mode TEXT NOT NULL, until TEXT,
    set_by TEXT, set_at TEXT);
CREATE TABLE IF NOT EXISTS overrides (target TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
    set_by TEXT, set_at TEXT, PRIMARY KEY (target, name));
CREATE TABLE IF NOT EXISTS catalog (target TEXT NOT NULL, name TEXT NOT NULL, description TEXT,
    read_only_hint INTEGER, destructive_hint INTEGER, first_seen TEXT, last_seen TEXT,
    PRIMARY KEY (target, name));
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, user TEXT,
    action TEXT NOT NULL, subject TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
-- up to 0.2.1 every device was left on read when its root grant ended; without a row its default counts
DELETE FROM devices WHERE set_by='agent-switch';
"""


class Store:
    def __init__(self, path=None):
        self.path = Path(path or DB_FILE)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def q(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def x(self, sql, *args):
        with self.lock:
            self.db.execute(sql, args)

    # --- daily snapshot (the restic host backup of /data copies these, never the open database) ---
    def snapshot_file(self, keep=7):
        """Consistent copy to <data>/backups/agent-switch-YYYY-MM-DD.db once a day; keeps the newest `keep`."""
        folder = self.path.parent / "backups"
        target = folder / f"agent-switch-{utcnow():%Y-%m-%d}.db"
        if target.exists():
            return None
        folder.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".tmp")
        dst = sqlite3.connect(tmp)
        try:
            with self.lock:
                self.db.backup(dst)
        finally:
            dst.close()
        os.replace(tmp, target)
        for old in sorted(folder.glob("agent-switch-*.db"))[:-keep]:
            old.unlink()
        return target

    # --- events ---
    def event(self, user, action, subject="", detail=""):
        at = iso(utcnow())
        self.x("INSERT INTO events (at, user, action, subject, detail) VALUES (?,?,?,?,?)",
               at, user, action, subject, detail)
        # level and msg as the central log pipeline reads them; the fields stay beside them (details.*)
        msg = action + (f" {subject}" if subject else "") + (f": {detail}" if detail else "") + f" ({user})"
        print(json.dumps({"level": "info", "msg": msg, "audit": action, "user": user, "subject": subject,
                          "detail": detail}, ensure_ascii=False), flush=True)

    def events(self, limit=200):
        return self.q("SELECT * FROM events ORDER BY id DESC LIMIT ?", limit)

    # --- meta ---
    def meta(self, key, default=None):
        rows = self.q("SELECT value FROM meta WHERE key=?", key)
        return rows[0]["value"] if rows else default

    def set_meta(self, key, value):
        self.x("INSERT INTO meta (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               key, value)


@dataclass
class Grant:
    mode: str
    until: datetime | None = None
    set_by: str | None = None
    set_at: datetime | None = None


class Switch:
    """The killswitch state and every decision derived from it."""

    def __init__(self, store):
        self.store = store

    # --- config ---
    def cfg(self):
        return load_toolsets()

    def switched(self, cfg=None):
        return list((cfg or self.cfg()).get("switched") or [])

    def default_mode(self, cfg=None):
        return (cfg or self.cfg()).get("defaults", {}).get("mode", "read")

    # --- toolsets ---
    def toolset(self, target, cfg=None):
        cfg = cfg or self.cfg()
        rows = self.store.q("SELECT * FROM toolsets WHERE target=?", target)
        if not rows:
            return Grant(self.default_mode(cfg))
        r = rows[0]
        return Grant(r["mode"], parse(r["until"]), r["set_by"], parse(r["set_at"]))

    def set_toolset(self, target, mode, minutes, user):
        cfg = self.cfg()
        if target not in self.switched(cfg):
            raise ValueError(f"{target} is not switchable")
        if mode not in MODES or (target == "ssh" and mode == "write"):
            raise ValueError(f"invalid mode {mode}")
        until = None
        if mode == "write":
            minutes = int(minutes or cfg["defaults"].get("default_duration", 120))
            if minutes not in cfg["defaults"].get("durations", [30, 120, 480, 720]):
                raise ValueError(f"invalid duration {minutes}")
            until = utcnow() + timedelta(minutes=minutes)
        self.store.x("INSERT INTO toolsets (target, mode, until, set_by, set_at) VALUES (?,?,?,?,?) "
                     "ON CONFLICT(target) DO UPDATE SET mode=excluded.mode, until=excluded.until, "
                     "set_by=excluded.set_by, set_at=excluded.set_at",
                     target, mode, iso(until), user, iso(utcnow()))
        detail = mode + (f" bis {iso(until)}" if until else "")
        self.store.event(user, "toolset", target, detail)

    # --- devices ---
    def devices(self):
        return load_devices()

    def device(self, name, devices=None):
        devices = devices or self.devices()
        dev = next((d for d in devices if d["name"] == name), None)
        if dev is None:
            raise ValueError(f"unknown device {name}")
        rows = self.store.q("SELECT * FROM devices WHERE name=?", name)
        if not rows:
            return Grant(dev.get("default", "read"))
        r = rows[0]
        return Grant(r["mode"], parse(r["until"]), r["set_by"], parse(r["set_at"]))

    def set_device(self, name, mode, minutes, user):
        cfg = self.cfg()
        self.device(name)
        if mode not in DEVICE_MODES:
            raise ValueError(f"invalid mode {mode}")
        until = None
        if mode == "root":
            minutes = int(minutes or cfg["defaults"].get("default_duration", 120))
            if minutes not in cfg["defaults"].get("durations", [30, 120, 480, 720]):
                raise ValueError(f"invalid duration {minutes}")
            minutes = min(minutes, int(cfg["defaults"].get("root_max_minutes", 480)))
            until = utcnow() + timedelta(minutes=minutes)
        self.store.x("INSERT INTO devices (name, mode, until, set_by, set_at) VALUES (?,?,?,?,?) "
                     "ON CONFLICT(name) DO UPDATE SET mode=excluded.mode, until=excluded.until, "
                     "set_by=excluded.set_by, set_at=excluded.set_at",
                     name, mode, iso(until), user, iso(utcnow()))
        self.store.event(user, "device", name, mode + (f" bis {iso(until)}" if until else ""))

    # --- tools ---
    def overrides(self):
        return {(r["target"], r["name"]): r["value"] for r in self.store.q("SELECT * FROM overrides")}

    def set_override(self, target, name, value, user):
        if value in ("", "standard", None):
            self.store.x("DELETE FROM overrides WHERE target=? AND name=?", target, name)
            value = "standard"
        elif value in OVERRIDES:
            self.store.x("INSERT INTO overrides (target, name, value, set_by, set_at) VALUES (?,?,?,?,?) "
                         "ON CONFLICT(target, name) DO UPDATE SET value=excluded.value, set_by=excluded.set_by, "
                         "set_at=excluded.set_at", target, name, value, user, iso(utcnow()))
        else:
            raise ValueError(f"invalid override {value}")
        self.store.event(user, "tool", f"{target}_{name}", value)

    def catalog(self, target=None):
        if target:
            return self.store.q("SELECT * FROM catalog WHERE target=? ORDER BY name", target)
        return self.store.q("SELECT * FROM catalog ORDER BY target, name")

    def update_catalog(self, tools):
        """tools: list of (target, name, description, read_only_hint, destructive_hint)."""
        now = iso(utcnow())
        known = {(r["target"], r["name"]) for r in self.store.q("SELECT target, name FROM catalog")}
        new = []
        for target, name, desc, ro, destructive in tools:
            if (target, name) not in known:
                new.append(f"{target}_{name}")
            self.store.x("INSERT INTO catalog (target, name, description, read_only_hint, destructive_hint, "
                         "first_seen, last_seen) VALUES (?,?,?,?,?,?,?) ON CONFLICT(target, name) DO UPDATE SET "
                         "description=excluded.description, read_only_hint=excluded.read_only_hint, "
                         "destructive_hint=excluded.destructive_hint, last_seen=excluded.last_seen",
                         target, name, desc, None if ro is None else int(ro),
                         None if destructive is None else int(destructive), now, now)
        self.store.set_meta("catalog_at", now)
        if new and known:
            self.store.event("agent-switch", "neue Tools", ", ".join(new[:20]) + (" …" if len(new) > 20 else ""))
        return new

    def tool_class(self, target, row, cfg):
        ro = row["read_only_hint"]
        return classify(cfg, target, row["name"], None if ro is None else bool(ro))

    # --- expiry ---
    def expire(self):
        """Ends grants whose time ran out; returns True if anything changed."""
        now = utcnow()
        changed = False
        cfg = self.cfg()
        for r in self.store.q("SELECT * FROM toolsets WHERE mode='write'"):
            if parse(r["until"]) and parse(r["until"]) <= now:
                self.store.x("UPDATE toolsets SET mode=?, until=NULL, set_by='agent-switch', set_at=? WHERE target=?",
                             self.default_mode(cfg), iso(now), r["target"])
                self.store.event("agent-switch", "abgelaufen", r["target"], "schreiben beendet")
                changed = True
        for r in self.store.q("SELECT * FROM devices WHERE mode='root'"):
            if parse(r["until"]) and parse(r["until"]) <= now:
                self.store.x("DELETE FROM devices WHERE name=?", r["name"])  # its default counts again
                self.store.event("agent-switch", "abgelaufen", r["name"], "root beendet")
                changed = True
        return changed

    def all_read(self, user):
        now = iso(utcnow())
        cfg = self.cfg()
        for target in self.switched(cfg):
            if self.toolset(target, cfg).mode == "write":
                self.store.x("UPDATE toolsets SET mode='read', until=NULL, set_by=?, set_at=? WHERE target=?",
                             user, now, target)
        self.store.x("DELETE FROM devices WHERE mode='root'")  # their default counts again
        self.store.event(user, "alles auf lesen", "", "")

    # --- derived ---
    def root_devices(self):
        """{device: until} of devices with a running root grant."""
        now = utcnow()
        out = {}
        for d in self.devices():
            g = self.device(d["name"])
            if g.mode == "root" and g.until and g.until > now:
                out[d["name"]] = g.until
        return out

    def snapshot(self):
        """Everything the UI and the status API show."""
        cfg = self.cfg()
        now = utcnow()
        overrides = self.overrides()
        toolsets = []
        for target in self.switched(cfg):
            g = self.toolset(target, cfg)
            if g.mode == "write" and (not g.until or g.until <= now):
                g = Grant(self.default_mode(cfg))
            rows = self.catalog(target)
            counts = {"lesen": 0, "schreiben": 0, "ausfuehren": 0, "immer": 0, "root": 0}
            for row in rows:
                cls, _ = self.tool_class(target, row, cfg)
                counts[cls] = counts.get(cls, 0) + 1
            toolsets.append({"target": target, "mode": g.mode, "until": g.until, "set_by": g.set_by,
                             "tools": len(rows), "counts": counts,
                             "overrides": sum(1 for (t, _n) in overrides if t == target)})
        devices = []
        try:
            pins = json.loads(SSH_PINS_FILE.read_text(encoding="utf-8")) if SSH_PINS_FILE.exists() else {}
        except (OSError, ValueError):
            pins = {}
        for d in self.devices():
            g = self.device(d["name"])
            if g.mode == "root" and (not g.until or g.until <= now):
                g = Grant(d.get("default", "read"))
            devices.append({**d, "mode": g.mode, "until": g.until, "set_by": g.set_by,
                            "pinned": d["name"] in pins})
        return {"now": now, "toolsets": toolsets, "devices": devices,
                "always": cfg.get("always") or [], "readonly": cfg.get("readonly") or [],
                "durations": cfg["defaults"].get("durations", [30, 120, 480, 720]),
                "default_duration": cfg["defaults"].get("default_duration", 120),
                "root_max": cfg["defaults"].get("root_max_minutes", 480),
                "catalog_at": parse(self.store.meta("catalog_at")),
                "root_cert": json.loads(self.store.meta("root_cert") or "null"),
                "k3s_token": json.loads(self.store.meta("k3s_token") or "null")}

    # --- gateway rules ---
    def rules(self):
        """mcpAuthorization rules for the gateway route; allow rules only (OR), anything else is denied."""
        cfg = self.cfg()
        now = utcnow()
        overrides = self.overrides()
        rules = []
        listable = []

        def q(value):
            return json.dumps(value)

        for target in (cfg.get("always") or []) + (cfg.get("readonly") or []):
            rules.append({"allow": f"mcp.tool.target == {q(target)}"})
        for target in self.switched(cfg):
            g = self.toolset(target, cfg)
            if g.mode == "write" and (not g.until or g.until <= now):
                g = Grant(self.default_mode(cfg))
            if g.mode == "off":
                continue
            listable.append(target)
            read_names, blocked, root_names = [], [], []
            for row in self.catalog(target):
                name = row["name"]
                cls, _ = self.tool_class(target, row, cfg)
                ov = overrides.get((target, name))
                if ov == "gesperrt":
                    blocked.append(name)
                    continue
                if ov == "immer" or (cls in ("lesen", "immer") and ov != "bei-schreiben"):
                    read_names.append(name)
                if cls == "root":
                    root_names.append(name)
                    blocked.append(name)
                elif cls == "ausfuehren" and ov not in ("bei-schreiben", "immer"):
                    blocked.append(name)
            # names fixed in toolsets.yaml count even before the catalog knows them
            for name, cls in ((cfg.get("classes") or {}).get(target) or {}).items():
                ov = overrides.get((target, name))
                if ov == "gesperrt":
                    if name not in blocked:
                        blocked.append(name)
                    continue
                if cls in ("lesen", "immer") and ov != "bei-schreiben" and name not in read_names:
                    read_names.append(name)
                if cls == "root" and name not in root_names:
                    root_names.append(name)
                if cls in ("root", "ausfuehren") and ov not in ("bei-schreiben", "immer") and name not in blocked:
                    blocked.append(name)
            if read_names:
                rules.append({"allow": f"mcp.tool.target == {q(target)} && mcp.tool.name in {q(sorted(read_names))}"})
            if g.mode == "write":
                rules.append({"allow": f"mcp.tool.target == {q(target)} && !(mcp.tool.name in {q(sorted(blocked))}) "
                                       f"&& timestamp(request.startTime) < timestamp({q(iso(g.until))})"})
            if target == "ssh" and root_names:
                roots = self.root_devices()
                if roots:
                    last = max(roots.values())
                    rules.append({"allow": f"mcp.tool.target == \"ssh\" && mcp.tool.name in {q(sorted(root_names))} "
                                           f"&& timestamp(request.startTime) < timestamp({q(iso(last))})"})
        if listable:
            # every tool of a target that is not off stays visible, so a grant works without reconnecting
            rules.insert(0, {"allow": f"mcp.methodName == \"tools/list\" && mcp.tool.target in {q(listable)}"})
        return rules

    def k3s_write(self):
        g = self.toolset("k3s")
        return g.mode == "write" and g.until is not None and g.until > utcnow()

    def gateway_config(self):
        """Base config plus the rules and the catalog listener (tools/list only).

        Targets never change: the gateway keeps one upstream per MCP session, so a swapped host would reach only
        new sessions. k3s write works by swapping the credentials of kubernetes-mcp instead (worker.k3s_token).
        """
        base = load_base()
        config = copy.deepcopy(base)
        route = mcp_route(config)
        route.setdefault("policies", {})["mcpAuthorization"] = {"rules": self.rules()}
        catalog_route = {
            "name": "catalog",
            "matches": [{"path": {"exact": "/mcp"}}],
            "policies": {"mcpAuthorization": {"rules": [{"allow": "mcp.methodName == \"tools/list\""}]}},
            "backends": copy.deepcopy(mcp_route(base)["backends"]),
        }
        config["binds"] = [b for b in config["binds"] if b.get("port") != CATALOG_PORT]
        config["binds"].append({"port": CATALOG_PORT, "listeners": [{"routes": [catalog_route]}]})
        return config

    def grants(self):
        cfg = self.cfg()
        now = utcnow()
        toolsets = {}
        for target in self.switched(cfg):
            g = self.toolset(target, cfg)
            if g.mode == "write" and (not g.until or g.until <= now):
                g = Grant(self.default_mode(cfg))
            toolsets[target] = {"mode": g.mode, "until": iso(g.until)}
        devices = {}
        for d in self.devices():
            g = self.device(d["name"])
            if g.mode == "root" and (not g.until or g.until <= now):
                g = Grant(d.get("default", "read"))
            devices[d["name"]] = {"mode": g.mode, "until": iso(g.until)}
        return {"toolsets": toolsets, "devices": devices}


HEADER = """# GENERATED by agent-switch (killswitch) from config/agentgateway.yaml.
# Do not edit: agent-switch rewrites this file on every change of a grant and when the base file changes.
# Rules: mcpAuthorization on the route mcp (allow rules only), listener 3001 = tool catalog (tools/list only).
"""


def write_atomic(path, text, mode=0o640):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    tmp.replace(path)
    return True


def write_in_place(path, text, mode=0o640):
    """Rewrite a file without replacing it (kubernetes-mcp-server watches the file itself)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)
    return True


def render_files(switch):
    """Write the gateway config and grants.json; returns True if the gateway config changed."""
    config = switch.gateway_config()
    text = HEADER + yaml.safe_dump(config, sort_keys=False, width=4096, allow_unicode=True)
    if "$" in HEADER:
        raise AssertionError("no dollar sign in comments of the gateway config")
    changed = write_atomic(OUT_CONFIG, text)
    grants = switch.grants()
    grants_text = json.dumps(grants, indent=2, sort_keys=True)
    write_atomic(GRANTS_FILE, grants_text)
    if changed:
        log.info("gateway config written (%d rules)", len(mcp_route(config)["policies"]["mcpAuthorization"]["rules"]))
    return changed
