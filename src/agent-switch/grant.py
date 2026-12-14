"""Grant links: an agent posts a link in the chat, the admin opens it and approves on the page.

GET /grant?g=pve-01:root,k3s:schreiben&dauer=30m&grund=...&von=...  shows the request and never switches.
POST /grant (button "Freigeben") switches, only with a valid token of this page, for the same user, within
TOKEN_TTL, once, and only by the same process (the key is new at every start). Agents get no token and no API: the page sits behind authentik like the rest of agent-switch.

Allowed: switched toolsets with lesen/schreiben (ssh only lesen), devices with lesen/root, durations from
toolsets.yaml (root at most root_max_minutes). Anything else is refused with the reason, nothing is switched.
"""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

TOKEN_TTL = 15 * 60  # seconds between opening the page and pressing the button
MAX_ITEMS = 12
MAX_REASON = 300
MAX_FROM = 80

## level words in the link (German as in the UI, English as in the code) -> (kind, mode)
LEVELS = {
    "lesen": "read", "read": "read",
    "schreiben": "write", "write": "write",
    "root": "root",
}
_DURATION = re.compile(r"^(\d{1,4})\s*(m|min|h|std)?$")
_ITEM = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def parse_duration(value):
    """'30m', '30min', '2h', '120' -> minutes; None if not readable."""
    m = _DURATION.match((value or "").strip().lower())
    if not m:
        return None
    n = int(m.group(1))
    return n * 60 if m.group(2) in ("h", "std") else n


@dataclass
class Item:
    kind: str       # toolset | device
    name: str
    mode: str       # read | write | root

    @property
    def key(self):
        return f"{self.name}:{self.mode}"


@dataclass
class Request:
    items: list = field(default_factory=list)
    minutes: int = 0
    reason: str = ""
    von: str = ""
    errors: list = field(default_factory=list)

    @property
    def needs_duration(self):
        return any(i.mode in ("write", "root") for i in self.items)

    def canonical(self):
        """Stable text the token signs: exactly what the page showed."""
        return json.dumps({"g": [i.key for i in self.items], "m": self.minutes, "r": self.reason, "v": self.von},
                          ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def query(self):
        """Fields of the confirm form (re-parsed and re-checked on POST)."""
        return {"g": ",".join(i.key for i in self.items), "dauer": str(self.minutes), "grund": self.reason,
                "von": self.von}


def parse(params, cfg, devices):
    """params: mapping with getlist() (Starlette QueryParams/FormData) or plain dict of str/list."""
    def getlist(key):
        if hasattr(params, "getlist"):
            return list(params.getlist(key))
        v = params.get(key)
        return [] if v is None else (list(v) if isinstance(v, (list, tuple)) else [v])

    def get(key):
        values = getlist(key)
        return values[0] if values else ""

    req = Request()
    switched = list(cfg.get("switched") or [])
    device_names = [d["name"] for d in devices]
    defaults = cfg.get("defaults") or {}
    durations = [int(m) for m in defaults.get("durations", [30, 120, 480, 720])]
    root_max = int(defaults.get("root_max_minutes", 480))

    ## items: g=name:level (comma separated or repeated); short form device=pve-01&level=root / toolset=k3s&level=...
    raw = []
    for value in getlist("g"):
        raw += [p for p in value.split(",") if p.strip()]
    level = get("level") or get("stufe")
    for key in ("device", "toolset", "geraet"):
        for name in getlist(key):
            raw.append(f"{name}:{level}")
    if not raw:
        req.errors.append("Keine Freigabe angegeben (g=name:stufe, z. B. g=pve-01:root oder g=k3s:schreiben).")
    if len(raw) > MAX_ITEMS:
        req.errors.append(f"Zu viele Einträge ({len(raw)}, höchstens {MAX_ITEMS}).")
        raw = raw[:MAX_ITEMS]

    seen = set()
    for part in raw:
        name, _, lvl = part.strip().lower().partition(":")
        name, lvl = name.strip(), lvl.strip()
        if not _ITEM.match(name):
            req.errors.append(f"Ungültiger Name „{part.strip()[:40]}“.")
            continue
        mode = LEVELS.get(lvl)
        if mode is None:
            req.errors.append(f"{name}: unbekannte Stufe „{lvl[:20]}“ (erlaubt: lesen, schreiben, root).")
            continue
        if name in seen:
            req.errors.append(f"{name} steht mehrfach in der Anfrage.")
            continue
        seen.add(name)
        if name in switched:
            if mode == "root":
                req.errors.append(f"{name} ist ein Toolset: Stufe lesen oder schreiben, root gibt es nur für Geräte.")
                continue
            if name == "ssh" and mode == "write":
                req.errors.append("ssh: nur lesen; root wird je Gerät freigegeben (z. B. g=pve-01:root).")
                continue
            req.items.append(Item("toolset", name, mode))
        elif name in device_names:
            if mode == "write":
                req.errors.append(f"{name} ist ein Gerät: Stufe lesen oder root.")
                continue
            req.items.append(Item("device", name, mode))
        else:
            req.errors.append(f"{name} ist weder ein schaltbares Toolset noch ein Gerät.")

    ## duration: only the existing steps; root at most root_max
    dauer = get("dauer") or get("duration")
    if req.needs_duration:
        minutes = parse_duration(dauer) if dauer else int(defaults.get("default_duration", 120))
        if minutes is None or minutes not in durations:
            req.errors.append(f"Dauer „{dauer[:20]}“ gibt es nicht (erlaubt: "
                              + ", ".join(_label(m) for m in durations) + ").")
        else:
            req.minutes = minutes
            if minutes > root_max and any(i.mode == "root" for i in req.items):
                req.errors.append(f"root höchstens {_label(root_max)} je Gerät, angefragt {_label(minutes)}.")

    reason = " ".join((get("grund") or get("reason")).split())
    if not reason:
        req.errors.append("Grund fehlt (grund=…): was soll mit der Freigabe passieren?")
    elif len(reason) > MAX_REASON:
        req.errors.append(f"Grund zu lang ({len(reason)} Zeichen, höchstens {MAX_REASON}).")
    req.reason = reason[:MAX_REASON]
    req.von = " ".join(get("von").split())[:MAX_FROM]
    return req


def _label(m):
    return f"{m} min" if m < 60 else f"{m // 60} h"


class Tokens:
    """HMAC tokens for the confirm button: bound to user, request text and time; each one works once."""

    def __init__(self, key: bytes):
        self.key = key
        self.used = {}
        self.lock = threading.Lock()

    def _mac(self, user, canonical, issued):
        msg = f"{user}\n{issued}\n{canonical}".encode()
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def issue(self, user, canonical, now=None):
        issued = int(now or time.time())
        return f"{issued}.{self._mac(user, canonical, issued)}"

    def check(self, user, canonical, token, now=None):
        """Returns None if fine (and burns the token), else the reason."""
        now = int(now or time.time())
        issued, _, mac = (token or "").partition(".")
        # only the canonical form: "01000.<mac>" would pass the HMAC as 1000 but slip past the reuse check
        if not issued.isdigit() or not mac or issued != str(int(issued)):
            return "Token fehlt"
        if not hmac.compare_digest(mac, self._mac(user, canonical, int(issued))):
            return "Token passt nicht zur Anfrage"
        if not 0 <= now - int(issued) <= TOKEN_TTL:
            return "Seite ist älter als 15 Minuten, Link bitte neu öffnen"
        with self.lock:
            for t, at in list(self.used.items()):
                if now - at > TOKEN_TTL:
                    del self.used[t]
            key = f"{int(issued)}.{mac}"
            if key in self.used:
                return "diese Freigabe wurde schon bestätigt"
            self.used[key] = now
        return None


def process_key():
    """New random key at every start (review finding): the reuse list lives in memory, so tokens issued
    before a restart must die with it; an open page then says "Token passt nicht" and the link is opened again."""
    return secrets.token_bytes(32)
