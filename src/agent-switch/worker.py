"""agent-switch background loop: expiry, gateway config, root certificates, k3s token, tool catalog."""
import asyncio
import json
import logging
import math
import os
import threading
import time
from datetime import timedelta
from pathlib import Path

import hvac
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

import core
from core import iso, parse, utcnow

log = logging.getLogger("agent-switch")

VAULT_ADDR = os.environ.get("VAULT_ADDR", "")
SSH_MOUNT = os.environ.get("AS_SSH_MOUNT", "ssh-agents")
K8S_MOUNT = os.environ.get("AS_K8S_MOUNT", "k8s-agents")
K3S_SERVER = os.environ.get("AS_K3S_SERVER", "https://k3s.example.lan:6443")
K3S_CA_FILE = Path(os.environ.get("AS_K3S_CA_FILE", "/run/secrets/agent_switch_k3s_ca"))
CATALOG_URL = os.environ.get("AS_CATALOG_URL", "http://mcp-gateway:3001/mcp")
TICK = int(os.environ.get("AS_TICK_SECONDS", "15"))
CATALOG_EVERY = int(os.environ.get("AS_CATALOG_SECONDS", "600"))
ROOT_SLICE = 900  # seconds per root certificate (Vault role agent-root: max 15 min)


def secret(name, default=""):
    path = os.environ.get(name + "_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").rstrip("\r\n")
    return os.environ.get(name, default)


class Vault:
    def __init__(self):
        self._client = None
        self._expires = 0.0

    def client(self):
        if self._client is None or time.monotonic() > self._expires - 60:
            client = hvac.Client(url=VAULT_ADDR)
            auth = client.auth.approle.login(role_id=secret("AS_ROLE_ID"), secret_id=secret("AS_SECRET_ID"))["auth"]
            ttl = auth["lease_duration"]
            self._client, self._expires = client, (time.monotonic() + ttl if ttl else math.inf)
        return self._client

    def write(self, path, **data):
        try:
            return self.client().write(path, **data)
        except hvac.exceptions.Forbidden:
            self._client = None
            return self.client().write(path, **data)


def kubeconfig(token=None):
    ca = K3S_CA_FILE.read_text(encoding="utf-8").strip() if K3S_CA_FILE.exists() else ""
    user = {"token": token} if token else {}
    return json.dumps({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "k3s", "cluster": {"server": K3S_SERVER, "certificate-authority-data": ca}}],
        "users": [{"name": "mcp-editor", "user": user}],
        "contexts": [{"name": "k3s", "context": {"cluster": "k3s", "user": "mcp-editor"}}],
        "current-context": "k3s",
    }, indent=2)


def reader_kubeconfig():
    """Read access (kube-system/mcp-reader, rendered by vaultagent); without that file no credentials at all."""
    if core.READ_KUBECONFIG_FILE.exists():
        return core.READ_KUBECONFIG_FILE.read_text(encoding="utf-8")
    return kubeconfig(None)


def holds_write_token(path):
    """True if the kubeconfig at path is the mcp-editor one with a token (written by k3s_token)."""
    try:
        users = json.loads(Path(path).read_text(encoding="utf-8")).get("users") or []
    except (OSError, ValueError, AttributeError):
        return False
    return any(u.get("name") == "mcp-editor" and (u.get("user") or {}).get("token") for u in users)


async def fetch_catalog(url):
    tools = []
    async with streamablehttp_client(url, timeout=30) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            cursor = None
            while True:
                result = await session.list_tools(cursor=cursor)
                tools.extend(result.tools)
                cursor = result.nextCursor
                if not cursor:
                    break
    return tools


class Worker:
    def __init__(self, switch):
        self.switch = switch
        self.store = switch.store
        self.vault = Vault()
        self.wake = threading.Event()
        self.catalog_due = 0.0
        self.last_error = {}

    # --- steps ---
    def refresh_catalog(self):
        targets = core.target_names(core.load_base())
        tools = asyncio.run(fetch_catalog(CATALOG_URL))
        rows = []
        for tool in tools:
            target, name = core.split_tool(tool.name, targets)
            if target is None:
                continue
            ann = tool.annotations
            rows.append((target, name, (tool.description or "").strip(),
                         getattr(ann, "readOnlyHint", None) if ann else None,
                         getattr(ann, "destructiveHint", None) if ann else None))
        new = self.switch.update_catalog(rows)
        log.info("catalog: %d tools, %d new", len(rows), len(new))

    def root_certificate(self):
        roots = self.switch.root_devices()
        state = json.loads(self.store.meta("root_cert") or "{}")
        if not roots:
            if state or (core.ROOT_CERT_FILE.exists() and core.ROOT_CERT_FILE.read_text().strip()):
                core.write_atomic(core.ROOT_CERT_FILE, "")
                self.store.set_meta("root_cert", "")
                self.store.event("agent-switch", "root-Zertifikat entfernt", "", "")
            return
        pub = core.SSH_PUB_FILE.read_text(encoding="utf-8").strip()
        principals = sorted(f"root@{d}" for d in roots)
        now = utcnow()
        valid_before = parse(state.get("valid_before"))
        fresh = (state.get("principals") == principals and state.get("pub") == pub[-24:]
                 and valid_before and valid_before - now > timedelta(minutes=5))
        if fresh:
            return
        earliest = min(roots.values())
        ttl = max(60, min(ROOT_SLICE, int((earliest - now).total_seconds())))
        resp = self.vault.write(f"{SSH_MOUNT}/sign/agent-root", public_key=pub, cert_type="user",
                                valid_principals=",".join(principals), ttl=f"{ttl}s")
        core.write_atomic(core.ROOT_CERT_FILE, resp["data"]["signed_key"].strip() + "\n", mode=0o644)
        until = now + timedelta(seconds=ttl)
        self.store.set_meta("root_cert", json.dumps({"principals": principals, "valid_before": iso(until),
                                                     "pub": pub[-24:]}))
        if state.get("principals") != principals:
            self.store.event("agent-switch", "root-Zertifikat", ", ".join(principals), f"bis {iso(until)}")

    def k3s_token(self):
        """kubeconfig of kubernetes-mcp: read access, or a short-lived mcp-editor token while k3s is on write.

        The gateway keeps one upstream per MCP session, so the backend stays the same and only its credentials
        change. kubernetes-mcp-server watches the file (rewritten in place) and reloads it for every session.
        """
        state = json.loads(self.store.meta("k3s_token") or "{}")
        if not self.switch.k3s_write():
            core.write_in_place(core.KUBECONFIG_FILE, reader_kubeconfig())
            if state:
                self.store.set_meta("k3s_token", "")
                self.store.event("agent-switch", "k3s-Token entfernt", "kube-system/mcp-editor", "")
            return
        until = self.switch.toolset("k3s").until
        now = utcnow()
        expires = parse(state.get("expires"))
        if expires and expires >= until - timedelta(seconds=60) and holds_write_token(core.KUBECONFIG_FILE):
            return
        if not core.KUBECONFIG_FILE.exists():
            core.write_in_place(core.KUBECONFIG_FILE, reader_kubeconfig())  # kubernetes-mcp can start meanwhile
        ttl = max(600, int((until - now).total_seconds()))
        resp = self.vault.write(f"{K8S_MOUNT}/creds/mcp-edit", kubernetes_namespace="kube-system", ttl=f"{ttl}s")
        core.write_in_place(core.KUBECONFIG_FILE, kubeconfig(resp["data"]["service_account_token"]))
        expires = now + timedelta(seconds=ttl)
        self.store.set_meta("k3s_token", json.dumps({"expires": iso(expires)}))
        self.store.event("agent-switch", "k3s-Token ausgestellt", "kube-system/mcp-editor", f"bis {iso(expires)}")

    # --- loop ---
    def step(self, name, fn):
        try:
            fn()
            if self.last_error.pop(name, None):
                log.info("%s works again", name)
        except Exception as e:  # keep the loop alive; the UI shows the last error
            msg = f"{type(e).__name__}: {e}"
            if self.last_error.get(name) != msg:
                log.error("%s failed: %s", name, msg)
            self.last_error[name] = msg

    def tick(self):
        self.step("expire", self.switch.expire)
        # credentials first, so the gateway never allows k3s write tools before the token is in place
        self.step("k3s", self.k3s_token)
        self.step("root", self.root_certificate)
        self.step("gateway", lambda: core.render_files(self.switch))
        self.step("backup", self.store.snapshot_file)
        if time.monotonic() >= self.catalog_due:
            self.step("catalog", self.refresh_catalog)
            self.catalog_due = time.monotonic() + (CATALOG_EVERY if "catalog" not in self.last_error else 30)

    def run(self):
        while True:
            self.tick()
            self.wake.wait(TICK)
            self.wake.clear()

    def poke(self, catalog=False):
        if catalog:
            self.catalog_due = 0.0
        self.wake.set()

    def start(self):
        threading.Thread(target=self.run, name="worker", daemon=True).start()
