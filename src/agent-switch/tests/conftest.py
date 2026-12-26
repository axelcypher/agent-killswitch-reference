"""Fixtures for the tests that need a clock, the gateway or Vault: `box` is one agent-switch on its own files.

It starts with a copy of the config of this repo (gateway, toolsets.yaml, devices.json), so a test may break it.
"""
import importlib
import json
import shutil
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

SERVICE = Path(__file__).resolve().parents[1]
REPO_CONFIG = SERVICE.parents[1] / "config"
sys.path.insert(0, str(SERVICE))

CATALOG = [  # target, tool, description, readOnlyHint, destructiveHint
    ("proxmox", "get_nodes", "", None, None),
    ("proxmox", "start_vm", "", None, None),
    ("proxmox", "execute_vm_command", "", None, None),
    ("k3s", "pods_list", "", True, None),
    ("k3s", "resources_delete", "", False, True),
    ("hashicorp-vault", "list_secrets", "", None, None),
    ("ssh", "exec", "", True, None),
    ("ssh", "exec_root", "", False, True),
]


class Clock:
    """The wall clock of the code under test: tests move it, nothing waits."""

    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now

    def move(self, **delta):
        self.now += timedelta(**delta)


def load(name):
    """Fresh import, so the module reads the variables of this test."""
    for module in ("app", "core", "grant", "worker"):
        sys.modules.pop(module, None)
    return importlib.import_module(name)


def gateway_allows(rules, target, name, method, at):
    """Decision of agentgateway for one request: allow rules only, one match is enough.

    The rules use so little of CEL that Python evaluates them after replacing the operators.
    """
    scope = {"mcp": SimpleNamespace(methodName=method, tool=SimpleNamespace(target=target, name=name)),
             "request": SimpleNamespace(startTime=at.isoformat()), "timestamp": datetime.fromisoformat}
    texts = [r["allow"].replace("&&", " and ").replace("||", " or ").replace("!(", "not (") for r in rules]
    return any(eval(text, {"__builtins__": {}}, scope) for text in texts)


@pytest.fixture()
def switch_env(tmp_path):
    """Files and variables of one agent-switch; the same dict starts it again."""
    for file in ("agentgateway.yaml", "agent-switch/toolsets.yaml", "agent-switch/devices.json"):
        shutil.copy(REPO_CONFIG / file, tmp_path)
    (tmp_path / "ssh-mcp.pub").write_text("ssh-ed25519 AAAATESTKEY ssh-mcp\n")
    (tmp_path / "reader-kubeconfig").write_text("kind: Config\nusers: [{name: mcp-reader}]\n")
    files = {"AS_BASE_CONFIG": "agentgateway.yaml", "AS_TOOLSETS": "toolsets.yaml", "AS_DEVICES": "devices.json",
             "AS_OUT": "generated/agentgateway.yaml", "AS_GRANTS": "grants/grants.json",
             "AS_ROOT_CERT": "grants/ssh/root-cert.pub", "AS_SSH_PUB": "ssh-mcp.pub", "AS_SSH_PINS": "known_hosts.json",
             "AS_KUBECONFIG": "k3s/kubeconfig", "AS_READ_KUBECONFIG": "reader-kubeconfig",
             "AS_DB": "data/agent-switch.db", "AS_K3S_CA_FILE": "missing-ca"}
    return {**{key: str(tmp_path / name) for key, name in files.items()},
            "AS_USERS": "alice,carol", "AS_TRUSTED_PROXY": "192.0.2.1", "AS_DEV_USER": "",
            "AS_PUBLIC_URL": "https://switch.example.test", "AS_BACKGROUND_URL": "",
            "VAULT_ADDR": "http://127.0.0.1:9", "AS_CATALOG_URL": "http://127.0.0.1:9/mcp"}


@pytest.fixture()
def box(switch_env, tmp_path, monkeypatch):
    """.switch is the state, .restart() a new process on the same files, .may(tool) what the gateway decides,
    .modes() what ssh-mcp is told, .load(module) a fresh import."""
    for key, value in switch_env.items():
        monkeypatch.setenv(key, value)
    box = SimpleNamespace(clock=Clock(datetime(2026, 5, 4, 12, 0, tzinfo=timezone.utc)), dir=tmp_path)

    def start():
        box.core = load("core")
        monkeypatch.setattr(box.core, "utcnow", box.clock)
        box.switch = box.core.Switch(box.core.Store())

    def may(tool, method="tools/call", render=True):
        """From the file the gateway reads; render=False: as it was left when agent-switch stopped."""
        if render:
            box.core.render_files(box.switch)
        config = yaml.safe_load(Path(box.core.OUT_CONFIG).read_text(encoding="utf-8"))
        target, name = box.core.split_tool(tool, box.core.target_names(config))
        rules = box.core.mcp_route(config)["policies"]["mcpAuthorization"]["rules"]
        return gateway_allows(rules, target, name, method, box.clock.now)

    def modes():
        """grants.json as it is written now: {name: mode} of toolsets and devices."""
        box.core.render_files(box.switch)
        grants = json.loads(Path(box.core.GRANTS_FILE).read_text(encoding="utf-8"))
        return {name: entry["mode"] for kind in grants.values() for name, entry in kind.items()}

    box.restart, box.may, box.modes, box.load = start, may, modes, load
    start()
    box.switch.update_catalog(CATALOG)
    return box


@pytest.fixture()
def vault():
    """Vault on 127.0.0.1: AppRole login and the write paths in .engines (path -> function(body) -> data)."""
    fake = SimpleNamespace(engines={}, logins=[], tokens=set())

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            path, status, answer = self.path.removeprefix("/v1/"), 403, {"errors": ["permission denied"]}
            if path == "auth/approle/login":
                fake.logins.append((body["role_id"], body["secret_id"]))
                fake.tokens = {f"token-{len(fake.logins)}"}
                status, answer = 200, {"auth": {"client_token": min(fake.tokens), "lease_duration": 3600}}
            elif self.headers.get("X-Vault-Token") in fake.tokens and path in fake.engines:
                status, answer = 200, {"data": fake.engines[path](body)}
            raw = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_PUT = do_POST

        def log_message(self, *args):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=http.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()

    def close():
        if thread.is_alive():
            http.shutdown()
            http.server_close()
            thread.join()

    fake.url, fake.close = f"http://127.0.0.1:{http.server_port}", close
    yield fake
    close()
