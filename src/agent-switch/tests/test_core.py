"""Tests for agent-switch core: run with `pytest` from src/agent-switch (see requirements-dev.txt).

Uses the real toolsets.yaml and devices.json of the repo and a small base gateway config.
"""
import importlib
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parents[1]
REPO_CONFIG = HERE.parents[1] / "config"
sys.path.insert(0, str(HERE))

BASE = {
    "config": {"adminAddr": "0.0.0.0:15000"},
    "binds": [{"port": 3000, "listeners": [{"routes": [
        {"name": "ha-admin-health", "backends": [{"host": "ha-admin-mcp:8000"}]},
        {"name": "mcp", "policies": {"apiKey": {"keys": [{"keyHash": "sha256:${MCP_GATEWAY_API_KEY_SHA256}"}]}},
         "backends": [{"mcp": {"prefixMode": "always", "targets": [
             {"name": "proxmox", "mcp": {"host": "http://proxmox-mcp:8000/mcp"}},
             {"name": "k3s", "mcp": {"host": "http://kubernetes-mcp:8080/mcp"}},
             {"name": "immich", "mcp": {"host": "http://immich-mcp:5000/mcp"}},
             {"name": "immich-extra", "mcp": {"host": "http://immich-extra-mcp:8000/mcp"}},
             {"name": "ssh", "mcp": {"host": "http://ssh-mcp:8000/mcp"}},
         ]}}]},
    ]}]}],
}


@pytest.fixture()
def core(tmp_path, monkeypatch):
    (tmp_path / "base.yaml").write_text(yaml.safe_dump(BASE))
    monkeypatch.setenv("AS_BASE_CONFIG", str(tmp_path / "base.yaml"))
    monkeypatch.setenv("AS_TOOLSETS", str(REPO_CONFIG / "agent-switch" / "toolsets.yaml"))
    monkeypatch.setenv("AS_DEVICES", str(REPO_CONFIG / "agent-switch" / "devices.json"))
    monkeypatch.setenv("AS_OUT", str(tmp_path / "gen" / "agentgateway.yaml"))
    monkeypatch.setenv("AS_GRANTS", str(tmp_path / "grants" / "grants.json"))
    monkeypatch.setenv("AS_DB", str(tmp_path / "data" / "db.sqlite"))
    sys.modules.pop("core", None)
    mod = importlib.import_module("core")
    store = mod.Store()
    sw = mod.Switch(store)
    sw.update_catalog([
        ("proxmox", "get_nodes", "", None, None),
        ("proxmox", "start_vm", "", False, None),
        ("proxmox", "execute_vm_command", "", None, None),
        ("k3s", "pods_list", "", True, None),
        ("k3s", "resources_delete", "", False, True),
        ("ssh", "exec", "", True, None),
        ("ssh", "exec_root", "", False, True),
    ])
    return mod, sw


def rule_for(rules, target):
    return [r["allow"] for r in rules if f'mcp.tool.target == "{target}"' in r["allow"]]


def test_split_tool_prefers_longest_target():
    import core as c
    targets = ["immich", "immich-extra", "unifi"]
    assert c.split_tool("immich-extra_search_assets", targets) == ("immich-extra", "search_assets")
    assert c.split_tool("immich_immich_albums_list", targets) == ("immich", "immich_albums_list")
    assert c.split_tool("unifi_unifi_execute", targets) == ("unifi", "unifi_execute")


def test_classify_order(core):
    mod, sw = core
    cfg = sw.cfg()
    assert mod.classify(cfg, "proxmox", "execute_vm_command", None) == ("ausfuehren", "festgelegt")
    assert mod.classify(cfg, "k3s", "pods_list", True) == ("lesen", "Annotation")
    assert mod.classify(cfg, "proxmox", "get_nodes", None) == ("lesen", "Name")
    assert mod.classify(cfg, "proxmox", "start_vm", None) == ("schreiben", "Standard")
    assert mod.classify(cfg, "unifi", "unifi_execute", True) == ("schreiben", "festgelegt")


def test_default_read_rules(core):
    mod, sw = core
    rules = sw.rules()
    assert rules[0]["allow"].startswith('mcp.methodName == "tools/list"')
    prox = rule_for(rules, "proxmox")
    assert prox == ['mcp.tool.target == "proxmox" && mcp.tool.name in ["get_nodes"]']
    assert 'mcp.tool.target == "immich"' in [r["allow"] for r in rules]
    assert not any("timestamp" in r for r in prox)


def test_write_grant_excludes_execute_and_ends(core):
    mod, sw = core
    sw.set_toolset("proxmox", "write", 30, "admin")
    prox = rule_for(sw.rules(), "proxmox")
    write = [r for r in prox if "timestamp" in r][0]
    assert '!(mcp.tool.name in ["execute_vm_command"])' in write
    sw.set_override("proxmox", "execute_vm_command", "bei-schreiben", "admin")
    write = [r for r in rule_for(sw.rules(), "proxmox") if "timestamp" in r][0]
    assert "!(mcp.tool.name in [])" in write
    # expire: move the end into the past
    sw.store.x("UPDATE toolsets SET until=? WHERE target='proxmox'", mod.iso(mod.utcnow() - timedelta(seconds=1)))
    assert sw.expire() is True
    assert sw.toolset("proxmox").mode == "read"
    assert not any("timestamp" in r for r in rule_for(sw.rules(), "proxmox"))


def test_blocked_tool_is_never_allowed(core):
    mod, sw = core
    sw.set_override("proxmox", "get_nodes", "gesperrt", "admin")
    sw.set_toolset("proxmox", "write", 120, "admin")
    prox = rule_for(sw.rules(), "proxmox")
    assert not any('mcp.tool.name in ["get_nodes"]' in r for r in prox)
    assert any('"get_nodes"' in r and r.split("&&")[1].strip().startswith("!(") for r in prox)


def test_off_removes_target_from_list(core):
    mod, sw = core
    sw.set_toolset("proxmox", "off", None, "admin")
    rules = sw.rules()
    assert rule_for(rules, "proxmox") == []
    assert '"proxmox"' not in rules[0]["allow"]


def k3s_host(mod, cfg):
    return [t for t in mod.route_targets(mod.mcp_route(cfg)) if t["name"] == "k3s"][0]["mcp"]["host"]


def test_k3s_target_never_changes(core):
    # the gateway pins one upstream per MCP session: write swaps the credentials, never the host
    mod, sw = core
    assert k3s_host(mod, sw.gateway_config()) == "http://kubernetes-mcp:8080/mcp"
    sw.set_toolset("k3s", "write", 30, "admin")
    sw.store.set_meta("k3s_token", json.dumps({"expires": mod.iso(mod.utcnow() + timedelta(minutes=30))}))
    cfg = sw.gateway_config()
    assert k3s_host(mod, cfg) == "http://kubernetes-mcp:8080/mcp"
    catalog = [b for b in cfg["binds"] if b["port"] == mod.CATALOG_PORT][0]
    route = catalog["listeners"][0]["routes"][0]
    assert route["policies"]["mcpAuthorization"]["rules"] == [{"allow": 'mcp.methodName == "tools/list"'}]
    assert "apiKey" not in route.get("policies", {})


def test_k3s_credentials_swap_in_place(core, tmp_path, monkeypatch):
    mod, sw = core
    reader = tmp_path / "reader-kubeconfig"
    reader.write_text("apiVersion: v1\nkind: Config\nusers:\n  - name: mcp-operator\n")
    target = tmp_path / "k3s" / "kubeconfig"
    monkeypatch.setattr(mod, "READ_KUBECONFIG_FILE", reader)
    monkeypatch.setattr(mod, "KUBECONFIG_FILE", target)
    sys.modules.pop("worker", None)
    worker = importlib.import_module("worker")
    w = worker.Worker(sw)
    calls = []

    class FakeVault:
        def write(self, path, **data):
            calls.append((path, data))
            return {"data": {"service_account_token": f"tok-{len(calls)}"}}

    w.vault = FakeVault()
    w.k3s_token()  # read: copy of the vaultagent kubeconfig, no token
    assert target.read_text() == reader.read_text() and calls == []
    inode = target.stat().st_ino
    sw.set_toolset("k3s", "write", 30, "admin")
    w.k3s_token()
    assert calls[0][0] == "k8s-agents/creds/mcp-edit" and worker.holds_write_token(target)
    assert '"tok-1"' in target.read_text()
    assert target.stat().st_ino == inode  # rewritten in place: kubernetes-mcp-server watches the file
    w.k3s_token()  # still valid: no new token
    assert len(calls) == 1
    target.write_text(reader.read_text())  # file lost the token (new volume): issue again
    w.k3s_token()
    assert len(calls) == 2 and '"tok-2"' in target.read_text()
    sw.set_toolset("k3s", "read", None, "admin")
    w.k3s_token()
    assert target.read_text() == reader.read_text() and not worker.holds_write_token(target)
    assert sw.store.meta("k3s_token") == ""
    reader.unlink()  # no vaultagent file: no credentials at all
    target.unlink()
    w.k3s_token()
    assert json.loads(target.read_text())["users"][0]["user"] == {}


def test_ssh_root_tools_only_with_root_device(core):
    mod, sw = core
    ssh = rule_for(sw.rules(), "ssh")
    assert not any("exec_root" in r and "timestamp" in r for r in ssh)
    sw.set_device("docker-01", "root", 720, "admin")
    until = sw.device("docker-01").until
    assert until - mod.utcnow() <= timedelta(minutes=480)  # root at most 8 h
    ssh = [r["allow"] for r in sw.rules() if 'mcp.tool.target == \\"ssh\\"' in json.dumps(r) or '"ssh"' in r["allow"]]
    assert any('"exec_root"' in r and "timestamp" in r for r in ssh)
    assert sw.grants()["devices"]["docker-01"]["mode"] == "root"


def test_render_keeps_placeholders_and_has_no_dollar_in_comments(core):
    mod, sw = core
    mod.render_files(sw)
    text = Path(mod.OUT_CONFIG).read_text()
    assert "sha256:${MCP_GATEWAY_API_KEY_SHA256}" in text
    assert not any("$" in line for line in text.splitlines() if line.lstrip().startswith("#"))
    assert mod.render_files(sw) is False  # unchanged: no rewrite, no gateway reload
    grants = json.loads(Path(mod.GRANTS_FILE).read_text())
    assert grants["toolsets"]["hashicorp-vault"]["mode"] == "read"


def test_daily_snapshot_is_consistent_and_rotates(core):
    mod, sw = core
    sw.set_toolset("proxmox", "write", 30, "admin")
    first = sw.store.snapshot_file(keep=2)
    assert first and first.exists()
    assert sw.store.snapshot_file(keep=2) is None  # once a day
    import sqlite3
    row = sqlite3.connect(first).execute("SELECT mode FROM toolsets WHERE target='proxmox'").fetchone()
    assert row[0] == "write"
    folder = first.parent
    for day in ("2026-01-01", "2026-01-02"):
        (folder / f"agent-switch-{day}.db").write_bytes(b"")
    first.unlink()
    sw.store.snapshot_file(keep=2)
    assert len(list(folder.glob("agent-switch-*.db"))) == 2


def test_event_line_has_level_and_readable_message(core, capsys):
    # the central log pipeline takes level and msg from a JSON line (2026-12-02: was level unknown, raw JSON)
    mod, sw = core
    capsys.readouterr()
    sw.store.event("admin", "device", "docker-01", "root bis 2026-12-02T01:44:00Z")
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["level"] == "info"
    assert line["msg"] == "device docker-01: root bis 2026-12-02T01:44:00Z (admin)"
    assert line["audit"] == "device" and line["user"] == "admin"
