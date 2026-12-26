"""Background loop: credentials come and go with the grants, and every failure ends in "no access"."""
import contextlib
import importlib
import threading
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture()
def loop(box, vault, monkeypatch):
    """agent-switch with its worker; .vault signs certificates (.signed) and hands out k3s tokens (.issued)."""
    module = importlib.import_module("worker")
    monkeypatch.setattr(module, "VAULT_ADDR", vault.url)
    monkeypatch.setattr(module, "utcnow", box.clock)
    monkeypatch.setenv("AS_ROLE_ID", "test-role")
    monkeypatch.setenv("AS_SECRET_ID", "test-secret")
    box.signed, box.issued, box.tools = [], [], []

    def sign(body):
        box.signed.append({**body, "end": box.clock.now + timedelta(seconds=int(body["ttl"][:-1]))})
        return {"signed_key": f"certificate {len(box.signed)} for {body['valid_principals']}\n"}

    def token(body):
        box.issued.append(body)
        return {"service_account_token": f"write-token-{len(box.issued)}"}

    async def fetch_catalog(url):
        if isinstance(box.tools, Exception):
            raise box.tools
        return box.tools

    vault.engines = {"ssh-agents/sign/agent-root": sign, "k8s-agents/creds/mcp-edit": token}
    monkeypatch.setattr(module, "fetch_catalog", fetch_catalog)
    box.vault, box.module, box.worker = vault, module, module.Worker(box.switch)
    box.kubeconfig, box.certificate = Path(box.core.KUBECONFIG_FILE), Path(box.core.ROOT_CERT_FILE)
    box.reader = Path(box.core.READ_KUBECONFIG_FILE).read_text()
    return box


def actions(loop):
    return [e["action"] for e in loop.switch.store.events()]


### --- k3s token --- ###
def test_k3s_token_lives_exactly_as_long_as_the_grant(loop):
    loop.worker.tick()
    assert loop.kubeconfig.read_text() == loop.reader and loop.issued == []
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.worker.tick()
    loop.worker.tick()
    assert loop.issued == [{"kubernetes_namespace": "kube-system", "ttl": "1800s"}]
    assert "write-token-1" in loop.kubeconfig.read_text() and loop.may("k3s_resources_delete", render=False)
    loop.clock.move(minutes=30)
    loop.worker.tick()
    assert loop.kubeconfig.read_text() == loop.reader and not loop.may("k3s_resources_delete", render=False)
    assert len(loop.issued) == 1 and "k3s-Token entfernt" in actions(loop)


def test_longer_grant_fetches_a_new_token(loop):
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.worker.tick()
    loop.clock.move(minutes=10)
    loop.switch.set_toolset("k3s", "write", 120, "alice")
    loop.worker.tick()
    assert [t["ttl"] for t in loop.issued] == ["1800s", "7200s"] and "write-token-2" in loop.kubeconfig.read_text()


def test_without_vault_a_grant_gives_no_credentials(loop):
    """The gateway may let the call through, kubernetes-mcp still holds read credentials."""
    loop.worker.tick()
    loop.vault.close()
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.switch.set_device("docker-01", "root", 30, "alice")
    loop.worker.tick()
    assert set(loop.worker.last_error) == {"k3s", "root"}  # shown on the page
    assert loop.kubeconfig.read_text() == loop.reader and not loop.certificate.exists()
    loop.clock.move(minutes=30)  # the end needs no Vault
    loop.worker.tick()
    assert loop.worker.last_error == {} and not loop.may("k3s_resources_delete", render=False)


def test_credentials_are_taken_back_without_vault(loop):
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.switch.set_device("docker-01", "root", 30, "alice")
    loop.worker.tick()
    assert loop.certificate.read_text() and "write-token-1" in loop.kubeconfig.read_text()
    loop.vault.close()
    loop.switch.all_read("alice")
    loop.worker.tick()
    assert loop.worker.last_error == {}
    assert loop.certificate.read_text() == "" and loop.kubeconfig.read_text() == loop.reader


def test_rejected_vault_token_leads_to_one_new_login(loop):
    loop.switch.set_device("docker-01", "root", 30, "alice")
    loop.worker.tick()
    loop.vault.tokens.clear()  # Vault was restarted or the token was revoked
    loop.switch.set_device("pve-01", "root", 30, "alice")
    loop.worker.tick()
    assert loop.vault.logins == [("test-role", "test-secret")] * 2 and len(loop.signed) == 2
    loop.vault.engines.clear()  # refused for good: an error on the page, no endless logins
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.worker.tick()
    assert "k3s" in loop.worker.last_error and len(loop.vault.logins) <= 3


### --- root certificate --- ###
def test_root_certificate_names_only_the_devices_on_root(loop):
    loop.switch.set_device("docker-01", "root", 120, "alice")
    loop.switch.set_device("pve-01", "root", 30, "alice")
    loop.worker.tick()
    request = loop.signed[0]
    assert (request["valid_principals"], request["cert_type"], request["ttl"]) == \
        ("root@docker-01,root@pve-01", "user", "900s")
    assert request["public_key"] == "ssh-ed25519 AAAATESTKEY ssh-mcp"
    loop.switch.set_device("pve-01", "read", None, "alice")
    loop.worker.tick()
    assert loop.signed[-1]["valid_principals"] == "root@docker-01"
    assert loop.certificate.read_text() == "certificate 2 for root@docker-01\n"


def test_root_certificate_is_renewed_but_never_outlives_the_grant(loop):
    loop.switch.set_device("docker-01", "root", 30, "alice")
    end = loop.clock.now + timedelta(minutes=30)
    loop.worker.tick()
    for _ in range(30):
        assert loop.certificate.read_text() and loop.clock.now < loop.signed[-1]["end"] <= end
        loop.clock.move(minutes=1)
        loop.worker.tick()
    assert loop.certificate.read_text() == "" and actions(loop)[0] == "root-Zertifikat entfernt"
    assert actions(loop).count("root-Zertifikat") == 1  # renewals do not fill the protocol


def test_new_key_of_ssh_mcp_gets_its_own_certificate(loop):
    """ssh-mcp makes a new key at every start; a certificate for the old one is worthless."""
    loop.switch.set_device("docker-01", "root", 30, "alice")
    loop.worker.tick()
    (loop.dir / "ssh-mcp.pub").write_text("ssh-ed25519 AAAAOTHERKEY ssh-mcp\n")
    loop.worker.tick()
    assert [r["public_key"].split()[1] for r in loop.signed] == ["AAAATESTKEY", "AAAAOTHERKEY"]


def test_restart_signs_nothing_twice(loop):
    loop.switch.set_device("docker-01", "root", 30, "alice")
    loop.switch.set_toolset("k3s", "write", 30, "alice")
    loop.worker.tick()
    loop.module.Worker(loop.switch).tick()
    assert len(loop.signed) == 1 and len(loop.issued) == 1


### --- the loop --- ###
def test_a_click_takes_effect_before_the_next_round(loop, monkeypatch):
    rounds, stop, tick = threading.Semaphore(0), threading.Event(), loop.worker.tick
    monkeypatch.setattr(loop.module, "TICK", 3600)  # the pause between two rounds

    def counted():
        if stop.is_set():
            raise InterruptedError
        tick()
        rounds.release()

    def run():
        with contextlib.suppress(InterruptedError):
            loop.worker.run()

    monkeypatch.setattr(loop.worker, "tick", counted)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        assert rounds.acquire(timeout=30) and loop.may("proxmox_get_nodes", render=False)
        loop.switch.set_toolset("proxmox", "off", None, "alice")
        loop.worker.poke()
        assert rounds.acquire(timeout=30) and not loop.may("proxmox_get_nodes", render=False)
    finally:
        stop.set()
        loop.worker.poke()
        thread.join(30)


### --- one broken part --- ###
@pytest.mark.parametrize("broken", ["toolsets.yaml", "devices.json", "agentgateway.yaml"])
def test_broken_config_keeps_the_old_rules_and_they_still_end(loop, broken):
    loop.switch.set_toolset("proxmox", "write", 30, "alice")
    loop.worker.tick()
    file, rules = loop.dir / broken, Path(loop.core.OUT_CONFIG)
    good, before = file.read_text(), rules.read_text()
    file.write_text("{ broken")
    loop.clock.move(minutes=30)
    loop.worker.tick()
    assert "gateway" in loop.worker.last_error and rules.read_text() == before
    assert not loop.may("proxmox_start_vm", render=False) and loop.may("proxmox_get_nodes", render=False)
    file.write_text(good)
    loop.worker.tick()
    assert loop.worker.last_error == {} and "timestamp" not in rules.read_text()


def test_full_disk_leaves_no_half_written_rules(loop, monkeypatch):
    loop.worker.tick()
    rules = Path(loop.core.OUT_CONFIG)
    before, real = rules.read_text(), Path.write_text
    loop.switch.set_toolset("proxmox", "off", None, "alice")

    def full(path, text, **kw):
        real(path, text[:20], **kw)
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_text", full)
        loop.worker.tick()
    assert "gateway" in loop.worker.last_error and rules.read_text() == before
    loop.worker.tick()
    assert loop.worker.last_error == {} and not loop.may("proxmox_get_nodes", render=False)


### --- tool list --- ###
def tool(name, read_only=None):
    hints = SimpleNamespace(readOnlyHint=read_only, destructiveHint=None)
    return SimpleNamespace(name=name, description=" text ", annotations=None if read_only is None else hints)


def test_tool_list_is_read_from_the_gateway(loop):
    loop.tools = [tool("proxmox_get_nodes"), tool("proxmox_wipe_disks"), tool("k3s_pods_list", False),
                  tool("stranger_get_all", True)]
    loop.worker.tick()
    assert loop.may("proxmox_get_nodes") and not loop.may("proxmox_wipe_disks") and not loop.may("k3s_pods_list")
    assert "stranger" not in {r["target"] for r in loop.switch.catalog()}
    new = next(e for e in loop.switch.store.events() if e["action"] == "neue Tools")
    assert new["subject"] == "proxmox_wipe_disks"


def test_unreachable_gateway_keeps_the_known_tools_and_tries_again_soon(loop, monkeypatch):
    now = 1000.0
    monkeypatch.setattr(loop.module, "time", SimpleNamespace(monotonic=lambda: now))
    loop.tools = ConnectionError("gateway is starting")
    loop.worker.tick()
    assert set(loop.worker.last_error) == {"catalog"} and loop.may("proxmox_get_nodes")
    loop.tools = [tool("proxmox_get_nodes")]
    now += 29
    loop.worker.tick()
    assert "catalog" in loop.worker.last_error
    now += 1
    loop.worker.tick()
    assert loop.worker.last_error == {}
