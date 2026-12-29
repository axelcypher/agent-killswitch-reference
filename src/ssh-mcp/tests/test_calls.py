"""ssh-mcp against real SSH servers on 127.0.0.1 (fake_device.py): who runs what where, and what is reported."""
import asyncio
import importlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import hvac
import pytest

from fake_device import Device, sign, start

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
HVAC_CLIENT = hvac.Client


@pytest.fixture()
def ssh(tmp_path, monkeypatch):
    """.srv is the server, .run(test) starts the devices host-a, host-b and win-a and calls test()."""
    for name, value in {"SSH_MCP_DEVICES": tmp_path / "devices.json", "SSH_MCP_GRANTS": tmp_path / "grants.json",
                        "SSH_MCP_ROOT_CERT": tmp_path / "root-cert.pub", "SSH_MCP_DATA": tmp_path / "data",
                        "SSH_MCP_ROLE_ID": "test-role", "SSH_MCP_SECRET_ID": "test-secret",
                        "VAULT_ADDR": "http://127.0.0.1:9"}.items():
        monkeypatch.setenv(name, str(value))
    sys.modules.pop("server", None)
    box = SimpleNamespace(srv=importlib.import_module("server"), dir=tmp_path, vault_logins=[], vault_signed=[])

    class Vault:
        def __init__(self, url):
            self.auth = SimpleNamespace(approle=SimpleNamespace(login=self.login))

        def login(self, role_id, secret_id):
            box.vault_logins.append((role_id, secret_id))
            return {"auth": {"lease_duration": 3600}}

        def write(self, path, public_key, valid_principals, cert_type):
            box.vault_signed.append((path, valid_principals, cert_type))
            return {"data": {"signed_key": sign(public_key, valid_principals.split(","))}}

    monkeypatch.setattr(hvac, "Client", Vault)
    box.devices = box.host_a, box.host_b, box.win_a = [
        Device("host-a", tmp_path), Device("host-b", tmp_path), Device("win-a", tmp_path, system="windows")]

    def grant(modes=None, certificate=("host-a",), minutes=30):
        """grants.json and root certificate as agent-switch writes them."""
        until = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        modes = {"host-a": "read", "host-b": "read", "win-a": "read", **(modes or {})}
        (tmp_path / "grants.json").write_text(json.dumps({"toolsets": {}, "devices": {
            name: {"mode": mode, "until": until if mode == "root" else None} for name, mode in modes.items()}}))
        (tmp_path / "root-cert.pub").write_text(
            sign(box.srv.KEYS.public, [f"root@{n}" for n in certificate]) if certificate else "")

    box.grant, box.run = grant, lambda test: start(box.devices, tmp_path / "devices.json", test)
    return box


def audit(capsys):
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]


### --- the right device and user --- ###
def test_command_reaches_only_the_named_device_as_the_right_user(ssh):
    ssh.grant({"host-b": "root"}, certificate=["host-b"])

    async def test():
        assert (await ssh.srv.exec("host-a", "pwd; echo $SUDO"))["stdout"] == f"{ssh.host_a.disk}\n\n"
        r = await ssh.srv.exec_root("host-b", "pwd; echo $SUDO")
        assert (r["user"], r["stdout"]) == ("agent-admin", f"{ssh.host_b.disk}\nyes\n")
        assert "unknown device" in (await ssh.srv.exec("127.0.0.1", "id"))["error"]
        assert "unknown device" in (await ssh.srv.exec_root("HOST-B", "id"))["error"]
    ssh.run(test)
    assert (ssh.host_a.logins, ssh.host_b.logins, ssh.win_a.logins) == (["agent"], ["agent-admin"], [])


def test_root_on_one_device_is_no_root_on_another(ssh):
    ssh.grant({"host-a": "root"}, certificate=["host-a", "host-b"])

    async def test():
        for call in (ssh.srv.exec_root("host-b", "touch x"), ssh.srv.write_file("host-b", "x", "text")):
            assert "not switched to root" in (await call)["error"]
        # grants.json says root, the certificate does not name the device yet
        ssh.grant({"host-a": "root", "host-b": "root"}, certificate=["host-a"])
        for call in (ssh.srv.exec_root("host-b", "touch x"), ssh.srv.write_file("host-b", "x", "text")):
            assert "no valid root certificate" in (await call)["error"]
    ssh.run(test)
    assert ssh.host_b.logins == [] and list(ssh.host_b.disk.iterdir()) == []


@pytest.mark.parametrize("text", ["", "not a certificate", "ssh-ed25519-cert-v01@openssh.com AAAA", "other key",
                                  "expired"])
def test_unusable_root_certificate_is_refused_before_the_login(ssh, text):
    ssh.grant({"host-a": "root"})
    if text == "other key":
        stranger = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
        text = sign(stranger, ["root@host-a"])
    elif text == "expired":
        text = sign(ssh.srv.KEYS.public, ["root@host-a"], seconds=-1)
    (ssh.dir / "root-cert.pub").write_text(text)

    async def test():
        assert "no valid root certificate" in (await ssh.srv.exec_root("host-a", "id"))["error"]
    ssh.run(test)
    assert ssh.host_a.logins == []


@pytest.mark.parametrize("content", ["", "{", '{"devices": {}}', '{"devices": {"host-a": {"mode": "ROOT"}}}',
                                     '{"devices": {"host-a": {"mode": "root"}}}'])
def test_damaged_grants_never_mean_root(ssh, content):
    ssh.grant({"host-a": "root"})
    (ssh.dir / "grants.json").write_text(content)

    async def test():
        assert "error" in await ssh.srv.exec_root("host-a", "id")
        assert "error" in await ssh.srv.write_file("host-a", "x", "text")
    ssh.run(test)
    assert ssh.host_a.logins == []


### --- end of the grant --- ###
def test_root_ends_on_time_even_if_nobody_rewrites_the_grants(ssh):
    """agent-switch may be down: grants.json still says root and the certificate is still valid."""
    ssh.grant({"host-a": "root"}, minutes=-1)

    async def test():
        assert "not switched to root" in (await ssh.srv.exec_root("host-a", "id"))["error"]
        assert "not switched to root" in (await ssh.srv.write_file("host-a", "x", "text"))["error"]
    ssh.run(test)
    assert ssh.host_a.logins == []


def test_ended_root_grant_leaves_a_device_that_is_off_closed(ssh):
    """devices.json: "default: mode after the first start and after every grant ends (off or read)"."""
    ssh.grant({"host-a": "root"}, minutes=-1)

    async def test():
        path = ssh.dir / "devices.json"
        devices = json.loads(path.read_text())
        devices["devices"][0]["default"] = "off"
        path.write_text(json.dumps(devices))
        assert "switched off" in (await ssh.srv.exec("host-a", "id")).get("error", "")
    ssh.run(test)
    assert ssh.host_a.logins == []


def test_grant_that_ends_during_a_command(ssh):
    """What runs is finished; the next command needs a new grant."""
    ssh.grant({"host-a": "root"})

    async def test():
        running = asyncio.create_task(ssh.srv.exec_root("host-a", "touch started; while [ ! -e go ]; do sleep 0.02; "
                                                                  "done; echo done"))
        while not (ssh.host_a.disk / "started").exists():
            await asyncio.sleep(0.01)
        try:
            ssh.grant({"host-a": "read"}, certificate=[])
            assert "not switched to root" in (await ssh.srv.exec_root("host-a", "touch second"))["error"]
        finally:
            (ssh.host_a.disk / "go").touch()
        assert (await running)["stdout"] == "done\n"
    ssh.run(test)
    assert not (ssh.host_a.disk / "second").exists()


### --- time limit, output, special characters --- ###
def test_command_that_hangs_is_given_up(ssh, capsys):
    ssh.grant()

    async def test():
        started = time.monotonic()
        r = await ssh.srv.exec("host-a", "exec sleep 60", timeout=1)
        assert r == {"error": "command did not finish within 1 s"} and time.monotonic() - started < 30
        assert (await ssh.srv.exec("host-a", "echo next"))["stdout"] == "next\n"
    ssh.run(test)
    lines = [line for line in audit(capsys) if line["audit"] == "exec"]
    assert [(x["level"], x["exit"], x.get("error")) for x in lines] == [("warn", None, "timeout"), ("info", 0, None)]


@pytest.fixture()
def limits(ssh, monkeypatch):
    """The time limits the server asked for; nothing really waits longer than two seconds."""
    seen, real = [], asyncio.wait_for

    async def wait_for(coro, timeout):
        seen.append(timeout)
        return await real(coro, 2)
    monkeypatch.setattr(ssh.srv, "asyncio", SimpleNamespace(**{**vars(asyncio), "wait_for": wait_for}))
    return seen


@pytest.mark.parametrize("wanted, used", [(0, 1), (-5, 1), (90, 90), (99999, 600)])
def test_time_limit_stays_between_one_second_and_ten_minutes(ssh, limits, wanted, used):
    ssh.grant()
    ssh.run(lambda: ssh.srv.exec("host-a", "true", timeout=wanted))
    assert limits == [used]


def test_long_output_is_cut_and_says_so(ssh, monkeypatch):
    monkeypatch.setattr(ssh.srv, "MAX_OUTPUT", 1000)
    ssh.grant()

    async def test():
        r = await ssh.srv.exec("host-a", "yes ü | head -n 1000; echo short >&2; exit 4")
        assert r["stdout"] == "ü\n" * 500 + "\n[... 1000 more characters cut]"
        assert (r["stderr"], r["exit_status"]) == ("short\n", 4)
        assert (await ssh.srv.exec("host-a", "yes ü | head -n 500"))["stdout"] == "ü\n" * 500
    ssh.run(test)


NASTY = "it's \"$HOME\" `id` $(id) \\ ; rm -rf ./keep && ä\n* | # !!"


def test_root_command_arrives_unchanged_behind_sudo(ssh):
    """One pair of quotes too few, and half of the command would run without sudo or as something else."""
    ssh.grant({"host-a": "root"})
    (ssh.host_a.disk / "keep").touch()

    async def test():
        r = await ssh.srv.exec_root("host-a", f"cat <<'END'\n{NASTY}\nEND\necho $SUDO; echo $SUDO | cat")
        assert r["stdout"] == f"{NASTY}\nyes\nyes\n" and r["stderr"] == ""
        assert (await ssh.srv.exec("host-a", "echo \"it's\" $((1+1)) 'ä'"))["stdout"] == "it's 2 ä\n"
    ssh.run(test)
    assert (ssh.host_a.disk / "keep").exists()


@pytest.mark.parametrize("name", ["plain.conf", "with space.conf", "it's $(touch evil) `touch evil`;touch evil.conf",
                                  "-rf", "ümlaut\nline.conf"])
def test_file_is_written_as_given_whatever_its_name(ssh, name):
    ssh.grant({"host-a": "root"})
    content = NASTY + "\r\nlast line without end"

    async def test():
        r = await ssh.srv.write_file("host-a", f"./{name}", content, mode="0640")
        assert r == {"host": "host-a", "path": f"./{name}", "exit_status": 0, "stderr": ""}
    ssh.run(test)
    assert [p.name for p in ssh.host_a.disk.iterdir()] == [name]
    file = ssh.host_a.disk / name
    assert file.read_bytes() == content.encode() and file.stat().st_mode & 0o777 == 0o640


@pytest.mark.parametrize("mode", ["u+s", "0644; id", "644 /etc", "$(id)", "-R", "77777", "0644\n"])
def test_file_permissions_take_digits_only(ssh, mode):
    ssh.grant({"host-a": "root"})
    r = ssh.run(lambda: ssh.srv.write_file("host-a", "x", "text", mode=mode))
    assert "mode must be octal digits" in r["error"] and ssh.host_a.logins == []


def test_permissions_that_are_not_octal_change_nothing(ssh):
    ssh.grant({"host-a": "root"})
    (ssh.host_a.disk / "x").write_text("old")
    r = ssh.run(lambda: ssh.srv.write_file("host-a", "x", "new", mode="0689"))
    assert (ssh.host_a.disk / "x").read_text() == "old" and "mode must be octal digits" in r.get("error", "")


def test_empty_file_is_written(ssh, limits):
    ssh.grant({"host-a": "root"})
    (ssh.host_a.disk / "x").write_text("old")
    r = ssh.run(lambda: ssh.srv.write_file("host-a", "x", "", mode="0600"))
    file = ssh.host_a.disk / "x"
    assert r.get("exit_status") == 0 and file.read_text() == "" and file.stat().st_mode & 0o777 == 0o600


def test_failed_write_is_reported(ssh):
    ssh.grant({"host-a": "root"})
    r = ssh.run(lambda: ssh.srv.write_file("host-a", "./missing/folder/x", "text"))
    assert r["exit_status"] != 0 and "missing/folder" in r["stderr"]


def test_windows_file_is_written_over_sftp_only_with_root(ssh):
    ssh.grant()

    async def test():
        assert "not switched to root" in (await ssh.srv.write_file("win-a", "/x.txt", "text"))["error"]
        ssh.grant({"win-a": "root"}, certificate=["win-a"])
        assert (await ssh.srv.write_file("win-a", "/x.txt", "Zeile ä\r\n"))["path"] == "/x.txt"
        assert (await ssh.srv.read_file("win-a", "/x.txt"))["content"] == "Zeile ä\r\n"
    ssh.run(test)
    assert ssh.win_a.logins == ["agent-admin", "agent"] and ssh.win_a.commands == []


def test_read_file_limits_and_errors(ssh):
    ssh.grant({"host-b": "off"})
    (ssh.host_a.disk / "big").write_bytes(b"x" * 5000)

    async def test():
        assert len((await ssh.srv.read_file("host-a", "big", max_bytes=100))["content"]) == 100
        assert len((await ssh.srv.read_file("host-a", "big", max_bytes=-1))["content"]) == 1
        assert "ssh failed" in (await ssh.srv.read_file("host-a", "missing"))["error"]
        assert "switched off" in (await ssh.srv.read_file("host-b", "big"))["error"]
    ssh.run(test)
    assert ssh.host_b.logins == []


### --- secrets and protocol --- ###
def test_protocol_names_every_call_but_never_contents_or_keys(ssh, capsys, caplog):
    ssh.grant({"host-a": "root"})
    (ssh.host_a.disk / "password.txt").write_text("content-that-stays-private")

    async def test():
        await ssh.srv.exec("host-a", "cat password.txt")
        await ssh.srv.read_file("host-a", "password.txt")
        await ssh.srv.write_file("host-a", "new.txt", "text-that-stays-private")
    ssh.run(test)
    out = capsys.readouterr().out
    lines = [json.loads(line) for line in out.splitlines()]
    assert [(x["audit"], x["user"]) for x in lines if "user" in x] == [
        ("exec", "agent"), ("read_file", "agent"), ("exec", "agent-admin"), ("write_file", "agent-admin")]
    for secret in ("stays-private", "PRIVATE KEY", "test-secret", "cert-v01"):
        assert secret not in out + caplog.text


def test_refused_calls_are_in_the_protocol(ssh, capsys):
    """README: "Every call is one JSON line in the container log"."""
    ssh.grant({"host-b": "off"})

    async def test():
        await ssh.srv.exec_root("host-a", "id")
        await ssh.srv.write_file("host-a", "x", "text-that-stays-private")
        await ssh.srv.exec("host-b", "id")
        await ssh.srv.read_file("host-b", "x")
    ssh.run(test)
    lines = audit(capsys)
    assert [(x["level"], x["audit"], x["user"], x["host"]) for x in lines] == [
        ("warn", "exec", "agent-admin", "host-a"), ("warn", "write_file", "agent-admin", "host-a"),
        ("warn", "exec", "agent", "host-b"), ("warn", "read_file", "agent", "host-b")]
    assert all(x["error"] in x["msg"] for x in lines) and "stays-private" not in str(lines)


def test_only_the_public_key_is_published(ssh):
    ssh.srv.KEYS.publish()
    files = list((ssh.dir / "data").iterdir())
    assert [p.name for p in files] == ["ssh-mcp.pub"] and files[0].read_text() == ssh.srv.KEYS.public + "\n"


### --- Vault and host keys --- ###
def test_read_certificate_is_fetched_once_and_renewed_in_time(ssh, monkeypatch):
    ssh.grant()
    now, wanted = time.time(), ("ssh-agents/sign/agent-ro", "agent-ro", "user")

    async def test():
        for _ in range(3):
            assert (await ssh.srv.exec("host-a", "true"))["exit_status"] == 0
        assert ssh.vault_signed == [wanted]
        monkeypatch.setattr(ssh.srv, "time", SimpleNamespace(time=lambda: now + 3000 + 5, monotonic=time.monotonic))
        assert (await ssh.srv.exec("host-a", "true"))["exit_status"] == 0
    ssh.run(test)
    assert ssh.vault_signed == [wanted, wanted] and ssh.vault_logins == [("test-role", "test-secret")]


def test_without_vault_nothing_is_read_and_nothing_leaks(ssh, monkeypatch):
    ssh.grant()
    monkeypatch.setattr(hvac, "Client", HVAC_CLIENT)  # the real one: nobody listens on VAULT_ADDR

    async def test():
        answer = str(await ssh.srv.exec("host-a", "id"))
        assert "ssh failed" in answer and "test-secret" not in answer and "uid=" not in answer
    ssh.run(test)
    assert ssh.host_a.logins == []


def test_pinned_key_of_one_device_does_not_vouch_for_another(ssh, capsys):
    ssh.grant()
    pins = ssh.dir / "data" / "known_hosts.json"
    pins.parent.mkdir()
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    pins.write_text(json.dumps({"host-b": other}))

    async def test():
        assert "exit_status" in await ssh.srv.exec("host-a", "true")
        assert "host key differs" in (await ssh.srv.exec("host-b", "touch x"))["error"]
        assert "host key differs" in (await ssh.srv.read_file("host-b", "x"))["error"]
    ssh.run(test)
    saved = json.loads(pins.read_text())
    assert saved["host-b"] == other and set(saved) == {"host-a", "host-b"} and ssh.host_b.logins == []
    assert [x["host"] for x in audit(capsys) if x["audit"] == "host-key-pinned"] == ["host-a"]
