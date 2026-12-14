"""Tests for ssh-mcp: run with `pytest` from src/ssh-mcp (see requirements-dev.txt).

An asyncssh server on 127.0.0.1 plays the device: it trusts a test CA, accepts user agent with principal
agent-ro and user agent-admin with principal root@dev1, and answers every command with user and command.
"""
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SSH_MCP_DEVICES", str(tmp_path / "devices.json"))
    monkeypatch.setenv("SSH_MCP_GRANTS", str(tmp_path / "grants.json"))
    monkeypatch.setenv("SSH_MCP_ROOT_CERT", str(tmp_path / "root-cert.pub"))
    monkeypatch.setenv("SSH_MCP_DATA", str(tmp_path / "data"))
    sys.modules.pop("server", None)
    import server
    return server, tmp_path


CA = asyncssh.generate_private_key("ssh-ed25519")
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519")


class Device(asyncssh.SSHServer):
    def begin_auth(self, username):
        principal = {"agent": "agent-ro", "agent-admin": "root@dev1"}.get(username, "nobody")
        line = f'cert-authority,principals="{principal}" {CA.export_public_key().decode().strip()}\n'
        self._conn.set_authorized_keys(asyncssh.import_authorized_keys(line))
        return True

    def connection_made(self, conn):
        self._conn = conn

    def public_key_auth_supported(self):
        return True


async def handle(process):
    stdin = ""
    if process.command and process.command.startswith("cat") or "cat >" in (process.command or ""):
        stdin = await process.stdin.read()
    user = process.get_extra_info("username")
    process.stdout.write(json.dumps({"user": user, "command": process.command, "stdin": stdin}))
    process.exit(0)


def run(coro):
    return asyncio.run(coro)


async def with_device(fn, host_key=HOST_KEY):
    server = await asyncssh.listen("127.0.0.1", 0, server_factory=Device, server_host_keys=[host_key],
                                   process_factory=handle)
    port = server.sockets[0].getsockname()[1]
    try:
        return await fn(port)
    finally:
        server.close()
        await server.wait_closed()


def setup(srv, tmp, port, grants):
    (tmp / "devices.json").write_text(json.dumps({"devices": [
        {"name": "dev1", "address": "127.0.0.1", "port": port, "os": "linux", "default": "read"},
        {"name": "dev2", "address": "127.0.0.1", "port": port, "os": "linux", "default": "off"},
    ]}))
    if grants is not None:
        (tmp / "grants.json").write_text(json.dumps(grants))
    key = srv.KEYS.key
    now = time.time()
    ro = CA.generate_user_certificate(key, "agent-ro", principals=["agent-ro"],
                                      valid_after=int(now - 60), valid_before=int(now + 3600))
    srv.KEYS.read_cert = lambda: ro
    root = CA.generate_user_certificate(key, "agent-root", principals=["root@dev1"],
                                        valid_after=int(now - 60), valid_before=int(now + 900))
    (tmp / "root-cert.pub").write_bytes(root.export_certificate())


def until(minutes):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def test_read_and_root_on_granted_device(env):
    srv, tmp = env

    async def go(port):
        setup(srv, tmp, port, {"devices": {"dev1": {"mode": "root", "until": until(30)}, "dev2": {"mode": "off"}}})
        r = await srv.exec("dev1", "uptime")
        assert r["exit_status"] == 0 and json.loads(r["stdout"])["user"] == "agent"
        r = await srv.exec_root("dev1", "systemctl restart x")
        out = json.loads(r["stdout"])
        assert out["user"] == "agent-admin" and out["command"] == "sudo -n -- sh -c 'systemctl restart x'"
        r = await srv.write_file("dev1", "/etc/x.conf", "a=1\n", mode="0644")
        assert r["exit_status"] == 0
        r = await srv.exec("dev2", "uptime")
        assert "switched off" in r["error"]
    run(with_device(go))


def test_root_refused_without_grant_or_after_it_ended(env):
    srv, tmp = env

    async def go(port):
        setup(srv, tmp, port, {"devices": {"dev1": {"mode": "root", "until": until(-1)}}})
        r = await srv.exec_root("dev1", "id")
        assert "not switched to root" in r["error"]
        r = await srv.exec("dev1", "id")
        assert r["exit_status"] == 0
    run(with_device(go))


def test_root_refused_without_certificate_for_device(env):
    srv, tmp = env

    async def go(port):
        setup(srv, tmp, port, {"devices": {"dev2": {"mode": "root", "until": until(30)}}})
        r = await srv.exec_root("dev2", "id")
        assert "no valid root certificate" in r["error"]
    run(with_device(go))


def test_no_grants_file_means_defaults_and_never_root(env):
    srv, tmp = env

    async def go(port):
        setup(srv, tmp, port, None)
        assert (await srv.exec("dev1", "id"))["exit_status"] == 0
        assert "switched off" in (await srv.exec("dev2", "id"))["error"]
        assert "not switched to root" in (await srv.exec_root("dev1", "id"))["error"]
    run(with_device(go))


def test_changed_host_key_is_refused(env):
    srv, tmp = env

    async def first(port):
        setup(srv, tmp, port, {"devices": {"dev1": {"mode": "read"}}})
        assert (await srv.exec("dev1", "id"))["exit_status"] == 0
        return port
    run(with_device(first))
    pinned = json.loads((tmp / "data" / "known_hosts.json").read_text())
    assert "dev1" in pinned

    async def second(port):
        setup(srv, tmp, port, {"devices": {"dev1": {"mode": "read"}}})
        r = await srv.exec("dev1", "id")
        assert "host key differs" in r["error"]
    run(with_device(second, host_key=asyncssh.generate_private_key("ssh-ed25519")))


def test_hosts_lists_access(env):
    srv, tmp = env
    setup(srv, tmp, 22, {"devices": {"dev1": {"mode": "root", "until": until(30)}}})
    out = {d["name"]: d for d in srv.hosts()["devices"]}
    assert out["dev1"]["access"] == "root" and out["dev1"]["root_until"]
    assert out["dev2"]["access"] == "off"


def test_windows_commands_run_in_powershell_encoded(env):
    server, _ = env
    import base64
    cmd = 'Get-Service sshd | Select-Object Status; echo "a\'b"'
    wrapped = server.wrap({"os": "windows"}, cmd, root=True)
    assert wrapped.startswith("powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ")
    assert base64.b64decode(wrapped.split()[-1]).decode("utf-16-le") == \
        "$ProgressPreference = 'SilentlyContinue'\n" + cmd
    assert server.wrap({"os": "linux"}, "id", root=False) == "id"
    assert server.wrap({"os": "linux"}, "id; ls", root=True) == "sudo -n -- sh -c 'id; ls'"


def test_decode_utf8_oem_codepage_and_bom(env):
    srv, _ = env
    assert srv.decode(None) == "" and srv.decode(b"") == ""
    # PowerShell 5.1 on German Windows: cp850 (Ä = 0x8E, ü = 0x81)
    assert srv.decode(b"Pr\x81fung \x8erger\r\n", windows=True) == "Prüfung Ärger\r\n"
    # lines in UTF-8 stay UTF-8 next to cp850 lines
    assert srv.decode("Grüße\n".encode() + b"M\x81ll\n", windows=True) == "Grüße\nMüll\n"
    assert srv.decode("\ufeffok".encode(), windows=True) == "ok"
    # Linux: no codepage guess, the rest of the output survives with replacement marks
    assert srv.decode(b"a\x8eb\nc", windows=False) == "a\ufffdb\nc"


async def raw_output(process):
    # what a German Windows host sends: OEM codepage bytes on stdout, German CLIXML progress on stderr
    process.stdout.write(b"start\r\nBerechtigungen f\x81r \x8erger\r\nende\r\n")
    process.stderr.write("#< CLIXML\r\n<S>Module werden für erstmalige Verwendung vorbereitet.</S>".encode("cp850"))
    process.exit(3)


def test_non_utf8_output_keeps_rest_and_exit_status(env):
    # asyncssh's strict UTF-8 decoding closed the channel at the first umlaut: output cut,
    # exit_status null (Latinum, 2026-12-02)
    srv, tmp = env

    async def go():
        server = await asyncssh.listen("127.0.0.1", 0, server_factory=Device, server_host_keys=[HOST_KEY],
                                       process_factory=raw_output, encoding=None)
        port = server.sockets[0].getsockname()[1]
        try:
            setup(srv, tmp, port, {"devices": {"dev1": {"mode": "read"}, "win1": {"mode": "read"}}})
            devices = json.loads((tmp / "devices.json").read_text())
            devices["devices"].append({"name": "win1", "address": "127.0.0.1", "port": port, "os": "windows",
                                       "default": "read"})
            (tmp / "devices.json").write_text(json.dumps(devices))
            win = await srv.exec("win1", "icacls C:\\Daten")
            lin = await srv.exec("dev1", "cat file")
        finally:
            server.close()
            await server.wait_closed()
        return win, lin
    win, lin = run(go())
    assert win["exit_status"] == 3
    assert win["stdout"] == "start\r\nBerechtigungen für Ärger\r\nende\r\n"
    assert "für erstmalige" in win["stderr"]
    assert lin["exit_status"] == 3 and lin["stdout"].endswith("ende\r\n")


def test_connect_options_without_passwd_entry(tmp_path, monkeypatch):
    # the container user 10101 has no passwd entry and no USER: asyncssh must still build its options
    import getpass
    import pwd
    for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.delenv(name, raising=False)

    def no_entry(uid):
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", no_entry)
    with pytest.raises(OSError):
        getpass.getuser()
    monkeypatch.setenv("SSH_MCP_DATA", str(tmp_path / "data"))
    sys.modules.pop("server", None)
    import server  # noqa: F401
    assert getpass.getuser() == "ssh-mcp"
    asyncssh.SSHClientConnectionOptions(username="agent", known_hosts=None, config=[])


def test_audit_line_has_level_and_readable_message(env, capsys):
    # the central log pipeline takes level and msg from a JSON line; without them the line showed as
    # level unknown with the raw JSON as message (2026-12-02)
    srv, tmp = env

    async def go(port):
        setup(srv, tmp, port, {"devices": {"dev1": {"mode": "read"}}})
        capsys.readouterr()
        await srv.exec("dev1", "uptime &&\n  echo   done")
    run(with_device(go))
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    exec_line = [x for x in lines if x.get("audit") == "exec"][-1]
    assert exec_line["level"] == "info"
    assert exec_line["msg"].startswith("exec agent@dev1: uptime && echo done → exit 0 (")
    assert exec_line["command"] == "uptime &&\n  echo   done"


def test_audit_text_timeout_and_long_command(env):
    srv, _ = env
    assert srv.audit_text("exec", {"host": "d", "user": "agent", "command": "sleep 99", "exit": None,
                                   "error": "timeout"}) == "exec agent@d: sleep 99 → timeout"
    msg = srv.audit_text("exec", {"host": "d", "user": "agent", "command": "x" * 1000, "exit": 0, "ms": 1})
    assert len(msg) < 400 and "…" in msg
    assert srv.audit_text("read_file", {"host": "d", "user": "agent", "path": "/etc/hosts", "bytes": 12}) \
        == "read_file agent@d: /etc/hosts (12 bytes)"
