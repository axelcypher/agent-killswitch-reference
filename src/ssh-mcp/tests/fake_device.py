"""SSH devices on 127.0.0.1 that run the commands in a real sh.

Each device trusts the test CA like the real ones: user agent with principal agent-ro, user agent-admin only with
principal root@<its own name>. `sudo` is a script in the PATH that sets SUDO=yes for what it runs.
"""
import asyncio
import json
import os
import signal
import time

import asyncssh

CA = asyncssh.generate_private_key("ssh-ed25519")
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519")


class Device:
    """One machine: a folder as its disk, the users that logged in and the commands that arrived."""

    def __init__(self, name, folder, system="linux"):
        self.name, self.system, self.disk, self.logins, self.commands = name, system, folder / name, [], []
        self.disk.mkdir()
        self.bin = folder / f"{name}-bin"
        self.bin.mkdir()
        (self.bin / "sudo").write_text('#!/bin/sh\n[ "$1 $2" = "-n --" ] || exit 99\nshift 2\nSUDO=yes exec "$@"\n')
        (self.bin / "sudo").chmod(0o755)

    def login(self):
        device = self

        class Login(asyncssh.SSHServer):
            def connection_made(self, conn):
                self.conn = conn

            def begin_auth(self, username):
                principal = {"agent": "agent-ro", "agent-admin": f"root@{device.name}"}.get(username, "nobody")
                line = f'cert-authority,principals="{principal}" {CA.export_public_key().decode().strip()}\n'
                self.conn.set_authorized_keys(asyncssh.import_authorized_keys(line))
                return True

            def public_key_auth_supported(self):
                return True

            def auth_completed(self):
                device.logins.append(self.conn.get_extra_info("username"))
        return Login()

    async def shell(self, process):
        self.commands.append(process.command)
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "LC_ALL": "C.UTF-8"}
        pipe = asyncio.subprocess.PIPE
        child = await asyncio.create_subprocess_exec("sh", "-c", process.command, cwd=self.disk, env=env,
                                                     stdin=pipe, stdout=pipe, stderr=pipe, start_new_session=True)

        async def feed():
            while data := await process.stdin.read(65536):
                child.stdin.write(data)
            child.stdin.close()

        feeder = asyncio.create_task(feed())
        try:
            out, err = await asyncio.gather(child.stdout.read(), child.stderr.read())
            process.stdout.write(out)
            process.stderr.write(err)
            process.exit(await child.wait())
        finally:
            feeder.cancel()
            if child.returncode is None:
                os.killpg(child.pid, signal.SIGKILL)  # with everything the command started

    async def listen(self):
        return await asyncssh.listen(
            "127.0.0.1", 0, server_factory=self.login, server_host_keys=[HOST_KEY], process_factory=self.shell,
            sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(self.disk)), encoding=None)


def sign(public_key, principals, seconds=3600):
    """An SSH certificate as Vault returns it (field signed_key)."""
    now = int(time.time())
    cert = CA.generate_user_certificate(asyncssh.import_public_key(public_key), "test", principals=principals,
                                        valid_after=now - 60, valid_before=now + seconds)
    return cert.export_certificate().decode()


def start(devices, devices_file, test):
    """Start the devices, write their ports to devices.json, run the coroutine function test and stop them."""
    async def go():
        servers = [await d.listen() for d in devices]
        devices_file.write_text(json.dumps({"devices": [
            {"name": d.name, "address": "127.0.0.1", "port": s.sockets[0].getsockname()[1], "os": d.system,
             "default": "read"} for d, s in zip(devices, servers)]}))
        try:
            return await test()
        finally:
            for s in servers:
                s.close()
                await s.wait_closed()
    return asyncio.run(go())
