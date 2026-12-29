"""ssh-mcp: SSH to the homelab devices behind the killswitch (agent-switch).

What runs where is decided by agent-switch, never by this server or the agent:
- Every device trusts the Vault SSH CA (mount ssh-agents). Read access logs in as user `agent`
  (principal agent-ro, no sudo), root access as user `agent-admin` (sudo; only principal root@<device>).
- This server generates its key at every start and keeps it in memory. It signs the read certificate
  itself (AppRole ssh-mcp, role agent-ro, 1 h). Root certificates are signed by agent-switch for exactly
  the devices the admin switched to root (role agent-root, 15-minute slices) and put into the grants volume.
- grants.json (written by agent-switch) says per device: off, read or root until a time. Devices that are
  off are refused here; root on a device needs both the grant and a certificate for root@<device>.
- Host keys are pinned on first contact (known_hosts in the data volume); a changed key is refused.
- Every call is logged as one JSON line (device, user, command, exit status; a refused call with
  the reason), never file contents.
"""
import asyncio
import base64
import json
import logging
import math
import os
import re
import shlex
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import asyncssh
import hvac
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse

## asyncssh calls getpass.getuser() on every connect. The image user 10101 has no passwd entry, and Python 3.13
## then raises OSError ("No username set in the environment"), which asyncssh 2.21 does not catch.
os.environ.setdefault("USER", "ssh-mcp")

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ssh-mcp")
logging.getLogger("asyncssh").setLevel(logging.WARNING)

DEVICES_FILE = Path(os.environ.get("SSH_MCP_DEVICES", "/config/agent-switch/devices.json"))
GRANTS_FILE = Path(os.environ.get("SSH_MCP_GRANTS", "/grants/grants.json"))
ROOT_CERT_FILE = Path(os.environ.get("SSH_MCP_ROOT_CERT", "/grants/ssh/root-cert.pub"))
DATA_DIR = Path(os.environ.get("SSH_MCP_DATA", "/data"))
VAULT_ADDR = os.environ.get("VAULT_ADDR", "")
SSH_MOUNT = os.environ.get("SSH_MCP_VAULT_MOUNT", "ssh-agents")
READ_USER = "agent"
ROOT_USER = "agent-admin"
MAX_OUTPUT = int(os.environ.get("SSH_MCP_MAX_OUTPUT", "65536"))
MAX_TIMEOUT = 600
## Windows PowerShell 5.1 writes in the OEM codepage of the system (German Windows: cp850, Ä = 0x8E)
WINDOWS_CODEPAGE = os.environ.get("SSH_MCP_WINDOWS_CODEPAGE", "cp850")


def secret(name, default=""):
    """Value of name from the file named in <name>_FILE (Compose secret), else from the environment."""
    path = os.environ.get(name + "_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").rstrip("\r\n")
    return os.environ.get(name, default)


def one_line(text, limit=300):
    """Whitespace and line breaks collapsed, cut at limit (the full value stays in its own field)."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def audit_text(event, f):
    """Readable message of an audit line, e.g. 'exec agent@docker-01: uptime → exit 0 (312 ms)'."""
    who = f"{f.get('user')}@{f.get('host')}" if f.get("user") else str(f.get("host"))
    if event == "exec":
        if f.get("error"):
            end = str(f["error"])
        else:
            end = f"exit {f.get('exit')}" + (f" ({f['ms']} ms)" if f.get("ms") is not None else "")
        return f"exec {who}: {one_line(f.get('command', ''))} → {end}"
    if event in ("read_file", "write_file"):
        if f.get("error"):
            return f"{event} {who}: {f.get('path')} → {f['error']}"
        size = f"{f.get('bytes')} bytes" + (f", exit {f['exit']}" if f.get("exit") is not None else "")
        return f"{event} {who}: {f.get('path')} ({size})"
    if event == "host-key-pinned":
        return f"host key of {f.get('host')} pinned ({f.get('key')})"
    return f"{event} {who}"


def audit(event, level="info", **fields):
    """One JSON line per call for the central logs: level and msg as the log pipeline reads them (readable
    message, level), the audit fields beside them (details.audit, details.host, details.command ...)."""
    print(json.dumps({"level": level, "msg": audit_text(event, fields), "audit": event, **fields},
                     ensure_ascii=False), flush=True)


def now():
    return datetime.now(timezone.utc)


def cert_window(cert):
    """(valid_after, valid_before) of an OpenSSH certificate (asyncssh keeps them private)."""
    return cert._valid_after, cert._valid_before


def parse_time(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


### ----------------------------------------------- ###
### devices and grants                              ###
### ----------------------------------------------- ###
def load_devices():
    data = json.loads(DEVICES_FILE.read_text(encoding="utf-8"))
    return {d["name"]: d for d in data["devices"]}


def load_grants():
    """grants.json from agent-switch, or None if it is missing or unreadable (then defaults, never root)."""
    try:
        return json.loads(GRANTS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def device_mode(name, devices=None, grants=None):
    """('off'|'read'|'root', until or None) for a device; root only while its grant runs."""
    devices = devices if devices is not None else load_devices()
    if name not in devices:
        raise ValueError(f"unknown device {name!r}; see hosts")
    grants = grants if grants is not None else load_grants()
    if grants is None:
        mode = devices[name].get("default", "read")
        return ("read" if mode == "read" else "off"), None
    entry = (grants.get("devices") or {}).get(name) or {}
    mode = entry.get("mode", "off")
    until = parse_time(entry.get("until"))
    if mode == "root":
        if until and until > now():
            return "root", until
        mode = devices[name].get("default", "read")
    return (mode if mode in ("off", "read") else "off"), None


### ----------------------------------------------- ###
### key and certificates                            ###
### ----------------------------------------------- ###
class Keys:
    """Ephemeral client key, the read certificate (signed here) and the root certificate (from agent-switch)."""

    def __init__(self):
        self.key = asyncssh.generate_private_key("ssh-ed25519", comment="ssh-mcp")
        self.public = self.key.export_public_key().decode().strip()
        self._ro_cert = None
        self._ro_expires = 0.0
        self._vault = None
        self._vault_expires = 0.0
        self._lock = threading.Lock()

    def publish(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        path = DATA_DIR / "ssh-mcp.pub"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(self.public + "\n", encoding="utf-8")
        tmp.replace(path)
        log.info("public key written to %s", path)

    def _client(self):
        if self._vault is None or time.monotonic() > self._vault_expires - 60:
            client = hvac.Client(url=VAULT_ADDR)
            auth = client.auth.approle.login(role_id=secret("SSH_MCP_ROLE_ID"),
                                             secret_id=secret("SSH_MCP_SECRET_ID"))["auth"]
            ttl = auth["lease_duration"]
            self._vault, self._vault_expires = client, (time.monotonic() + ttl if ttl else math.inf)
        return self._vault

    def read_cert(self):
        """Certificate for user agent (principal agent-ro); renewed 10 minutes before it expires."""
        with self._lock:
            if self._ro_cert is None or time.time() > self._ro_expires - 600:
                resp = self._client().write(f"{SSH_MOUNT}/sign/agent-ro", public_key=self.public,
                                            valid_principals="agent-ro", cert_type="user")
                cert = asyncssh.import_certificate(resp["data"]["signed_key"])
                self._ro_cert, self._ro_expires = cert, cert_window(cert)[1]
                log.info("read certificate signed, valid until %s",
                         datetime.fromtimestamp(self._ro_expires, timezone.utc).isoformat())
            return self._ro_cert

    def root_cert(self, device):
        """Root certificate from agent-switch if it is for this key, valid now and names root@<device>."""
        try:
            cert = asyncssh.import_certificate(ROOT_CERT_FILE.read_text(encoding="utf-8").strip())
        except (OSError, ValueError, asyncssh.KeyImportError):
            return None
        if cert.key.export_public_key().decode().strip().split()[:2] != self.public.split()[:2]:
            return None
        after, before = cert_window(cert)
        if not (after <= time.time() < before):
            return None
        if f"root@{device}" not in cert.principals:
            return None
        return cert


### ----------------------------------------------- ###
### host key pinning                                ###
### ----------------------------------------------- ###
def known_hosts_path():
    return DATA_DIR / "known_hosts.json"


def load_pins():
    try:
        return json.loads(known_hosts_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_pin(device, key_line):
    pins = load_pins()
    pins[device] = key_line
    path = known_hosts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(pins, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


### ----------------------------------------------- ###
### ssh                                             ###
### ----------------------------------------------- ###
class Refused(Exception):
    """A call the killswitch does not allow; the message tells the agent why."""


class TimedOut(Refused):
    """A command that ran too long; run() has already written its audit line."""


def decode(data, windows=False):
    """Command output as text. asyncssh decodes strictly as UTF-8 and drops the rest of the channel
    (output and exit status) at the first byte that is not UTF-8, so output arrives as bytes and is
    decoded here line by line: UTF-8 first, then the Windows OEM codepage, else with replacement marks."""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    lines = []
    for raw in data.split(b"\n"):
        try:
            lines.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(raw.decode(WINDOWS_CODEPAGE if windows else "utf-8", errors="replace"))
    return "\n".join(lines).removeprefix("\ufeff")


def clip(text):
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    if len(text) > MAX_OUTPUT:
        return text[:MAX_OUTPUT] + f"\n[... {len(text) - MAX_OUTPUT} more characters cut]"
    return text


async def connect(device, root):
    devices = load_devices()
    mode, until = device_mode(device, devices)
    if mode == "off":
        raise Refused(f"{device} is switched off in agent-switch")
    if root and mode != "root":
        raise Refused(f"{device} is not switched to root in agent-switch (now: {mode}); ask the admin")
    if root:
        cert = KEYS.root_cert(device)
        if cert is None:
            raise Refused(f"no valid root certificate for {device} yet; agent-switch signs it within a minute")
        user = ROOT_USER
    else:
        cert = await asyncio.to_thread(KEYS.read_cert)
        user = READ_USER
    dev = devices[device]
    pins = load_pins()
    if device in pins:
        known = ([asyncssh.import_public_key(pins[device])], [], [])
    else:
        known = None
    conn = await asyncssh.connect(dev["address"], port=int(dev.get("port", 22)), username=user,
                                  client_keys=[(KEYS.key, cert)], known_hosts=known,
                                  connect_timeout=10, agent_path=None, config=[])
    if device not in pins:
        try:
            line = conn.get_server_host_key().export_public_key().decode().strip()
            save_pin(device, line)
        except Exception:
            conn.close()
            raise
        audit("host-key-pinned", host=device, key=line.split()[0])
    return conn, dev, user


def wrap(dev, command, root):
    """Linux: as is (user agent) or through sudo (agent-admin). Windows: always PowerShell, whatever the
    device's DefaultShell is (cmd by default), as -EncodedCommand so no quoting can break it.
    Progress records are switched off: without a console PowerShell sends them as CLIXML to stderr."""
    if dev.get("os") == "windows":
        script = "$ProgressPreference = 'SilentlyContinue'\n" + command
        encoded = base64.b64encode(script.encode("utf-16-le")).decode()
        return "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded
    if not root:
        return command
    return "sudo -n -- sh -c " + shlex.quote(command)


async def run(device, command, root, timeout, stdin=None):
    timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    started = time.monotonic()
    if isinstance(stdin, str):
        stdin = stdin.encode("utf-8")
    conn, dev, user = await connect(device, root)
    try:
        result = await asyncio.wait_for(conn.run(wrap(dev, command, root), input=stdin, check=False,
                                                 encoding=None), timeout)
    except asyncio.TimeoutError:
        audit("exec", level="warn", host=device, user=user, command=command, exit=None, error="timeout")
        raise TimedOut(f"command did not finish within {timeout} s")
    finally:
        conn.close()
    audit("exec", host=device, user=user, command=command, exit=result.exit_status,
          ms=int((time.monotonic() - started) * 1000))
    windows = dev.get("os") == "windows"
    return {"host": device, "user": user, "exit_status": result.exit_status,
            "stdout": clip(decode(result.stdout, windows)), "stderr": clip(decode(result.stderr, windows))}


async def guarded(coro, event, host, user, **fields):
    """Result of a tool call or {"error": ...}; a refused call gets its audit line here."""
    try:
        return await coro
    except TimedOut as e:
        return {"error": str(e)}
    except Refused as e:
        audit(event, level="warn", host=host, user=user, **fields, error=str(e))
        return {"error": str(e)}
    except ValueError as e:
        return {"error": str(e)}
    except asyncssh.HostKeyNotVerifiable:
        return {"error": "host key differs from the pinned one; refused (the admin resets the pin in agent-switch)"}
    except (OSError, asyncssh.Error) as e:
        return {"error": f"ssh failed: {type(e).__name__}: {e}"}


### ----------------------------------------------- ###
### mcp                                             ###
### ----------------------------------------------- ###
KEYS = Keys()
mcp = FastMCP(
    "ssh",
    instructions=(
        "SSH to homelab devices behind the killswitch. hosts shows every device and whether it is off, read "
        "or root (and until when). exec and read_file run as the unprivileged user agent. exec_root and "
        "write_file run as root and work only on devices the admin switched to root in agent-switch; never ask "
        "to switch it yourself beyond telling the admin what you need and why. Linux commands run in sh, "
        "Windows commands in PowerShell."
    ),
    host="0.0.0.0",
    port=8000,
    stateless_http=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["ssh-mcp", "ssh-mcp:8000", "127.0.0.1:8000", "localhost:8000"],
    ),
)


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_: Request):
    return JSONResponse({"ok": True})


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def hosts() -> dict:
    """List the devices with address, system and current access (off, read, root until HH:MM UTC)."""
    devices = load_devices()
    grants = load_grants()
    out = []
    for name, dev in devices.items():
        mode, until = device_mode(name, devices, grants)
        out.append({"name": name, "group": dev.get("group"), "os": dev.get("os"), "address": dev["address"],
                    "access": mode, "root_until": until.isoformat() if until else None})
    return {"devices": out, "grants_from_agent_switch": grants is not None}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
async def exec(host: str, command: str, timeout: int = 60) -> dict:  # noqa: A001 (tool name)
    """Run a command as the unprivileged user `agent` (no sudo, not in the docker group).

    host: device name from hosts. Linux: sh, Windows: PowerShell. timeout in seconds (max 600).
    Returns exit_status, stdout and stderr (each cut at 64 KB).
    """
    return await guarded(run(host, command, root=False, timeout=timeout), "exec", host, READ_USER, command=command)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def read_file(host: str, path: str, max_bytes: int = 262144) -> dict:
    """Read a text file as user `agent` over SFTP (Windows paths like /C:/ProgramData/ssh/sshd_config)."""
    async def go():
        conn, _, user = await connect(host, root=False)
        try:
            async with conn.start_sftp_client() as sftp:
                async with sftp.open(path, "rb") as f:
                    data = await f.read(max(1, min(int(max_bytes), 4 * 1024 * 1024)))
        finally:
            conn.close()
        audit("read_file", host=host, user=user, path=path, bytes=len(data))
        return {"host": host, "path": path, "content": data.decode("utf-8", errors="replace")}
    return await guarded(go(), "read_file", host, READ_USER, path=path)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True))
async def exec_root(host: str, command: str, timeout: int = 120) -> dict:
    """Run a command as root (Linux: sudo as agent-admin; Windows: agent-admin, Administrators).

    Only on devices the admin switched to root in agent-switch, until the grant ends. timeout max 600 s.
    """
    return await guarded(run(host, command, root=True, timeout=timeout), "exec", host, ROOT_USER, command=command)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
async def write_file(host: str, path: str, content: str, mode: str = "") -> dict:
    """Write a text file as root (replaces it). mode: optional octal permissions for Linux, e.g. 0644.

    Only on devices the admin switched to root in agent-switch.
    """
    async def go():
        devices = load_devices()
        if host in devices and devices[host].get("os") == "windows":
            conn, _, user = await connect(host, root=True)
            try:
                async with conn.start_sftp_client() as sftp:
                    async with sftp.open(path, "wb") as f:
                        await f.write(content.encode("utf-8"))
            finally:
                conn.close()
            audit("write_file", host=host, user=user, path=path, bytes=len(content))
            return {"host": host, "path": path, "written": len(content)}
        # without content asyncssh never ends the input, cat would wait for it until the timeout
        cmd = ("cat > " if content else ": > ") + shlex.quote(path)
        if mode:
            if not re.fullmatch("[0-7]{1,4}", mode):
                return {"error": "mode must be octal digits, e.g. 0644"}
            cmd += " && chmod " + mode + " " + shlex.quote(path)
        result = await run(host, cmd, root=True, timeout=60, stdin=content)
        audit("write_file", host=host, user=ROOT_USER, path=path, bytes=len(content), exit=result["exit_status"])
        return {"host": host, "path": path, "exit_status": result["exit_status"], "stderr": result["stderr"]}
    return await guarded(go(), "write_file", host, ROOT_USER, path=path)


if __name__ == "__main__":
    KEYS.publish()
    mcp.run(transport="streamable-http")
