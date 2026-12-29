# ssh-mcp

SSH to the homelab devices behind the killswitch. Gateway prefix `ssh_`,
toolset `ssh` in agent-switch.

| Tool | Runs as | Allowed when |
| --- | --- | --- |
| `hosts` | - | always (lists devices and their access) |
| `exec` | `agent` | device on read or root |
| `read_file` | `agent` (SFTP) | device on read or root |
| `exec_root` | `agent-admin` (Linux: `sudo`) | device on root, until the grant ends |
| `write_file` | `agent-admin` | device on root |

Linux commands run in `sh`, Windows commands always in PowerShell
(`-EncodedCommand`, whatever the device's default shell is).

Output encoding (0.1.3): stdout and stderr arrive as bytes and are decoded line
by line, UTF-8 first, on Windows then the OEM codepage (`SSH_MCP_WINDOWS_CODEPAGE`,
default `cp850`, which Windows PowerShell 5.1 uses on German systems), else with
replacement marks. Until 0.1.2 asyncssh decoded strictly as UTF-8 and closed the
channel at the first umlaut: the rest of the output was missing and `exit_status`
was `null`. Windows commands start with `$ProgressPreference = 'SilentlyContinue'`,
so progress records no longer land in stderr as `#< CLIXML`; error records still
do (PowerShell has no console there).

## Keys and certificates

- The client key is generated at every start and stays in memory; only the
  public key goes to `/data/ssh-mcp.pub` (agent-switch needs it for root
  certificates).
- The read certificate (principal `agent-ro`, 1 h) is signed by ssh-mcp itself:
  AppRole `ssh-mcp`, policy
  [`ssh-mcp.hcl`](../../../bootstrap/hashicorp-vault/agent-switch/policies/ssh-mcp.hcl)
  (only `ssh-agents/sign/agent-ro`), credentials as files from
  `apps/server/vault/api-ssh-mcp` (`ROLE_ID`, `SECRET_ID`).
- Root certificates come from agent-switch (`/grants/ssh/root-cert.pub`) for
  exactly the devices on root. ssh-mcp uses one only if it is for its key, valid
  now and names `root@<device>`.
- When a root grant has ended, the device's default from `devices.json` counts,
  even if agent-switch has not rewritten `grants.json` yet.
- Without `grants.json` ssh-mcp uses the defaults from `devices.json` and never
  root.
- Host keys are pinned on first contact (`/data/known_hosts.json`); a changed
  key is refused until the admin resets the pin in agent-switch (overview, row
  "Host-Keys (ssh-mcp)").
- Every call is one JSON line in the container log (`{"level": "info", "msg":
  "exec agent@docker-01: uptime → exit 0 (312 ms)", "audit": "exec", ...}`:
  device, user, command, exit status; never file contents), so it lands in the
  central logs with level `info` (a timeout or a refused call `warn`, with the
  reason in `error`), the readable `msg` as `_msg` and the fields under `details.*` (`details.audit:exec`,
  `details.host:=docker-01`). Until 0.1.2 the line had no `level` and `msg`
  and showed as level `unknown` with the raw JSON as message.

- The container user 10101 has no passwd entry; server.py sets `USER=ssh-mcp`
  if it is missing, because asyncssh asks `getpass.getuser()` on every connect
  and Python 3.13 fails there with "No username set in the environment" (0.1.1).

Device setup (users, CA trust): [`bootstrap/agent-ssh`](../../../bootstrap/agent-ssh/README.md).

## Develop

    pip install -r requirements.txt -r requirements-dev.txt
    pytest

The tests start an asyncssh server with a test CA. Raise
`SSH_MCP_IMAGE_VERSION` with every change.
