# agent-switch (killswitch)

Decides what agents may do through the MCP gateway, and for how long. Only
the admin switches, in the web UI at `https://agent-switch.example.lan`
(authentik, proxy provider `[I] agent-switch`) or in the Homepage card
"Agent Access". No agent can reach the switch: it has no MCP tools, and it
accepts requests only from the Traefik container with an authentik user from
`AS_USERS`. German UI, English code comments.

## What it switches

| Kind | Modes | Effect |
| --- | --- | --- |
| Toolset (one per gateway target in `switched`) | off, read, write until a time | read: only tools of class `lesen`; write: also `schreiben` until the end (never `ausfuehren` or `root` unless a tool setting says so); off: the target disappears from `tools/list` |
| Device (`devices.json`) | off, read, root until a time | ssh-mcp: `agent` (read) or `agent-admin` with a root certificate (at most 8 h) |
| Tool setting (per tool) | gesperrt, bei-schreiben, immer | overrides the class: never, also with write, always |

Durations: 30 min, 2 h (default), 8 h, 12 h. When a grant ends, the toolset or
device falls back to its default within 15 seconds. Targets in `always`
(e.g. Home Assistant, Obsidian, Mealie, Immich) stay writable;
`readonly` targets (logs, logarchiv, metrics) have read tools only.

Tool classes come from [`toolsets.yaml`](../../config/agent-switch/toolsets.yaml)
in this order: fixed classes per tool, the MCP annotation `readOnlyHint`,
name patterns (`get_`, `list_`, ...), else `schreiben`.

## How it is enforced

- **Gateway**: agent-switch renders `/generated/agentgateway.yaml` from
  [`config/agentgateway.yaml`](../../config/agentgateway.yaml) plus
  `mcpAuthorization` rules (CEL on `mcp.tool.target`, `mcp.tool.name`,
  `request.startTime`). The end of a grant is part of the rule, so the gateway
  blocks on time even if agent-switch stops. agentgateway reloads the file on
  change. A second listener on port 3001 (stack network only, `tools/list`
  only) gives agent-switch the full tool list for its catalog.
- **k3s**: agent-switch writes the kubeconfig of `kubernetes-mcp` (volume
  `k3s-kubeconfig`, rewritten in place, the server reloads it). Normally it is a copy
  of the read-only kubeconfig from vaultagent (`/run/secrets/kubeconfig`,
  `kube-system/mcp-reader`). While `k3s` is on write it holds a token of
  `kube-system/mcp-editor` (ClusterRoles `edit` and `mcp-reader-cluster`) from the
  Vault Kubernetes engine (`k8s-agents/creds/mcp-edit`), valid until the grant ends;
  when it ends, the read copy is back within one tick (15 s) and the write tools are
  blocked in the gateway at once. The gateway target never changes: agentgateway pins
  one upstream per MCP session, so a swapped host would reach only new sessions.
- **SSH**: `grants.json` and a root certificate (Vault `ssh-agents/sign/agent-root`,
  principals `root@<device>`, 15-minute slices) in the volume `agent-grants`;
  ssh-mcp reads both.
- **Vault**: vault-mcp allows the shares marked `gated` (create and patch under
  `server/+/+`, `windows/+/+`) only while `hashicorp-vault` is on write.

## Files and volumes

| Path | Volume | Content |
| --- | --- | --- |
| `/data/agent-switch.db`, `/data/backups/` | bind mount `/data/persistent/mcp-server/agent-switch` | grants, tool settings, tool catalog, protocol (SQLite); a daily snapshot (7 kept) for the restic host backup |
| `/generated/agentgateway.yaml` | `agent-gateway-config` | gateway config (mcp-gateway reads it) |
| `/grants/grants.json`, `/grants/ssh/root-cert.pub` | `agent-grants` | for ssh-mcp and vault-mcp |
| `/ssh-mcp/` | `ssh-mcp-data` | public key and host-key pins of ssh-mcp |
| `/k3s/kubeconfig` | `k3s-kubeconfig` | kubeconfig of kubernetes-mcp (read copy or mcp-editor token) |

Vault access: AppRole `agent-switch` (policy
[`agent-switch.hcl`](../../vault/policies/agent-switch.hcl)),
credentials as files from `apps/server/vault/api-agent-switch` (`ROLE_ID`,
`SECRET_ID`); k3s CA from `apps/server/k3s/api-mcp` (`CA_DATA`).

## Pages

`/` overview (toolsets, devices, durations, last events), `/toolset/<target>`
tools with class, source and setting, `/grant` grant links from the chat (below), `/protokoll` all events (each event is also
one JSON line in the container log with `level`, a readable `msg` such as
`device docker-01: root bis … (admin)` and the fields `audit`, `user`,
`subject`, `detail`, so the central logs show it as `info`; since 0.1.5), `/kachel` the
compact English card for the Homepage iframe (CSP `frame-ancestors` allows only
`AS_HOMEPAGE_ORIGIN`; transparent, the Homepage card draws the background; `color-scheme: dark` like the iframe element on the Homepage, otherwise the browser paints the frame white), `/kachel/mcp` the collapsed Homepage card (since 0.1.6: only the switches of the MCP
toolsets, dense, fills the card; device root grants as one line; no height report;
since 0.1.7 without the toolsets in `tile_hidden` of `toolsets.yaml`: pbs,
unifi, fritzbox; one of them on write shows as an amber line; since 0.1.8 the tile `/kachel`
keeps its two columns down to 640px, it takes 2/3 of the Homepage row when expanded),
since 0.1.9 every tile page posts `agentSwitchReady` to the Homepage, and `/login` is the login popup of the tile
(authentik sends `X-Frame-Options: SAMEORIGIN`, so its login cannot run in the iframe; without the ready message the card
shows "Sign in", the popup posts `agentSwitchLogin` to its opener and closes),
`/api/status` summary (no login, no secrets; the Homepage no longer uses it since 0.1.6), `/healthz`. The full pages show the Homepage background picture
(`AS_BACKGROUND_URL`, same as `settings.background.image` of the Homepage).

## Grant links from the chat (since 0.2.0)

An agent that needs more than read posts a link in the chat instead of asking the admin to find the switch:

    https://agent-switch.example.lan/grant?g=pve-01:root,k3s:schreiben&dauer=30m&grund=Telegraf%20auf%20sol&von=Thread%20Monitoring

| Parameter | Values |
| --- | --- |
| `g` | `name:stufe`, comma separated or repeated, at most 12: a switched toolset (`switched` in `toolsets.yaml`) with `lesen` or `schreiben` (`ssh` only `lesen`), or a device from `devices.json` with `lesen` or `root`. Short form for one entry: `device=pve-01&level=root` or `toolset=k3s&level=schreiben` |
| `dauer` | `30m`, `2h`, `8h`, `12h` (the `durations` of `toolsets.yaml`, also as minutes); root at most `root_max_minutes` (8 h); needed for `schreiben`/`root`, default 2 h |
| `grund` | required, at most 300 characters: what the agent will do with it |
| `von` | optional, at most 80 characters: which agent or thread asks |

`GET /grant` only shows the request (reason, each entry with its current state, end time) and never switches.
Unknown names, `always`/`readonly` targets, `root` on a toolset, `ausfuehren`, `aus` and other durations are
refused with the reason and without a button. The button "Freigeben" posts to `/grant` with a token that binds
user, request and time (HMAC with a key that is new at every start, 15 minutes, each token once; a restart invalidates open pages, open the link again); the POST needs our own
`Origin` or `Sec-Fetch-Site: same-origin`, and the page cannot be framed. Then the entries are switched like on
`/`, and the protocol gets one more event "Freigabe per Link" with the entries, duration, reason and `von`.
Agents get no token and no API: only the admin's authentik login reaches the page.

Host-key reset: after a device is reinstalled, ssh-mcp refuses its new host key.
On `/` under "Zertifikate und Tokens", the row "Host-Keys (ssh-mcp)" (shown
only while a key is pinned) lists the pinned devices: pick the device, click
"vergessen" and confirm. That posts to `/set/unpin`, which removes only the pin
in `/ssh-mcp/known_hosts.json`, never the device's access; the next connection
pins the new key.

## Develop

    pip install -r requirements.txt -r requirements-dev.txt
    pytest

`AS_DEV_USER=<name>` skips the Traefik/authentik check for local tests only.
Raise `AGENT_SWITCH_IMAGE_VERSION` with every change.
