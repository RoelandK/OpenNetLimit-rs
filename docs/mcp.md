# OpenNetLimit-RS MCP server

OpenNetLimit-RS exposes its controls to AI agents through a
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) server. The same tools,
resources and prompts are available in two ways:

| Transport | How to connect | Best for |
|---|---|---|
| **stdio** | Run `onl.exe mcp` (newline-delimited JSON-RPC on stdin/stdout) | Desktop agent hosts that launch a local subprocess (Claude Desktop, Cursor, VS Code, ...) |
| **Streamable HTTP** | `POST http://127.0.0.1:47719/mcp` on the service's REST listener | Local agents that prefer a URL, and remote agents on a machine with the REST API exposed |

Agents can use OpenNetLimit-RS to inspect what is using bandwidth, add/change/remove per-app
rules, manage quotas and alerts, read traffic history, answer Ask mode prompts, set the
whole-PC limit, and pause/resume limiting for games.

## Models capping their own downloads

Coding agents such as OpenCode, Claude Code and Codex routinely download models, package caches,
toolchains and repository archives at full line speed. When the OpenNetLimit-RS MCP server is
available to the agent, the model can cap that traffic itself instead of waiting for the user to
click something in the UI:

1. `get_traffic_snapshot` (or `get_connections`) finds the downloading process, such as
   `opencode.exe`, `claude.exe`, `codex.exe`, or the `node.exe` child that runs the agent.
2. `add_rule` adds a limit for that process: `processName` or `processPath`, `action: "Limit"`,
   `downloadKBps` (for example `5120` for 5 MB/s) and optionally `uploadKBps`. Use `note` or
   `groupName` such as `"agent-temp"` if the model wants an easy label to recognize later.
3. `get_status` or `get_traffic_snapshot` confirms the rule is active.
4. `update_rule` changes the cap while the transfer runs; `remove_rule` removes the temporary
   rule once the download finishes.
5. If other apps must stay responsive during a call or game, the agent can use `set_pc_limit` for
   a whole-PC cap instead of a per-app rule.

The speed cap is enforced by the OpenNetLimit-RS service and WinDivert driver, not by the model;
the agent only chooses and applies the rule. Example user prompts: "Cap your own download to
5 MB/s while you fetch this model, then remove the limit", "I am on a video call: keep the whole
PC under 10 MB/s down while you download dependencies", or "Check what is using my connection
before adding any limit." The bundled skill in `skills/opennetlimit/SKILL.md` tells agents to
look up the right process first and to clean up temporary rules.

## Security: token unless 127.0.0.1

The `/mcp` endpoint applies one rule:

- **Loopback (`127.0.0.1`, `::1`) requests need no token.** Local agents can use
  `http://127.0.0.1:47719/mcp` or `onl mcp` directly, **including tool calls that change
  settings**. The endpoint is only reachable from this PC while the REST listener is bound to
  loopback (the default).
- **Every other client must send the API token**, even for read-only calls such as
  `tools/list`. Send the service's API key as `Authorization: Bearer <key>` or
  `X-OpenNetLimit-Key: <key>`. Requests without a valid token get `401 Unauthorized` with
  `WWW-Authenticate: Bearer realm="OpenNetLimit"`; if no API key is configured the endpoint
  answers `403 Forbidden`. Rate limiting (requests per second and wrong-key throttling) is
  shared with the REST API.

The token is the same API key the REST API uses:

```powershell
# In an Administrator terminal: generate a random key, store it with DPAPI and print it once
onl api-key set --generate
```

**Named keys, last used and revoking one key.** Each key has a name and id, so different
clients can hold their own key and be revoked separately:

```powershell
onl api-key create --name Laptop --generate   # add a named key; prints the new secret once
onl api-key list                              # name, id, created and last-used time
onl api-key revoke Laptop                     # by name or id; stops working immediately
onl api-key set --generate                    # replaces all saved keys with one default key
onl api-key clear                             # removes all saved keys
```

`list` shows when each key was last used (updated whenever a request authenticates with it).
A revoked key is refused from the next request while other keys keep working; with no key
configured every non-loopback MCP/REST client is refused (`403 Forbidden` when no key exists,
`401` when a stale key is sent). Loopback `/mcp` calls stay allowed without a token by design.
To stop the REST/MCP listener answering on other interfaces, remove `OPENNETLIMIT_API_URLS`
and `OPENNETLIMIT_ENABLE_REMOTE_API` (or point the URLs at `http://127.0.0.1:47719/` only) and
restart the service.

Remote MCP only listens beyond loopback when the service is started with a remote listener
prefix **and** remote access is enabled **and** an API key exists (set `onl api-key
set --generate` first so the key is protected by DPAPI, not a plain environment variable):

```powershell
[Environment]::SetEnvironmentVariable('OPENNETLIMIT_API_URLS', 'http://+:47719', 'Machine')
[Environment]::SetEnvironmentVariable('OPENNETLIMIT_ENABLE_REMOTE_API', '1', 'Machine')
Restart-Service OpenNetLimit
```

Plain `http://` beyond this PC sends the token and all traffic unencrypted; put the listener
behind HTTPS (a reverse proxy or an SSH tunnel) when it leaves the machine. When the listener
stays on loopback, remote clients can reach it through an SSH tunnel to
`127.0.0.1:47719` (the tunnel's local end is loopback, so no token is needed there).

## Agent host configuration

### stdio

Point the host at the full path of `onl.exe` with the `mcp` argument:

```json
{
  "mcpServers": {
    "opennetlimit": {
      "command": "C:\\Program Files\\OpenNetLimit-RS\\onl.exe",
      "args": ["mcp"]
    }
  }
}
```

`onl mcp` sends each message to the service's `POST /mcp` endpoint first. Against a service
without `/mcp` (older builds or the original .NET service) it falls back to the CLI's own
transport: REST `/api/v1` routes with the local named pipe, exactly like running `onl`. The
CLI reads `OPENNETLIMIT_API_URL` (default `http://127.0.0.1:47719`) and
`OPENNETLIMIT_API_KEY` (sent as the token). Logs go to stderr; stdout carries only MCP
messages.

For mutations through the CLI fallback without an API key, run the host (or the service) as
administrator, or set `OPENNETLIMIT_API_KEY`. When talking to the Rust service's `/mcp`
endpoint on loopback, no token or elevation is needed.

### Streamable HTTP

```json
{
  "mcpServers": {
    "opennetlimit": {
      "url": "http://127.0.0.1:47719/mcp"
    }
  }
}
```

For a remote listener add the token header:

```json
{
  "mcpServers": {
    "opennetlimit": {
      "url": "https://limiters.example.lan:47719/mcp",
      "headers": { "Authorization": "Bearer <API key>" }
    }
  }
}
```

The endpoint accepts HTTP `POST` with one JSON-RPC request or notification per request,
answered with `application/json` (or `202 Accepted` with no body for notifications). It is
stateless: no `Mcp-Session-Id` is issued, `GET` and `DELETE` return `405`, and no SSE stream
is offered.

## Agent skill

The repository ships an Agent Skills-format skill,
[`skills/opennetlimit/SKILL.md`](../skills/opennetlimit/SKILL.md), that teaches coding agents
when and how to use these tools (workflow, KB/s vs bytes/s, safety rules, key revocation). Copy
it into your agent's skills folder, or run `scripts\install-skill.ps1` from the repository to
install it for OpenCode (`~/.config/opencode/skills/opennetlimit/`), Claude Code
(`~/.claude/skills/opennetlimit/`), Codex (`~/.agents/skills/opennetlimit/` and
`~/.codex/skills/opennetlimit/`) and the shared `~/.agents/skills` folder. Per-client MCP
config snippets are in [`skills/README.md`](../skills/README.md).

## Tools

Inputs named `*KBps` are in **KB/s** (1024 bytes per second, so 1024 KB/s = 1 MB/s).
Replies from the service use **bytes per second** fields (`currentDownloadBytesPerSecond`,
`downloadBytesPerSecond`, ...) and byte totals.

| Tool | Kind | What it does |
|---|---|---|
| `get_status` | read | Engine running/paused, errors, active rules, packet counters |
| `get_traffic_snapshot` | read | Live per-process rates; `activeOnly`, `process` filter, `limit` (default 25, max 200), busiest first |
| `list_rules` | read | All bandwidth rules with ids (UUIDs) and every field |
| `add_rule` | write | Add a rule: `processName` / `processPath` / `serviceName`, `action` (`Limit`/`Block`/`Allow`), `direction`, `downloadKBps`/`uploadKBps` (or `*BytesPerSecond`), `trafficPriority`, filters, `schedule`, `quota`, `groupName`, ... Returns the new `id` |
| `update_rule` | write | Replace a rule by `id` (send the whole rule back with your changes) |
| `remove_rule` | write | Delete a rule by `id` |
| `import_rules` | write | Import an array of rules (`replace` = replace everything) |
| `list_quotas` | read | Quota usage per rule: cap, used bytes, period, action, exceeded |
| `list_alert_rules` | read | Bandwidth alert rules |
| `add_alert_rule` | write | Add an alert rule (`processName`/`processPath`, `direction`, `thresholdBytesPerSecond`, `cooldownSeconds`, ...) |
| `update_alert_rule` / `remove_alert_rule` | write | Replace or delete an alert rule by `id` |
| `get_alert_events` | read | Recent alert events (`limit` 1..500, default 100) |
| `get_pc_limit` | read | Whole-PC download/upload caps and `includeLan` |
| `set_pc_limit` | write | Cap the whole PC: `downloadKBps`, `uploadKBps` (0 or omitted = uncapped), `includeLan` |
| `clear_pc_limit` | write | Turn the whole-PC limit off |
| `get_stats_top` | read | Top processes over the last `days` (default 7), `limit` (default 20) |
| `get_stats_hourly` | read | Hourly totals for all apps or `processName` (`hours`, default 24) |
| `get_stats_daily` | read | Daily totals for all apps or `processName` (`days`, default 30) |
| `get_connections` | read | Open connections with owning process, remote endpoint, bytes and live rates (optional `processId`) |
| `get_connection_log` | read | Recent connection decisions (this service run) |
| `get_connection_history` | read | Persisted connection decisions, newest first (`days`, default 7; `limit`, default 500; optional `process`, `host`, `action`) |
| `get_hosts` | read | Hosts by bytes moved with each app's share (`days`, default 30; `limit`, default 50) |
| `get_ask_status` | read | Ask mode state and programs waiting for an answer |
| `set_ask_mode` | write | Turn Ask mode on (`enabled: true`) or off |
| `answer_ask` | write | Answer a pending prompt by `id`: `allow`, `allowOnce`, `block` or `limit` (+ `downloadKBps`/`uploadKBps`) |
| `pause_engine` | write | Pause limiting and unload the WinDivert driver (`stayPaused` keeps it paused across restarts) |
| `resume_engine` | write | Resume limiting and reload the driver |

Each tool result carries readable JSON in `content[0].text` and the same value in
`structuredContent` (arrays are wrapped as `{"items": [...]}`). Failures that the model can
act on (invalid arguments, refusals for lack of rights, missing rule ids) come back as a
normal tool result with `isError: true` and an explanation; unknown tools and malformed
requests are JSON-RPC protocol errors.

## Resources

| URI | Content |
|---|---|
| `opennetlimit://status` | Service diagnostics (same as `get_status`) |
| `opennetlimit://snapshot` | Busiest active processes right now (JSON) |
| `opennetlimit://rules` | All bandwidth rules (JSON) |
| `opennetlimit://pc-limit` | Whole-PC limit (JSON) |
| `opennetlimit://docs/mcp` | This guide (Markdown) |

## Prompts

| Prompt | Arguments | Purpose |
|---|---|---|
| `find_bandwidth_hogs` | `context` (optional) | Inspect live traffic, explain heavy users, propose rules |
| `limit_app` | `app`, `downloadKBps`?, `uploadKBps`? | Look up an app and add a rule for it |
| `network_report` | - | Status, weekly top talkers, quotas, alerts summary |
| `pause_for_gaming` | - | Pause for a game session and resume afterwards |

## Protocol support

The server implements both MCP protocol eras on both transports:

- **Legacy handshake revisions**: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`.
  `initialize` negotiates the requested version (or answers `2025-11-25` if the request asks
  for one it does not know), followed by `notifications/initialized`. Results carry no
  `resultType`.
- **Modern stateless revision**: `2026-07-28`. There is no handshake; every request carries
  `params._meta` with `io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities` (and optionally
  `io.modelcontextprotocol/clientInfo`). `server/discover` reports `supportedVersions`,
  `capabilities`, server identity, `ttlMs` and `cacheScope`. Results carry
  `"resultType": "complete"` and `_meta["io.modelcontextprotocol/serverInfo"]`. Over HTTP,
  `MCP-Protocol-Version`, `Mcp-Method` and (for `tools/call`, `resources/read`, `prompts/get`)
  `Mcp-Name` headers are required and must match the body (encoded `=?base64?...?=` values
  are decoded before comparison). An unsupported version answers HTTP 400 with JSON-RPC error
  `-32022` and `data.supported`; header problems answer HTTP 400 with `-32020`; an unknown
  modern method answers HTTP 404 with `-32601`.

Other methods: `ping` (legacy only), `tools/list`, `tools/call`, `resources/list`,
`resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`. The tool list
is static (`listChanged: false`) and responses are not paginated.

### HTTP examples

```powershell
# Legacy handshake over HTTP (loopback: no token)
curl.exe -s -X POST http://127.0.0.1:47719/mcp `
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" `
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'

curl.exe -s -X POST http://127.0.0.1:47719/mcp -H "Content-Type: application/json" `
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

curl.exe -s -X POST http://127.0.0.1:47719/mcp -H "Content-Type: application/json" `
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_rule","arguments":{"processName":"steam","downloadKBps":2048}}}'

# Remote client: token required
curl.exe -s -X POST http://192.168.1.20:47719/mcp -H "Content-Type: application/json" `
  -H "Authorization: Bearer <API key>" `
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

Modern `2026-07-28` request over HTTP:

```powershell
curl.exe -s -X POST http://127.0.0.1:47719/mcp -H "Content-Type: application/json" `
  -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/call" -H "Mcp-Name: get_status" `
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

### stdio examples

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}'
) | .\dist\onl.exe mcp
```

## Notes for agents

- Call `get_status` first; when `paused` is true or `engineError` is set, say so instead of
  assuming limits are active.
- `get_traffic_snapshot` returns bytes per second; convert to KB/s (divide by 1024) or MB/s
  (divide by 1048576) for the user.
- Read `list_rules` before updating or removing a rule; ids are UUIDs and `update_rule`
  replaces the whole rule.
- Confirm with the user before blocking apps, removing rules, changing the whole-PC limit,
  pausing the engine or answering Ask mode prompts.
- When a write fails with an authorization/admin message, relay it: setting an API key
  (`onl api-key set --generate` in an Administrator terminal) or using the loopback `/mcp`
  endpoint fixes it.
