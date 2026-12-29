---
name: opennetlimit
description: Use the OpenNetLimit-RS MCP server to inspect live per-app bandwidth on Windows, add or change bandwidth limits/blocks/schedules/quotas/alerts, manage the whole-PC limit, read traffic history, answer Ask mode prompts, or pause/resume filtering. Use when the user asks what is using network bandwidth, wants to limit, block, prioritize or schedule an app, asks about quotas, alerts, Ask mode, or OpenNetLimit-RS status.
---

# OpenNetLimit-RS MCP

OpenNetLimit-RS is a Windows bandwidth limiter (service + WinDivert driver). Its MCP server exposes
the same controls as the desktop app and `onl` CLI. Tools are named `get_status`,
`get_traffic_snapshot`, `list_rules`, `add_rule`, `update_rule`, `remove_rule`, `import_rules`,
`list_quotas`, `list_alert_rules`, `add_alert_rule`, `update_alert_rule`,
`remove_alert_rule`, `get_alert_events`, `get_pc_limit`, `set_pc_limit`, `clear_pc_limit`,
`get_stats_top`, `get_stats_hourly`, `get_stats_daily`, `get_connections`,
`get_connection_log`, `get_ask_status`, `set_ask_mode`, `answer_ask`, `pause_engine`,
`resume_engine`.

If the OpenNetLimit-RS tools are not present in this session, the server is not configured in the
MCP host yet. Ask the user to add it (command `C:\Program Files\OpenNetLimit-RS\onl.exe` with
argument `mcp`, or URL `http://127.0.0.1:47719/mcp`); host snippets per client are in
`skills/README.md` in the OpenNetLimit-RS repository.

## Workflow

1. Call `get_status` first. If `paused` is true or `engineError` is set, tell the user before
   assuming any limit is active. `running`, `activeRules`, `packetsBlocked` and
   `packetsDelayed` are in the reply.
2. For "what is using bandwidth?" call `get_traffic_snapshot` (optional `activeOnly: true`,
   `process`, `limit` up to 200). Results are busiest first.
3. Before editing or deleting a rule, read `list_rules`; ids are UUIDs and `update_rule`
   replaces the **whole** rule, so send the existing rule back with only the fields changed.
4. For history call `get_stats_top` (`days`, default 7), `get_stats_hourly` (`processName`,
   `hours`, default 24), `get_stats_daily` (`processName`, `days`, default 30),
   `get_connection_history` (persisted connection decisions; `days`, `limit`, `process`,
   `host`, `action`) or `get_hosts` (hosts by bytes moved with each app's share; `days`,
   `limit`). Use `get_connections` for open flows and `get_connection_log` for the current run.
5. Confirm with the user before blocking apps, removing rules, changing the whole-PC limit,
   pausing the engine, or answering Ask mode prompts (`answer_ask`).

## Units and data shapes

- Tool **inputs** ending in `KBps` are in **KB/s** (1024 bytes/s): `downloadKBps: 2048` means
  2 MB/s. `add_rule` / `set_pc_limit` / `answer_ask` accept `downloadKBps` and `uploadKBps`;
  `update_rule` and snapshots use `downloadBytesPerSecond` / `uploadBytesPerSecond` (bytes/s).
- **Replies** use bytes per second and byte totals. Convert for the user: KB/s = bytes / 1024,
  MB/s = bytes / 1 048 576.
- Rule `action`: `Limit`, `Block` or `Allow`. Rules can target `processName`, `processPath`
  (wildcards allowed) or `serviceName`; optional `direction` (`Both`, `Download`, `Upload`),
  `trafficPriority`, port/IP/domain/country/protocol filters, `schedule`, `quota`, `groupName`,
  `note`, `trafficScope`, `limitEachProcess`, `limitEachConnection`, `includeChildren`,
  `skipPcLimit`.
- `add_rule` returns the new rule `id`; `import_rules` takes an array (`replace: true` replaces
  everything).
- Each tool returns readable JSON in `content[0].text` and the same value in
  `structuredContent` (arrays wrapped as `{"items": [...]}`). Actionable failures come back as a
  normal result with `isError: true`; explain them to the user.

## Common requests

- **"Cap your own download to 5 MB/s while you fetch this model, then remove the limit"** ->
  call `get_traffic_snapshot` or `get_connections` to find the agent host's downloading process
  (for example `opencode.exe`, `claude.exe`, `codex.exe`, or its `node.exe` child), call
  `add_rule` with `processName` or `processPath`, `action: "Limit"`, `downloadKBps: 5120` and
  optionally `groupName: "agent-temp"`, confirm with `get_status`, and call `list_rules` then
  `remove_rule` when the download finishes. If the whole PC must stay responsive, use
  `set_pc_limit` instead. Never assume your own process name without checking the snapshot.

- **"Limit steam to 2 MB/s download and 256 KB/s upload"** → `add_rule` with
  `{"processName":"steam","action":"Limit","direction":"Both","downloadKBps":2048,"uploadKBps":256}`.
- **"Block discord"** → `add_rule` with `{"processName":"discord","action":"Block"}`.
- **"Remove / change a rule"** → `list_rules`, find the id, then `remove_rule` or
  `update_rule` with the whole rule.
- **"Cap the whole PC at 10 MB/s down"** → `set_pc_limit` with
  `{"downloadKBps":10240,"uploadKBps":0}`; `clear_pc_limit` turns it off.
- **"Pause limiting for a game"** → `pause_engine` (optional `stayPaused: true` to keep it
  paused across restarts while the user stays paused); `resume_engine` re-enables everything.
- **"Allow / block a program waiting in Ask mode"** → `get_ask_status`, then `answer_ask` with
  the prompt `id` and `choice` `allow`, `allowOnce`, `block` or `limit` (+ `downloadKBps`,
  `uploadKBps`).
- **Alerts / quotas** → `list_alert_rules`, `add_alert_rule`, `get_alert_events`,
  `list_quotas`.

## Resources and prompts

- Resources: `opennetlimit://status`, `opennetlimit://snapshot`, `opennetlimit://rules`,
  `opennetlimit://pc-limit`, `opennetlimit://docs/mcp` (full MCP guide).
- Prompts: `find_bandwidth_hogs`, `limit_app`, `network_report`, `pause_for_gaming`.

## Security and permissions

- Loopback requests (the local service at `http://127.0.0.1:47719/mcp` or `onl.exe mcp`) need
  no token, including write tools. Non-loopback clients must send the API key as
  `Authorization: Bearer <key>` or `X-OpenNetLimit-Key: <key>`; missing/wrong keys get `401` /
  `403`.
- If a write is refused for lack of permission, relay the service's message: changes need
  Administrator rights or a REST API key (`onl api-key set --generate` in an Administrator
  terminal); loopback `/mcp` avoids both.
- Keys are named; an administrator can manage them in a terminal: `onl api-key create --name
  Laptop --generate` adds a key, `onl api-key list` shows names, ids and last-used times, and
  `onl api-key revoke Laptop` (name or id) stops one key immediately while others keep working.
  `onl api-key set --generate` replaces all saved keys and `onl api-key clear` removes all.
  To stop remote listening, remove the `OPENNETLIMIT_API_URLS` and
  `OPENNETLIMIT_ENABLE_REMOTE_API` machine environment variables and restart the service.
- Never print, echo or store API keys in replies or files.
- Full reference: `https://roelandk.github.io/OpenNetLimit-rs/mcp.html` (or `docs/mcp.md`).
