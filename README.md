# OpenNetLimit — Rust port

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) v1.1.0 (MIT): Windows
per-application bandwidth control, live per-process traffic monitoring, rules, quotas, schedules,
Ask mode, history, a CLI, a loopback REST API and an MCP server for AI agents - enforced through
the signed WinDivert driver.

The original C# source is kept read-only at `OpenNetLimit-main`
as the reference. Wire formats (named-pipe protocol, REST JSON, `rules.json`, `alerts.json`,
`quotas.json`, `traffic.db`, …) follow the original so existing tools and data stay compatible.

## Workspace

| Crate | Binary / lib | Original project |
|---|---|---|
| `crates/onl-core` | lib `onl_core` | `OpenNetLimit.Core` — models, JSON enums, rule matching, helpers, IPC protocol |
| `crates/onl-engine` | lib `onl_engine` | `OpenNetLimit.Engine` — rate limiting, rules/quotas/alerts/Ask mode, monitoring, WinDivert packet loop, DNS, tunnels, driver lifecycle |
| `crates/onl-service` | lib + `onl-service.exe` | `OpenNetLimit.Service` — Windows service host, state files, SQLite history, named-pipe server, REST API, plugins, GeoIP/VirusTotal |
| `crates/onl-cli` | `onl.exe` | `OpenNetLimit.CLI` - full scriptable CLI, plus `onl mcp` (MCP stdio server) |
| `crates/onl-ui` | `onl-ui.exe` | `OpenNetLimit.UI` - eframe/egui desktop dashboard (English / Spanish / Simplified Chinese) |
| `crates/onl-mcp` | lib `onl_mcp` | (new, not in the C# original) Model Context Protocol server: 26 tools, resources and prompts; legacy handshake revisions and the stateless `2026-07-28` revision, shared by `onl mcp` and the service's `POST /mcp` endpoint |

## Build and test

Requirements: Windows 10/11 x64, Rust (stable), a C compiler for the bundled SQLite (MSVC or
MinGW-w64 gcc; this machine uses the `x86_64-pc-windows-gnu` toolchain with MinGW at
`the MinGW-w64 bin folder` in `PATH`).

```powershell
cargo test --workspace          # 683 tests
cargo build --release --workspace
./scripts/build-release.ps1     # assembles .\dist with WinDivert 2.2.2 x64 DLL/driver + install scripts
```

`dist\` layout:

```
dist\
  Install-Service.ps1          (run from an Administrator PowerShell)
  Uninstall-Service.ps1
  onl.exe                      CLI
  OpenNetLimit.UI.exe          desktop dashboard
  service\
    OpenNetLimit.Service.exe   Windows service (registered as "OpenNetLimit")
    WinDivert.dll
    WinDivert64.sys
```

## Running

- **Service**: installed with `Install-Service.ps1` (registers the `OpenNetLimit` service,
  automatic start, failure restarts). For development, `onl-service.exe --console` runs the same
  host in a console window. It loads rules/alerts/quotas/Ask mode/whole-PC limit from
  `%ProgramData%\OpenNetLimit`, starts the WinDivert engine, the named pipe `\\.\pipe\OpenNetLimit`
  and (when enabled) the REST API on loopback port 47719. Without administrator rights the
  service refuses changes and reports why, but the pipe stays up.
- **CLI**: `onl.exe --help`. Read-only commands work for any local user; changes over the pipe
  need an elevated prompt or an API key (`onl api-key set --generate`). Commands include
  `status`, `snapshot`, `processes`, `rules add/update/remove/list/import/export`, `stats
  top/hourly/daily`, `pc-limit`, `connections`, `ask`, `alerts`, `groups`, `quotas`, `plugins`,
  `pause`/`resume`, `selftest`, `diagnose`, `api-key`.
- **UI**: run `OpenNetLimit.UI.exe`; it talks to the service over the named pipe and falls back to
  a built-in demo mode when the service isn't reachable. Minimizing hides the window to the
  notification-area icon (Show / Pause for games / Resume / Stay paused / Exit); double-clicking
  the icon brings the window back. Real-time table with inline limits and
  Block, whole-PC limit card, Ask prompts, rules editor, history charts + CSV export, pause for
  games, diagnostics, themes, three languages. The pushpin icon on a process (or right-click
  "Pin to top") keeps that app at the top of the list in pin order; the "Pin list" toggle freezes
  the order of the whole overview (new apps appear at the bottom, pinned apps stay on top).
  Pins are saved per user in `%LOCALAPPDATA%\OpenNetLimit\process-pins.txt` and
  `process-list-pin.txt`.
- **REST API**: disabled unless `OPENNETLIMIT_API_URLS` / options enable it; see the original
  `docs/automation-api.md` for endpoints and authentication. Mutations from non-loopback clients
  always require the configured API key; API keys are stored with DPAPI.
- **MCP / AI agents**: two ways to connect an agent host - `onl.exe mcp` (stdio, newline-delimited
  JSON-RPC) or `POST http://127.0.0.1:47719/mcp` (Streamable HTTP, plain JSON responses).
  **Loopback requests from `127.0.0.1` / `::1` need no token; every other client must send the API
  key as `Authorization: Bearer <key>` or `X-OpenNetLimit-Key: <key>`** (`401` + `WWW-Authenticate`
  when missing or wrong, `403` when no key is configured). Create the key with
  `onl api-key set --generate` in an Administrator terminal. Tools cover status, live snapshot,
  rules CRUD/import, quotas, alert rules/events, whole-PC limit, stats, connections, Ask mode,
  pause/resume, plus resources (`opennetlimit://status`, `rules`, `snapshot`, `pc-limit`,
  `docs/mcp`) and prompts. See [`docs/mcp.md`](docs/mcp.md) (also shipped as `dist\mcp.md`) for
  agent-host configuration, curl examples and the protocol details.

## Tests

683 tests across the workspace (`cargo test --workspace`), covering rule matching and validation,
token buckets / fair share / whole-PC limits, quota periods and persistence, Ask mode, flow
tracking with clock-rollback-safe forget cutoffs, packet parsing/classification and the
interceptor's pure logic, DNS parsing/caching, tunnel helpers, driver preflight/unloader logic,
traffic monitor, socket owners, SCM service enumeration, Network List Manager reading, packet
scheduler pacing, state files, SQLite history, REST router/server, named-pipe server, plugins,
API-key protection, CLI parsing/formatting/transport, the MCP server (protocol eras, tools,
resources, prompts, token policy, HTTP headers, stdio bridge), and the UI's view-model logic.

Not covered by automated tests on this machine: live WinDivert interception and driver unload
(needs an elevated service install), SCM control of the installed service, and interactive UI
inspection. The Rust CLI was verified live against the original installed service's pipe
(`status`, `snapshot`, `pc-limit`, `stats top`, `rules`, error exits).

## Known gaps vs. the C# original

See `PORTING.md` for the full list (HTTPS REST listener prefixes, tray icon/notifications,
single-instance guard, driver signature-expiry check, Inno Setup installer).
