# OpenNetLimit-rs

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) 1.3.1: per-application
bandwidth control for Windows. A service enforces download and upload limits through the signed
WinDivert driver; a desktop app, a command-line tool, a loopback REST API and an MCP server talk to
it.

![OpenNetLimit desktop app on the Real-time tab, with Steam pinned to the top and inline limits in the per-app table](docs/assets/realtime.png)

*Real-time tab on built-in sample data. The pushpin keeps Steam at the top; limits, priority and
Block are edited directly in the row.*

Project page: [`docs/index.html`](docs/index.html) (ready for GitHub Pages, served from `docs/`).

## Download

New builds are published as **GitHub Releases**:
<https://github.com/RoelandK/OpenNetLimit-rs/releases/latest>

Each release attaches `OpenNetLimit-rs-<tag>-win-x64.zip`, built by the
[release workflow](.github/workflows/release.yml) from the tagged commit. It contains:

```
OpenNetLimit-rs-<tag>-win-x64\
  Install-Service.ps1          run from an Administrator PowerShell
  Uninstall-Service.ps1
  onl.exe                      CLI + `onl mcp`
  OpenNetLimit.UI.exe          desktop dashboard
  mcp.md, README.md, PORTING.md, LICENSE, THIRD-PARTY-NOTICES.txt
  service\
    OpenNetLimit.Service.exe   Windows service (registered as "OpenNetLimit")
    WinDivert.dll              WinDivert 2.2.2 x64 (LGPL-3.0 / GPL-2.0)
    WinDivert64.sys
```

Install: unpack the zip, run `.\Install-Service.ps1` from an Administrator PowerShell, then start
`OpenNetLimit.UI.exe`. Builds are not code-signed, so SmartScreen may warn on first run.

## What it does

- **Live per-app traffic**: download and upload rates, totals and open connections per process,
  a 60-second chart and expandable connection rows.
- **Inline limits and Block**: type a KB/s limit in the row, pick Low / Normal / High priority,
  or block the app. Rules support wildcard paths, Windows service names (`BITS`, `DoSvc`),
  schedules and active days, protocol / port / IP / CIDR / domain / country filters,
  metered-only mode, named networks and groups.
- **Whole-PC limit**: one download and upload cap shared by all apps by priority; LAN traffic
  excluded unless opted in.
- **Quotas and alerts**: daily, weekly or monthly data caps with Throttle / Block / Warn only,
  and speed-threshold alerts with cooldowns.
- **Ask mode**: unknown programs wait until you allow, allow once, block or limit them.
- **History**: hourly, daily and monthly totals in local SQLite; 24-hour, 7-day, 30-day, 90-day
  and 12-month ranges with a bar chart, internet/local split, Top apps table and CSV export.
- **Pause for games**: unloads WinDivert; `--stay-paused` keeps it paused across restarts.
- **Pinned rows**: pin an app to the top of the table, or use *Pin list* to freeze the whole
  table's order so rows stop moving as speeds change. Saved per user in
  `%LOCALAPPDATA%\OpenNetLimit\process-pins.txt` and `process-list-pin.txt`.
- **Local automation**: loopback REST API on `127.0.0.1:47719` (keyed mutations, remote access
  opt-in) and an MCP server for AI agents.

## MCP and the CLI

```powershell
onl rules add --process steam --download 2048 --upload 256
onl pc-limit set --download 10240 --upload 1024
onl pause --stay-paused
onl snapshot
```

`onl.exe mcp` runs an MCP server on stdin/stdout (newline-delimited JSON-RPC) for desktop agent
hosts. The service also serves `POST http://127.0.0.1:47719/mcp` (Streamable HTTP, plain JSON
responses). Loopback requests from `127.0.0.1` / `::1` need no token; every other client must
send the API key as `Authorization: Bearer <key>` or `X-OpenNetLimit-Key: <key>` even for
read-only calls (`401` + `WWW-Authenticate` when missing or wrong, `403` when no key is
configured). Create a key with `onl api-key set --generate` in an Administrator terminal.

The 26 tools cover status, live snapshots, rules, quotas, alert rules and events, the whole-PC
limit, statistics, connections, Ask mode and pause/resume, plus resources and prompts. The
server speaks the handshake-based MCP revisions (2024-11-05 through 2025-11-25) and the
stateless 2026-07-28 revision. Setup, curl examples and protocol details are in
[`docs/mcp.md`](docs/mcp.md).

REST API and CLI notes: read-only commands work from any local account; changes go over the
named pipe (needs an elevated prompt) or the REST API with an API key. The REST listener is
disabled unless `OPENNETLIMIT_API_URLS` / options enable it; remote listening needs a saved API
key and `OPENNETLIMIT_ENABLE_REMOTE_API=1`. API keys are protected with DPAPI.

## Build from source

Requirements: Windows 10/11 x64, stable Rust and a C compiler for the bundled SQLite (MSVC or
MinGW-w64 gcc; the original port was developed with `x86_64-pc-windows-gnu` and MinGW in `PATH`).

```powershell
cargo test --workspace          # 707 tests
cargo build --release --workspace
./scripts/build-release.ps1     # assembles .\dist and downloads WinDivert 2.2.2 x64
```

`scripts/build-release.ps1` also copies `docs/mcp.md`, `LICENSE` and `THIRD-PARTY-NOTICES.txt`
into `dist\`. For development, `onl-service.exe --console` runs the service host in a console
window. Data lives in `%ProgramData%\OpenNetLimit` (`rules.json`, `alerts.json`, `quotas.json`,
`pc-limit.json`, `ask-mode.json`, `traffic.db`, ...).

The screenshots in `docs/assets/` come from the UI's documentation mode: point
`OPENNETLIMIT_UI_SETTINGS_DIR` at a scratch folder containing `setup-complete`, `demo-mode` and
`process-pins.txt` (with `steam`), then run `onl-ui.exe` with `OPENNETLIMIT_UI_SCREENSHOT=<out dir>`.
It walks the tabs, saves `realtime.png`, `rules.png`, `history.png` and `settings.png`, and exits.

## Workspace

| Crate | Output | Contents |
|---|---|---|
| `crates/onl-core` | lib `onl_core` | Models, JSON enums, rule matching, whole-PC limit, helpers, IPC command names (no unsafe code) |
| `crates/onl-engine` | lib `onl_engine` | Token buckets, fair share, per-process limiter, rule engine, quotas, alerts, Ask mode, flow tracking, DNS, socket owners, tunnels, WinDivert FFI and packet loop, driver lifecycle |
| `crates/onl-service` | lib + `onl-service.exe` | Windows service host and console mode, state files, SQLite history, named-pipe server, REST API and API keys, plugins, GeoIP, VirusTotal |
| `crates/onl-cli` | `onl.exe` | Full CLI (`status`, `snapshot`, `rules`, `stats`, `pc-limit`, `connections`, `ask`, `alerts`, `groups`, `quotas`, `plugins`, `pause`/`resume`, `selftest`, `diagnose`, `api-key`) and the MCP stdio bridge |
| `crates/onl-mcp` | lib `onl_mcp` | MCP server: 26 tools, 5 resources, 4 prompts, legacy and 2026-07-28 protocol revisions, shared by `onl mcp` and `POST /mcp` |
| `crates/onl-ui` | `onl-ui.exe` | eframe/egui desktop dashboard in English, Spanish and Simplified Chinese: real-time table, rules and alerts, history charts, settings, first-run wizard, demo mode, notification-area icon |

## Tests

707 tests pass with `cargo test --workspace`: rule matching and validation, token buckets / fair
share / whole-PC limits, quota periods and persistence, Ask mode, flow tracking with
clock-rollback-safe forget cutoffs, packet parsing and classification, the interceptor's pure
logic, DNS parsing and caching, tunnel helpers, driver preflight and unloader logic, traffic
monitor, socket owners, SCM service enumeration, Network List Manager reading, packet scheduler
pacing, state files, SQLite history, REST and MCP routers/servers, named-pipe server, plugins,
API-key protection, CLI parsing/formatting/transport, the MCP stdio bridge, and the UI's
view-model, sorting and pin logic.

Not covered by automated tests: live WinDivert interception and driver unload (needs an elevated
service install), Service Control Manager control of the installed service, and interactive UI
inspection. The Rust CLI was also verified by hand against the original installed service's pipe.

## Project status and known gaps

The port is versioned with upstream and this release is **1.3.1**. The 1.3.1 backport is in
progress: the rule model (port lists, traffic scope, notes, multi-stretch schedules,
`limitEachProcess`, `includeChildren`, `skipPcLimit`), filled live chart, persisted sort column,
`onl help` exit code, History and Rules tabs and the update check already follow 1.3.1; engine
enforcement, security/service hardening, CLI parity and the remaining UI items are still being
ported (the checklist is in [`PORTING.md`](PORTING.md)). Rules, alerts, quotas, the pipe protocol
and REST routes follow the original so existing data files keep working. Other known gaps:
HTTPS listener prefixes for the REST API, tray balloon notifications, a single-instance guard,
the driver signature-expiry check and an installer executable (the PowerShell script installs
the service instead).

## Credits and license

OpenNetLimit-rs is based on [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) by
SysAdminDoc, released under the MIT License (Copyright (c) 2026 OpenNetLimit Contributors). The
original is the base for the behaviour, rule engine semantics, JSON and pipe formats, desktop
layout and the application icon. This port keeps the original copyright notice and adds its own in
[`LICENSE`](LICENSE); both are covered by the MIT License.

WinDivert (Copyright (c) Basil "basil00", <https://github.com/basil00/WinDivert>) is dual-licensed
under LGPL-3.0 or GPL-2.0 and is shipped unmodified in release packages. Rust crates used are
listed in `Cargo.lock` under their own licenses. See [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt).

This project is not affiliated with or endorsed by the original author.
