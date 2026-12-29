<p align="center"><img src="docs/assets/logo.png" width="128" alt="OpenNetLimit-RS logo: green arrows for upload and blue arrows for download around the ONL and RS marks inside a gear"></p>

<p align="center"><sub>The OpenNetLimit-RS logo: green arrows are upload, blue arrows are download, circling the <strong>ONL</strong> (OpenNetLimit) and <strong>RS</strong> (Rust rebuild) marks inside the gear.</sub></p>

# OpenNetLimit-RS

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) 1.3.1: per-application
bandwidth control for Windows. A service enforces download and upload limits through the signed
WinDivert driver; a desktop app, a command-line tool, a loopback REST API and an MCP server talk to
it.

![OpenNetLimit-RS desktop app on the Real-time tab, with Steam pinned to the top and inline limits in the per-app table](docs/assets/realtime.png)

*Real-time tab on built-in sample data. The pushpin keeps Steam at the top; limits, priority and
Block are edited directly in the row.*

Project page: [`docs/index.html`](docs/index.html) (ready for GitHub Pages, served from `docs/`).

## Download

New builds are published as **GitHub Releases**:
<https://github.com/RoelandK/OpenNetLimit-rs/releases/latest>

Each release attaches `OpenNetLimit-RS-<tag>-win-x64.zip` and the Inno Setup installer
`OpenNetLimit-RS-<tag>-setup.exe`, built by the [release workflow](.github/workflows/release.yml)
from the tagged commit. The zip contains:

```
OpenNetLimit-RS-<tag>-win-x64\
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

Install: run `OpenNetLimit-RS-<tag>-setup.exe` (per-machine, installs under Program Files and
registers the service), or unpack the zip, run `.\Install-Service.ps1` from an Administrator
PowerShell, then start `OpenNetLimit.UI.exe`. Builds are not code-signed, so SmartScreen may warn
on first run.

## What it does

- **Live per-app traffic**: download and upload rates, totals and open connections per process,
  a 60-second chart and expandable connection rows.
- **Inline limits and Block**: type a limit in the row (bytes or bits per second), pick
  Low / Normal / High priority, or block the app. Rules support wildcard paths, Windows service
  names (`BITS`, `DoSvc`), schedules and active days, protocol / port / IP / CIDR / domain
  (DNS and TLS SNI) / country filters, notes, metered-only mode, named networks, groups,
  per-process limits for host programs, per-connection limits (`--each-connection`) that give each
  connection the full rate on its own, skipping the whole-PC limit, and including the programs
  a program starts.
- **Shared app limits and fair pacing**: processes of one program share a rate limit and a
  whole-PC share, packet queues take turns fairly, and the whole-PC limit counts wire size.
- **Whole-PC limit**: one download and upload cap shared by all apps by priority; LAN traffic
  excluded unless opted in; suggested values from the highest line speed in history; optional
  follow-line mode that adapts the cap to measured latency/speed (`--follow-line`).
- **Scope-aware accounting**: internet, local-network and repeated tunnel bytes are tracked
  separately for traffic totals, history, quotas and the line-speed suggestion.
- **Domain names from DNS and TLS**: packet DNS, TLS SNI host names and Windows ETW DNS-Client
  events (when running as Administrator) feed domain rules and connection host names.
- **Ask mode publisher verification**: Authenticode signer lookup offers publisher-wide rules and
  suggested wildcard paths for versioned/signed updaters; signed-publisher rules are enforced.
- **Connection log and host history**: the Connection log tab's Events view lists persisted
  connection decisions (7 days) with search, filters, copy and refresh, and its Hosts view groups
  open-flow traffic by host/domain with each app's share. The app also notifies when a limit stays
  exceeded for 10 seconds.
- **Connection quality and speed test**: optional latency tracking (off by default) pings the
  chosen target (automatic 8.8.8.8 then 9.9.9.9, or one IPv4/IPv6 address), stores minute buckets
  for the History chart and shows live ping, jitter and loss. The same target is shared with
  follow-line PC limits and `onl pc-limit check`. A built-in speed test uses Cloudflare (or a
  custom http(s) base URL), reports download, upload, ping and jitter, runs on demand or every 6
  hours/daily (scheduled runs skip metered connections), and the service's own traffic is exempt
  from rules, whole-PC accounting and statistics.
- **New-app alerts and global shortcuts**: the first time an app moves internet traffic it is
  announced once with a tray notification, a recent list in Settings and an `app.firstSeen` plugin
  event; apps already known from running traffic and history are seeded silently in
  `known-apps.json`, and the toggle is stored in `notifications.json`. Global shortcuts
  `Ctrl+Alt+P` (pause/resume), `Ctrl+Alt+O` (show window) and `Ctrl+Alt+S` (speeds on top) work
  while the app runs in the tray; they can be rebound or cleared in Settings (`hotkeys.json`).
- **Named IP addresses**: give IPv4 or IPv6 addresses friendly names in the Connection log tab's
  *IP names* dialog, with `onl ip-names set/remove` or `GET/PUT /api/v1/ip-names`. Names are stored
  by the service in `ip-names.json` and replace raw addresses in open connections, connection log
  events, host history and their CLI/REST output.
- **Advanced URL logging (off by default)**: opt-in advanced mode records TLS/SNI host names
  (`https://host/`) and full URLs for plaintext HTTP requests in both directions, stored for 7 days
  in `traffic.db` and shown in the Connection log tab's *URLs* view, `onl urls`, and
  `GET/PUT/DELETE /api/v1/url-log`. HTTPS paths and queries stay encrypted and are not logged. The
  toggle lives in Settings > Advanced and `advanced.json`.
- **Quotas and alerts**: daily, weekly or monthly data caps with a reset day, Throttle / Block /
  Warn only, active-hours counting and a forecast of whether the cap will last; speed-threshold
  alerts with cooldowns.
- **Ask mode**: unknown programs wait until you allow, allow once, block or limit them; prompts
  can cover other waiting programs; optional prompting on metered connections.
- **History**: hourly, daily and monthly totals in local SQLite with configurable retention;
  24-hour, 7-day, 30-day, 90-day and 12-month ranges with a bar chart, internet/local split,
  Top apps table and CSV export.
- **Pause for games, auto-pause and power watch**: unload WinDivert with `--stay-paused`
  support, keep an anti-cheat watchlist that pauses while a listed process runs and resumes
  after, or set the PC to sleep/hibernate/shut down when a transfer finishes.
- **Profiles, metered networks, backup/restore**: rule profiles with program/network triggers and
  their own whole-PC limit (enforced automatically with program/network priority), user-marked
  metered connections, JSON backup and validated restore with preview and undo.
- **Pinned rows**: pin an app to the top of the table, or use *Pin list* to freeze the whole
  table's order so rows stop moving as speeds change. Saved per user in
  `%LOCALAPPDATA%\OpenNetLimit\process-pins.json` and `process-list-pin.json`.
- **Desktop polish**: per-app icons and Windows file descriptions, undo toasts, text size,
  topmost speeds window, tray balloons, single-instance guard, redesigned settings tab with
  in-app editors for profiles, auto-pause, metered networks, backup/restore, history retention and
  updates, zip diagnostics bundle, units (bytes or bits per second) in English, Spanish and
  Simplified Chinese.
- **Security and service hardening**: ACL-locked `%ProgramData%\OpenNetLimit`, untrusted state
  files set aside, Host/Origin checks on the REST listener, HTTPS listener prefixes via TLS
  certificate config, HTTPS-only webhooks, the service installed under Program Files, Windows
  Event Log output, crash-restart backoff for the pipe server, driver signature-expiry status,
  named API keys protected with DPAPI with per-key last-used times and revocation, and the
  VirusTotal key in Credential Manager.
- **Local automation**: loopback REST API on `127.0.0.1:47719` (keyed mutations, remote access
  opt-in, optional HTTPS) and an MCP server for AI agents.

## Additions compared with the original

Compared with the original OpenNetLimit 1.1.0 (the upstream 1.3.1 additions ported here):

- **Settings tab** - Display (theme, language, byte/bit speeds, text size, *Speeds on top*),
  Engine pause/resume, Updates (with in-app install), History retention, Service connection,
  Diagnostics, plus in-app editors for anti-cheat auto-pause, metered networks and backup/restore.
- **Pinning and sorting** - right-click *Pin to top* per app, remembered column sort, and a
  separate *Pin list* toggle that freezes the whole table order.
- **Grouped apps** - one row per program with its processes, connections and sub-tasks nested
  underneath, per-app icons and Windows file descriptions instead of a flat process list.
- **Connection log tab** - recent allowed, blocked and Ask-mode waiting connections with search,
  All/Blocked/Waiting filters, copy and clear-local.
- **Rule profiles and automation** - profiles with automatic program/network triggers and their
  own whole-PC limit, anti-cheat auto-pause watchlist, user-marked metered networks,
  Ask-on-metered, backup/restore with preview and undo, PC-limit suggestion/check/follow-line,
  quota reset day, forecast and active hours, and *Include programs it starts* family rules.
- **More rule controls** - sectioned rule form, notes, traffic scope (all/internet/local), port
  ranges and lists, multiple schedule stretches, per-process limits for host programs, *Leave out
  of the whole-PC limit*, shared per-app limits, fair packet pacing and wire-size/scope-split
  accounting.
- **Per-connection limits** - a rule can give each connection the full rate on its own instead of
  sharing one bucket across its connections (`limitEachConnection`, CLI `--each-connection`, or the
  rule editor checkbox). Open connections over REST, pipe, CLI and MCP also report live
  per-connection download and upload rates.
- **Domain rules and publisher checks** - DNS, TLS SNI and Windows ETW DNS names; Authenticode
  publisher verification in Ask mode with updater wildcard suggestions.
- **Feedback and polish** - undo toasts, over-limit notices, speed units/sizes everywhere, text
  size, themes, tray tooltips/balloons, single-instance guard, crash log, connection close, rule
  explain/missing, zip diagnostics, Event Log output, ACL-locked data folder, HTTPS REST listener
  prefixes, Event Log, pipe restart backoff, driver signature status, Inno Setup setup executable,
  and the new CLI commands (`rules explain/missing`, `profile`, `auto-pause`, `metered`,
  `backup`/`restore`, `history`, `data remove`, `update [install]`, `virustotal-key`,
  `pc-limit suggest/check`, `ask metered`, `pause --for`, `connections close`).

Unique to this Rust port (not in any C# OpenNetLimit version):

- **MCP server for AI agents** - `onl mcp` over stdio and `POST /mcp` on the service: 28 tools,
  5 resources, 4 prompts, legacy and 2026-07-28 MCP revisions, loopback without a token and
  named API keys with last-used times and per-key revocation for other clients. The readable
  guide is the
  [MCP page](https://roelandk.github.io/OpenNetLimit-rs/mcp.html) (Markdown:
  [`docs/mcp.md`](docs/mcp.md)), and a bundled Agent Skill
  ([`skills/opennetlimit/SKILL.md`](skills/opennetlimit/SKILL.md), installed with
  `scripts/install-skill.ps1`) teaches OpenCode, Claude Code and Codex how to use it.
- **Pin list overview freeze** - freeze the whole app table's order on top of per-app pinning;
  remembered per user in `process-list-pin.json`.
- **Connection and host history** - persisted connection decisions (7 days) and host traffic totals
  with per-app breakdown; searchable in the Connection log tab and available through the CLI, REST
  API and MCP tools.
- **Connection quality and speed test** - latency tracking (off by default) with a strict IPv4/IPv6
  or automatic ping target shared by follow-line and `onl pc-limit check`, a latency chart in the
  History tab, and a Cloudflare or custom speed test (about 25 MB down and 10 MB up) on demand or
  every 6 hours/daily, skipped on metered connections.
- **New-app alerts and global shortcuts** - first internet traffic from an app is announced once
  (tray balloon, Settings list, `app.firstSeen` plugin event); `GET/PUT /api/v1/alerts/new-apps`
  and `NEW_APP_ALERTS` / `SET_NEW_APP_ALERTS` expose the toggle and recent events. Default
  shortcuts `Ctrl+Alt+P`, `Ctrl+Alt+O` and `Ctrl+Alt+S` work in the tray and are rebindable in
  Settings > Alerts & shortcuts, stored per user in `hotkeys.json`.
- **Named IP addresses** - friendly labels stored in `%ProgramData%\OpenNetLimit\ip-names.json`,
  edited from the Connection log tab or with `onl ip-names set <ip> <name>` / `onl ip-names remove
  <ip>`, and served over `GET/PUT /api/v1/ip-names` (`IP_NAMES` / `SET_IP_NAME` on the pipe). Open
  connections, connection log events and host history show the label with the address beside it.
- **Advanced URL logging** - off by default; when enabled it logs TLS SNI hostnames and plaintext
  HTTP request URLs in both directions to SQLite for 7 days (Connection log tab *URLs* view,
  `onl urls`, `GET/PUT/DELETE /api/v1/url-log`, `URL_LOG` / `SET_URL_LOGGING` / `CLEAR_URL_LOG`).
  HTTPS paths and queries require TLS interception and are intentionally not captured.
- **Port lookup** - *Port lookup* on the Connection log tab shows which process owns each local TCP
  or UDP socket, with search by port, process, PID or address. The CLI has `onl ports [PORT]` and
  the REST API has `GET /api/v1/ports?port=443`; `PORTS [PORT]` works over the local pipe too.
- **Status-bar Pause / Resume button** - one click beside *Diagnostics file* to stop all limits
  and filtering (unloads WinDivert) or re-enable them, with tooltips explaining each.
- **Version info section in Settings** - build details (version, upstream base, build type,
  architecture, engine, license) and links back to the project page, source code, releases,
  issue tracker, MCP guide, third-party notices, license and the original OpenNetLimit.
- **Own logo and app icon** - the OpenNetLimit-RS gear, circuit and flow-arrow emblem with "RS",
  used in the app, tray, installer, favicon and docs; a single self-contained Rust build with no
  .NET runtime needed.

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
configured). Create a named key with `onl api-key create --name laptop --generate` in an
Administrator terminal, list saved keys with `onl api-key list` (names, ids, creation and last-used
times) and revoke one with `onl api-key revoke laptop` (or its id). `onl api-key set` replaces all
saved keys with one `default` key, and `onl api-key clear` removes them all.

The 28 tools cover status, live snapshots, rules, quotas, alert rules and events, the whole-PC
limit, statistics, connections, connection and host history, Ask mode and pause/resume, plus
resources and prompts. The
server speaks the handshake-based MCP revisions (2024-11-05 through 2025-11-25) and the
stateless 2026-07-28 revision. Setup, curl examples and protocol details are in
[`docs/mcp.md`](docs/mcp.md).

Coding agents such as OpenCode, Claude Code and Codex can also pace their own downloads over
MCP. While fetching a model, package cache, toolchain or repository archive, the model can call
`get_traffic_snapshot` or `get_connections` to identify the downloading process, add a rule with
`add_rule` (`processName` or `processPath`, `action: "Limit"`, `downloadKBps`, optional
`uploadKBps`), adjust it with `update_rule`, and remove it with `remove_rule` when the transfer
finishes. For a PC-wide pause it can use `set_pc_limit` instead. The limit is enforced by the
Windows service and WinDivert driver, not by the model; the agent only applies and cleans up the
rule. Example prompts: "Cap your own download to 5 MB/s while you fetch this model, then remove
the limit" or "I am on a video call: keep the whole PC under 10 MB/s down while you download
dependencies."

REST API and CLI notes: read-only commands work from any local account; changes go over the
named pipe (needs an elevated prompt) or the REST API with an API key. The REST listener is
disabled unless `OPENNETLIMIT_API_URLS` / options enable it; remote listening needs a saved API
key and `OPENNETLIMIT_ENABLE_REMOTE_API=1`. Named API keys are protected with DPAPI, record when
each one was last used, and can be revoked one at a time.

## Data and settings files

All structured settings and state are plain UTF-8 JSON. The service owns its files in
`%ProgramData%\OpenNetLimit`; per-user UI preferences live in `%LOCALAPPDATA%\OpenNetLimit`
(overridable with `OPENNETLIMIT_UI_SETTINGS_DIR`). Logs and diagnostics (`last-error.txt`,
`crash.log`, the text reports inside a diagnostics zip) stay plain text because they are read by
people. Older UI preference `.txt` files (`theme.txt`, `culture.txt`, `speed-units.txt`,
`text-size.txt`, `speed-window.txt`, `speed-window-open`, `setup-complete`, `process-pins.txt`,
`process-list-pin.txt`, `process-sort.txt`, `process-columns.txt`) are read once for migration,
saved as their JSON replacements and then removed.

### Service data (`%ProgramData%\OpenNetLimit`)

| File | What it holds |
|---|---|
| `rules.json` | Bandwidth rules: `{ "version": 1, "rules": [...] }` with process/path/service match, download and upload limits, action, schedule, scope, priority, per-process and per-connection flags, remote address filter, group, profile, enabled state and optional data cap. |
| `alerts.json` | Bandwidth alert rules: target app, direction, threshold and cooldown. |
| `quotas.json` | Per-rule data-cap state: period, bytes used, counting start and reset day, in the upstream shape. |
| `pc-limit.json` | Whole-PC limit: `downloadBytesPerSecond`, `uploadBytesPerSecond`, `includeLan` and `followLine`. |
| `ask-mode.json` | Ask mode on/off and whether it also asks on metered connections. |
| `profiles.json` | Rule profiles: profile names, active profile, automatic program/network triggers and each profile's whole-PC limit. |
| `auto-pause.json` | Anti-cheat auto-pause watchlist: enabled flag and watched process names. |
| `metered-networks.json` | Network names the user marked as metered (`names`). |
| `history.json` | Retention in days for hourly buckets and daily totals (`hourlyDays`, `dailyDays`). |
| `quality.json` | Latency monitor on/off, optional ping target IPv4/IPv6 literal, speed test schedule (`off`, `every6Hours`, `daily`) and optional custom speed test base URL. |
| `known-apps.json` | Apps already seen online (`apps` with `key`, `name`, `path`, `firstSeenAt`) so each new app is announced only once. |
| `notifications.json` | New-app alert toggle (`newAppAlerts`). |
| `ip-names.json` | Friendly IP labels: `{ "names": [{ "ip": "192.168.1.10", "name": "Home server" }] }`, written through the IP names dialog, CLI or REST API. |
| `advanced.json` | Advanced mode toggle: `{ "urlLogging": false }` by default; true enables TLS/SNI and plaintext HTTP URL logging into `traffic.db`. |

`traffic.db` is the SQLite database next to these files and holds time-series traffic history,
connection events, host flow aggregates, latency buckets, speed test results and (when advanced
mode is on) URL log rows. `paused` and `last-error.txt` are a stay-paused marker and the service
error log.

### Per-user UI settings (`%LOCALAPPDATA%\OpenNetLimit`)

| File | Shape and purpose |
|---|---|
| `theme.json` | `{ "theme": "dark" }` or `"light"`. |
| `culture.json` | `{ "culture": "en-US" }` or another Windows culture name such as `es` or `zh-Hans`; absent follows Windows. |
| `speed-units.json` | `{ "unit": "bytes" }` or `"bits"` for speeds shown everywhere. |
| `text-size.json` | `{ "percent": 115 }` with 100, 115, 130 or 150; absent follows Windows text size. |
| `speed-window.json` | `{ "open": true, "x": 120, "y": 40 }` for the speeds-on-top window; `x` and `y` are `null` until dragged. |
| `process-pins.json` | `{ "pins": ["steam", "chrome"] }` in pin order; names are matched case-insensitively and capped at 200. |
| `process-list-pin.json` | `{ "pinned": true }` for the whole-list overview freeze. |
| `process-sort.json` | `{ "column": "download", "direction": "desc" }`; columns are `name`, `pid`, `download`, `upload`, `total_down`, `total_up`, directions `asc` or `desc`. |
| `process-columns.json` | `{ "customized": true, "widths": [32.0, 196.0, ...] }` with ten column widths in pixels, clamped to each column's bounds on load. |
| `setup.json` | `{ "completedAt": "<RFC 3339 time>" }` written when the first-run wizard is finished or skipped; absent means the wizard shows. |
| `hotkeys.json` | `{ "pause_resume": "Ctrl+Alt+P", "show_window": "Ctrl+Alt+O", "speeds_on_top": "Ctrl+Alt+S" }`; an empty string disables that shortcut. |
| `update-check.json` | Cached update check state written by the updater (last checked time, latest tag and the user's on/off choice). |

## Build from source

Requirements: Windows 10/11 x64, stable Rust and a C compiler for the bundled SQLite (MSVC or
MinGW-w64 gcc; the original port was developed with `x86_64-pc-windows-gnu` and MinGW in `PATH`).

```powershell
cargo test --workspace          # 1175 tests
cargo build --release --workspace
./scripts/build-release.ps1     # assembles .\dist and downloads WinDivert 2.2.2 x64
./scripts/build-installer.ps1   # optional: compiles OpenNetLimit-RS-<version>-setup.exe (Inno Setup 6.3+)
```

`scripts/build-release.ps1` also copies `docs/mcp.md`, `LICENSE` and `THIRD-PARTY-NOTICES.txt`
into `dist\`; when Inno Setup 6.3+ (`ISCC.exe`) is installed it also builds the setup executable
unless `-SkipInstaller` is passed. For development, `onl-service.exe --console` runs the service
host in a console window. Data lives in `%ProgramData%\OpenNetLimit` (`rules.json`,
`alerts.json`, `quotas.json`, `pc-limit.json`, `ask-mode.json`, `profiles.json`,
`auto-pause.json`, `metered-networks.json`, `history.json`, `quality.json`, `known-apps.json`,
`notifications.json`, `ip-names.json`, `advanced.json`, `traffic.db`, ...). Per-user UI settings such as
`hotkeys.json` live in
`%LOCALAPPDATA%\OpenNetLimit`.

The REST listener supports `https://` prefixes with a certificate from
`OPENNETLIMIT_TLS_CERT_PEM` + `OPENNETLIMIT_TLS_KEY_PEM` (PEM text or file path) or
`OPENNETLIMIT_TLS_THUMBPRINT` (certificate with private key in the Windows certificate store).

The screenshots in `docs/assets/` come from the UI's documentation mode: point
`OPENNETLIMIT_UI_SETTINGS_DIR` at a scratch folder containing `setup.json` (or the legacy
`setup-complete` marker), `demo-mode` and `process-pins.json` (with `steam`), then run `onl-ui.exe`
with `OPENNETLIMIT_UI_SCREENSHOT=<out dir>`.
It walks the tabs, saves `realtime.png`, `rules.png`, `history.png`, `settings.png` and
`connection-log.png`, and exits.

## Workspace

| Crate | Output | Contents |
|---|---|---|
| `crates/onl-core` | lib `onl_core` | Models, JSON enums, rule matching, whole-PC limit, helpers, IPC command names (no unsafe code) |
| `crates/onl-engine` | lib `onl_engine` | Token buckets, fair share, per-process and shared app limiter, line follower, packet scheduler, rule engine with profiles/publisher filters/scopes, quotas with reset days and forecasts, alerts, Ask mode, process families, ETW DNS watcher, auto-pause watcher, flow tracking, DNS, socket owners, tunnels, WinDivert FFI and packet loop, driver lifecycle and signature expiry, ServiceHosts exit watching, NLM COM events |
| `crates/onl-service` | lib + `onl-service.exe` | Windows service host and console mode, Event Log writer, state files, SQLite history with retention and scope split, persisted connection events and host flow history, named-pipe server with restart backoff, REST API (HTTP and HTTPS) with Host/Origin checks, API key and VirusTotal key storage, backup/restore, profiles, auto-pause, metered networks, plugins, GeoIP, VirusTotal |
| `crates/onl-cli` | `onl.exe` | Full CLI (`status`, `snapshot`, `rules` (incl. `explain`, `missing`), `stats`, `pc-limit` (incl. `suggest`), `connections` (incl. `history`, `close`), `hosts`, `ports`, `ip-names`, `urls`, `ask` (incl. `metered`), `alerts`, `groups`, `quotas`, `history`, `profile`, `auto-pause`, `metered`, `backup`/`restore`, `data`, `update`, `plugins`, `pause`/`resume`, `selftest`, `diagnose`, `api-key`, `virustotal-key`) and the MCP stdio bridge |
| `crates/onl-mcp` | lib `onl_mcp` | MCP server: 28 tools, 5 resources, 4 prompts, legacy and 2026-07-28 protocol revisions, shared by `onl mcp` and `POST /mcp` |
| `crates/onl-ui` | `onl-ui.exe` | eframe/egui desktop dashboard in English, Spanish and Simplified Chinese: real-time table, connection log tab with Events/Hosts history and port lookup, rules/alerts with profile toolbar, history charts, settings with in-app editors (profiles, auto-pause, metered networks, backup/restore, history retention, updates, power watch), zip diagnostics, first-run wizard, demo mode, notification-area icon |

## Tests

1175 tests pass with `cargo test --workspace`: rule matching and validation, token buckets / fair
share / shared app limits / whole-PC limits, scope-split traffic accounting, follow-line
adaptation, quota periods, reset days, forecasts and persistence, Ask mode with publisher
verification, process families, TLS ClientHello parsing, flow tracking with clock-rollback-safe
forget cutoffs, packet parsing and classification, the interceptor's pure logic, DNS parsing and
caching, ETW DNS event parsing, tunnel helpers, driver preflight, signature expiry and unloader
logic, traffic monitor and limit overruns, auto-pause watch, ServiceHosts exit watching, NLM COM
event dispatch, socket owners, SCM service enumeration, Network List Manager reading, packet
scheduler pacing, state files and data-folder ACL helpers, SQLite history/migration/retention,
backup/restore, profiles, metered networks, REST (HTTP and HTTPS) and MCP routers/servers,
named-pipe server and restart backoff, plugins, API-key and VirusTotal key handling, CLI
parsing/formatting/transport, the MCP stdio bridge, and the UI's view-model, tabs, dialogs,
sorting, units, redaction and pin logic.

Not covered by automated tests live (needs elevation or a running service): real WinDivert
interception and driver unload, ETW DNS session delivery, Windows Event Log writes, data-folder
ACL locking, certificate-store TLS selection, live NLM callbacks and ICMP line following,
Service Control Manager control and installer execution. Pure logic is unit-tested and the
binaries build and start. The Rust CLI was also verified by hand against the original installed
service's pipe.

## Project status and known gaps

The port is versioned with upstream and this release is **1.3.1**. The 1.3.1 backport covers the
rule model and its enforcement, shared app limits, packet pacing and wire-size whole-PC
accounting, scope-split traffic accounting, follow-line PC limits, DNS/TLS-SNI/ETW domain names,
signed-publisher verification, service security hardening (data-folder ACLs, Program Files
install and Inno Setup installer, Host checks, HTTPS listener prefixes, pipe hardening and
crash-restart backoff, Event Log writer, driver signature-expiry status, HTTPS-only webhooks,
backup/restore), CLI parity and the UI additions (connection log tab, overrun notices, profiles,
auto-pause, metered networks, backup/restore, power watch, in-app updater, retention editor,
zip diagnostics, speed units, settings redesign, rule form sections, per-app icons, undo toasts,
tray balloons, single-instance guard, topmost speeds window). Rules, alerts, quotas, profiles,
the pipe protocol and REST routes follow the original so existing data files keep working.

Known gaps: ARM64 builds are blocked because WinDivert 2.2.2 ships no ARM64 driver (the build
script and readiness check are prepared for when one exists); the installer is x64-only; a few
behaviours are approximated (see [`PORTING.md`](PORTING.md)), e.g. UI dialogs don't expose the
follow-line toggle (CLI does), catalog-only signed Windows inbox binaries are treated as
unsigned, HTTPS certificates are configured through environment variables or a certificate-store
thumbprint rather than reading `netsh http add sslcert` bindings, and power-watch/update
progress and diagnostics are slightly simplified. The full checklist is in
[`PORTING.md`](PORTING.md).

## Credits and license

OpenNetLimit-RS is based on [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) by
SysAdminDoc, released under the MIT License (Copyright (c) 2026 OpenNetLimit Contributors). The
original is the base for the behaviour, rule engine semantics, JSON and pipe formats and desktop
layout; the OpenNetLimit-RS logo and application icon are original to this port. This port keeps
the original copyright notice and adds its own in [`LICENSE`](LICENSE); both are covered by the
MIT License.

WinDivert (Copyright (c) Basil "basil00", <https://github.com/basil00/WinDivert>) is dual-licensed
under LGPL-3.0 or GPL-2.0 and is shipped unmodified in release packages. Rust crates used are
listed in `Cargo.lock` under their own licenses. See [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt).

This project is not affiliated with or endorsed by the original author.
