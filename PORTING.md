# OpenNetLimit-RS port status

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) v1.3.1 (MIT),
versioned with upstream. The original C# source is the reference for behaviour and wire formats.

## Toolchain

- Rust 1.100.1, host `x86_64-pc-windows-gnu`, using MinGW-w64 gcc 16.2 to build the bundled
  SQLite. MSVC works too; the release workflow builds with the default MSVC toolchain on
  `windows-latest`.
- git and the C compiler on `PATH`.
- Inno Setup 6.3+ (`ISCC.exe`) only for the optional installer executable; `scripts/build-release.ps1`
  builds the zip without it.
- The named pipe `\\.\pipe\OpenNetLimit` belongs to whichever service is installed. The binary
  tests use isolated pipe names, so they leave a running service alone.

```
cargo test --workspace
cargo build --release --workspace
./scripts/build-release.ps1
./scripts/build-installer.ps1
```

## Workspace layout and status

| Crate | Original project | Status |
|---|---|---|
| `crates/onl-core` | `OpenNetLimit.Core` | Complete: models, JSON wire enums, rule matching (ports, scopes, schedules, publisher filters, domain aliases), `WholePcLimit` strict parser with `followLine`, profiles/triggers, auto-pause, metered networks, PC-limit suggestion, history retention, backup/restore models, diagnostics, helpers, IPC command sets, update version logic |
| `crates/onl-engine` | `OpenNetLimit.Engine` | Complete 1.3.1 engine: `TokenBucket`, `FairShare`, `PcLimitScope`, `ProcessRateLimiter` (shared per-app limits, per-process exceptions, quota slowdown budgets, whole-PC wire-size accounting with ACKs), `LineFollower` (follow-line PC limits via ICMP latency), `PacketScheduler` (per-flow FIFO, round-robin, CoDel drop, max wait), `UdpFragments`, `RuleEngine` (scope/family/profile/publisher matching, connection and unnamed counters), `QuotaTracker` (reset days, active hours, forecasts, scope-split counting, history baselines), `RuleReconciler`, `AskGate`/`AskRules` (metered, covered prompts, wildcard/publisher answers, Authenticode signer cache), `BandwidthAlertTracker`, `FlowTracker` (TLS ClientHello names, name retention, name-unchecked tracking), `TrafficMonitor` (scope-split totals, limit overruns, held-process PID-reuse protection), `ProcessFamilies`, `EtwDnsWatcher` (DNS-Client events 3006/3008), `AutoPauseWatcher`, `HeldProcess`, `ProcessToken`, `ProcessImage`, `ServiceHosts` (SCM with exit-handle watches), `NetworkWatcher`/`NlmNetworks` (COM events and polling fallback), DNS resolver/cache/parser, `TlsHello`, `ConnectionLogger`, `SocketOwners`, `OsSocketTable`, WinDivert FFI + `WinDivertInterceptor` (TLS-SNI names, scope/repeated classification, families, rule counters, TCP close on block/close request), `DriverPreflight`, `DriverUnloader` (signature-expiry check), `WindowsDriverService`, `TunnelAdapters`, `RouteHops`, `LookupPortTunnels`, `TransitionServers`, `WindowsVpnServers` |
| `crates/onl-service` | `OpenNetLimit.Service` | Complete 1.3.1 service: `EngineHost`, Windows service host + console mode (`onl-service.exe`), Event Log writer with console fallback, ACL-protected data folder with untrusted-file handling, state files (`rules.json`, `alerts.json`, `quotas.json`, `pc-limit.json`, `ask-mode.json`, `profiles.json`, `auto-pause.json`, `metered-networks.json`, `history.json`, `quality.json`, `known-apps.json`, `notifications.json`, `ip-names.json`, `advanced.json`, `last-error.txt`, stay-paused marker), SQLite `traffic.db` with retention, scope-split columns and daily line-speed maxima, named-pipe server with admin checks, 1 MB elevated lines and crash-restart backoff, REST API (HTTP and HTTPS via native-tls/SChannel) with Host/Origin validation and API-key protection (DPAPI), backup/restore with validation/preview, rule explain, connection close, profiles, auto-pause, metered networks, PC-limit suggestion, VirusTotal key (Credential Manager), plugins/webhooks (https-only, redacted URLs), GeoIP (FreeIPAPI), VirusTotal, control-plane/lifecycle/pause-resume logic, `notSaved` reporting, driver signature status |
| `crates/onl-cli` | `OpenNetLimit.CLI` (`onl.exe`) | Complete 1.3.1 CLI: full command set with strict option parsing, speed units, new subcommands (`rules explain/missing`, `profile`, `backup`/`restore`, `data remove`, `update [install]`, `pc-limit suggest/check/--follow-line`, `metered`, `auto-pause`, `virustotal-key`, `connections close`, `ask metered`, `pause --for`, `history set/show`, `connections history`, `hosts`), Win32 named-pipe transport, API-key commands, `selftest`, `diagnose` (redacted zip), exit codes |
| `crates/onl-ui` | `OpenNetLimit.UI` | Desktop app on eframe/egui 0.38 + egui_plot + rfd: speed units (bytes or bits per second, KB/MB or KiB/MiB caps), redesigned Settings with section list and Display card, real-time table with inline limits/Block/priority, per-app icons and Windows file descriptions, grouped app rows, pinned rows + "Pin list" freeze, persisted sort column, rule form sections with the 1.3.1 fields, Rules tab with profile toolbar and dialogs (profiles, triggers, profile whole-PC limit), alerts, History tab (ranges, internet/local split, Top apps, CSV hourly/daily/monthly), Connection log tab (search, All/Blocked/Waiting filters, refresh, copy, clear-local), Ask mode, whole-PC limit card, over-limit notices, undo toasts, in-app editors for auto-pause, metered networks, backup/restore (preview + undo), history retention, software update (release notes + install), power watch dialog, zip diagnostics bundle, notification-area icon with live tooltips and balloons, single-instance guard, topmost speeds window, first-run wizard, demo fallback, crash log, EN/ES/ZH strings. Not exposed in the UI: follow-line toggle (CLI only), tray profile submenu |
| `crates/onl-mcp` | (new) | MCP server for AI agents: 28 tools, 5 resources, 4 prompts; legacy handshake revisions `2024-11-05`..`2025-11-25` and stateless `2026-07-28` (`server/discover`, per-request `_meta`, `resultType`, HTTP header validation `-32020`/`-32022`). Served over stdio by `onl mcp` (proxies to the service's `/mcp`, falling back to the CLI's REST/pipe transport for services without `/mcp`) and over Streamable HTTP by the service's `POST /mcp`. See `docs/mcp.md` |

Tests: **1175 passing** (`cargo test --workspace`).

## Additions over the original C# app

- MCP server (`onl mcp` stdio bridge and `POST /mcp` on the service), with its own auth rules,
  named API keys with last-used times and per-key revocation (`onl api-key create/list/revoke`),
  and `docs/mcp.md` / `docs/mcp.html`.
- *Pin list* overview freeze (the upstream 1.3.1 only has per-app *Pin to top* and remembered
  sort column).
- Connection and host history: connection decisions are persisted in `connection_events` for 7
  days and open flows are upserted into `connection_flows` with domain/reverse-DNS/IP host labels;
  the Connection log tab has Events and Hosts views, with `onl connections history`, `onl hosts`,
  `/api/v1/connections/history`, `/api/v1/hosts` and the `CONNECTION_HISTORY` / `HOSTS` pipe commands.
- Connection quality and speed test: optional latency tracking (off by default) with a shared
  ping target (automatic 8.8.8.8 then 9.9.9.9, or one IPv4/IPv6 literal) used by follow-line and
  `pc-limit check`, minute latency buckets for the History chart, and a streaming Cloudflare or
  custom speed test (`onl speedtest`, `POST /api/v1/speedtest`, `GET /api/v1/quality`) on demand
  or scheduled every 6 hours/daily with metered connections skipped. The service's own traffic
  bypasses rules, whole-PC limits and statistics.
- New-app alerts and global shortcuts: the first internet traffic from an app is announced once
  (tray balloon, Settings recent list and the `app.firstSeen` plugin event), with existing apps
  seeded silently from live traffic and history in `known-apps.json`; `GET/PUT
  /api/v1/alerts/new-apps`, `NEW_APP_ALERTS` / `SET_NEW_APP_ALERTS` and `notifications.json` hold
  the toggle. Global shortcuts (`Ctrl+Alt+P` pause/resume, `Ctrl+Alt+O` show window, `Ctrl+Alt+S`
  speeds on top) are registered on the tray window, rebindable in Settings and stored per user in
  `hotkeys.json`.
- JSON per-user UI preferences: the legacy `.txt` preferences (`theme.txt`, `culture.txt`,
  `speed-units.txt`, `text-size.txt`, `speed-window.txt`, `speed-window-open`, `setup-complete`,
  `process-pins.txt`, `process-list-pin.txt`, `process-sort.txt`, `process-columns.txt`) are now
  `theme.json`, `culture.json`, `speed-units.json`, `text-size.json`, `speed-window.json`,
  `setup.json`, `process-pins.json`, `process-list-pin.json`, `process-sort.json` and
  `process-columns.json`. Old text files are read once for migration and removed when the JSON is
  saved. README.md and `docs/index.html` document every service and per-user JSON file.
- Friendly IP names: IPv4/IPv6 labels saved by the service in `ip-names.json`, edited in the
  Connection log tab's *IP names* dialog or with `onl ip-names [list|set|remove]`, and served
  through `GET/PUT /api/v1/ip-names` (`IP_NAMES` / `SET_IP_NAME` on the pipe). Open connections,
  connection log events and host history include `remoteIpName` / `ipName` and show the name with
  the address.
- Advanced URL logging: off by default (`advanced.json`, `{ "urlLogging": false }`). When enabled,
  the engine captures outbound TLS SNI hostnames as `https://host/` and complete plaintext HTTP
  request URLs (method, Host, path and query) in both directions into the SQLite `url_events`
  table, kept 7 days. Exposed in the Connection log tab's *URLs* view, `onl urls [--days --limit
  --direction --process --search]`, `onl urls on|off|clear`, `GET/PUT/DELETE /api/v1/url-log` and
  the `URL_LOG` / `SET_URL_LOGGING` / `CLEAR_URL_LOG` pipe commands. HTTPS paths and queries remain
  encrypted and are not captured because no TLS interception or root certificate is installed.
- Port lookup: the Connection log tab's *Port lookup* dialog, `onl ports [PORT]`, `GET /api/v1/ports`
  and the `PORTS [PORT]` pipe command show which process owns each local TCP or UDP socket.
- Per-connection limits: `limitEachConnection` on a rule (CLI `--each-connection`, rule editor
  checkbox) gives each matching connection the rule's rate to itself, and open connections include
  live per-connection download and upload rates.
- Pause / Resume quick button in the bottom status bar.
- Version info section at the end of Settings: build details and links back to the project page,
  source, releases, issues, MCP guide, notices, license and the original project.
- Original OpenNetLimit-RS logo and app icon: a gear, circuit and flow-arrow emblem with "ONL"
  (OpenNetLimit) and "RS" (Rust rebuild); blue arrows are download and green arrows are upload,
  matching the app's download/upload colours.

## Compatibility notes

- JSON is camelCase; enums serialize as the original numeric values and accept names or numbers
  on input. Rule ids remain UUIDs; duplicate-id derivation reproduces the original .NET GUID
  byte order + SHA-256 scheme.
- Pipe framing and commands mirror `LocalPipeTransport.cs`/`PipeServer.cs`; verified live by
  running the Rust `onl.exe` against the original running service (`status`, `snapshot`,
  `pc-limit`, `stats top`, `rules`, error exits).
- `rules.json` uses `{ "version": 1, "rules": [...] }`. `quotas.json` keeps the C# shape and
  string enum names. Service and UI JSON files and their fields are listed in README.md and
  `docs/index.html`.
- 1.3.1 data: `profiles.json`, `auto-pause.json`, `metered-networks.json` and `history.json`
  follow the upstream shapes; old `quotas.json` entries without `resetDay`/`countingSince` load
  as day 1 / now; old `traffic.db` tables are migrated in place with nullable local/repeated
  columns and new tables (`latency_minutes`, `speed_tests`, `url_events`) are created when
  missing. State files not written by the service account are set aside as `*.untrusted`.
- HTTPS REST prefixes need a certificate: `OPENNETLIMIT_TLS_CERT_PEM` + `OPENNETLIMIT_TLS_KEY_PEM`
  (inline PEM or file path) or `OPENNETLIMIT_TLS_THUMBPRINT` (certificate with private key in
  `LocalMachine\My` / `CurrentUser\My`). Plain HTTP needs none.

## OpenNetLimit 1.3.1 backport

Landed in full or close to upstream:

- Rule model and enforcement: `PortFilter` lists and ranges, `TrafficScope`, notes,
  multi-stretch schedules, `limitEachProcess`, `limitEachConnection`, `includeChildren`, `skipPcLimit`, `resetDay`,
  publisher filters, TLS-SNI and ETW DNS names, match counters, over-limit tracking, alert
  validation.
- Data plane: shared per-app limits across processes, fair packet scheduling, wire-size
  whole-PC accounting with ACKs, scope-split (internet/local/repeated) byte accounting, line-speed
  maxima from internet-only traffic, `followLine` whole-PC limits, UDP fragment handling,
  DHCP-only bypass, fatal-error pass-through, TCP close on block and connection-close requests.
- Service: ProgramData ACL locking and untrusted state files, Program Files install/uninstall
  scripts, REST Host/Origin 421 validation, REST HTTPS listener prefixes, pipe hardening and
  crash-restart backoff, Windows Event Log writer, driver signature-expiry status, HTTPS-only
  webhooks with redacted URLs, backup/restore with preview, history retention, `notSaved`
  reporting, rule explain, connection close, profiles with triggers, anti-cheat auto-pause
  watchlist, user-marked metered networks, PC-limit suggestion, VirusTotal key in Credential
  Manager, `askWhenMetered`, quota reset days/forecasts, ServiceHosts exit watching, NLM COM
  events.
- CLI: strict options, speed units, all new subcommands and flags, 1.3.1 diagnose checks.
- UI: connection log tab, overrun notices, speed units and bits/s, Settings redesign, rule form
  sections and new fields, per-app icons and names, grouped app rows, profile toolbar/dialogs,
  auto-pause/metered/backup-restore/history-retention editors, power watch, in-app updater,
  zip diagnostics, undo toasts, tray tooltips/balloons, single-instance guard, topmost speeds
  window, crash log, EN/ES/ZH strings, updated demo screenshots.
- Packaging: Inno Setup 6.3+ installer (per-machine, registers the service, optional PATH/shortcut
  tasks, leaves user data on uninstall), architecture-aware `build-release.ps1` and release
  workflow.

## Remaining gaps / approximations

- **ARM64 is blocked upstream:** WinDivert 2.2.2-A ships only x86/x64 binaries (no `arm64`
  folder), so no working ARM64 package can be built. `build-release.ps1 -Arch arm64` and
  `-WinDivertArm64Dir` are prepared for when a signed ARM64 driver exists, and an optional
  `workflow_dispatch` `arm64-readiness` job runs `cargo check --target aarch64-pc-windows-msvc`.
  The installer is x64-only (`x64os`).
- **Not exercised live here (needs elevation + service install):** real WinDivert handle
  open/packet loop, driver unload/reload, ETW DNS session delivery (degrades with error 5 when
  not Administrator; packet DNS/TLS SNI still work), Windows Event Log source writes, data-folder
  ACL locking, SCM control of the installed Rust service, default `\\.\pipe\OpenNetLimit` from
  the Rust service, `Install-Service.ps1` / `Uninstall-Service.ps1` execution, installer
  compile/run with Inno Setup 6.3+ (CI builds it; local validation used 6.0.5 with test-only
  substitutions), certificate-store TLS selection, live NLM callback delivery and a live ICMP
  line-following session.
- **Approximations:**
  - Publisher verification rejects any reparse point fail-closed instead of resolving local link
    hops; catalog-only signed inbox Windows binaries count as unsigned; `AskRules` expired-rule
    cleanup (`Replaces`) is not ported.
  - Follow-line adaptation runs on a dedicated thread whose stop does not join an in-flight ping
    (up to ~1 s); sample interval remains the port's fixed tick; `record_usage` clamps a
    future timestamp to now.
  - `EtwProcessWatcher` is not ported (process families stay polling-based); ETW domain length
    counts Unicode scalars; stop may detach the consumer thread after 1.5 s.
  - HTTPS uses one configured certificate for all HTTPS prefixes (no SNI): PEM via environment
    variables or a thumbprint in the Windows certificate store; `netsh http add sslcert` HTTP.sys
    bindings are not read directly; TLS handshake failures are dropped silently.
  - ServiceHosts uses one waiter thread per watched svchost (rather than a threadpool) and
    NetworkWatcher stops timer polling when a COM subscription succeeds; COM subscription
    disposal from another thread leaves that thread's COM init to process exit.
  - Event Log entries all use event ID 0 (as upstream's listener does); driver signature-expiry
    status fields and 30-day warning threshold are additive (upstream has no warning threshold);
    timestamped signatures whose certificate has expired still count as trusted.
  - UI: no retention Undo action, no profile-delete Undo or tray profile submenu, connection-log
    headers not sortable, power-watch close confirmation not implemented and power watch disabled
    in demo mode, update progress is stage-based, overrun wording derived from upstream model
    terminology, diagnostics zip omits CLI-only sections, dialogs don't expose `followLine`.
- **MCP (new feature, not in the C# original):** `POST /mcp` answers `application/json` only
  (no SSE response stream; `GET`/`DELETE /mcp` return `405`, no sessions, no pagination, no
  list-changed notifications or `subscriptions/listen`). Auth uses the existing REST API key as
  the Bearer token rather than OAuth discovery/registration. `onl mcp` falls back to the CLI's
  REST/pipe transport when a service has no `/mcp`; against the service's `/mcp` on loopback no
  token or elevation is needed for writes, while the CLI fallback keeps the CLI's rules
  (Administrator prompt or API key for changes).
