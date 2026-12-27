# OpenNetLimit — Rust port status

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) v1.3.1 (MIT),
versioned with upstream. The original C# source is the reference for behaviour and wire formats.

## Toolchain

- Rust 1.100.1, host `x86_64-pc-windows-gnu`, using MinGW-w64 gcc 16.2 to build the bundled
  SQLite. MSVC works too; the release workflow builds with the default MSVC toolchain on
  `windows-latest`.
- git and the C compiler on `PATH`.
- The named pipe `\\.\pipe\OpenNetLimit` belongs to whichever service is installed. The binary
  tests use isolated pipe names, so they leave a running service alone.

```
cargo test --workspace
cargo build --release --workspace
./scripts/build-release.ps1
```

## Workspace layout and status

| Crate | Original project | Status |
|---|---|---|
| `crates/onl-core` | `OpenNetLimit.Core` | Complete: models, JSON wire enums, rule matching (ports, scopes, schedules, port ranges/lists, domain aliases), `WholePcLimit` strict parser, profiles/profiles triggers, auto-pause, metered networks, PC-limit suggestion, history retention, backup/restore models, helpers, IPC command sets, update version logic |
| `crates/onl-engine` | `OpenNetLimit.Engine` | Complete 1.3.1 engine: `TokenBucket`, `FairShare`, `PcLimitScope`, `ProcessRateLimiter` (shared per-app limits, per-process exceptions, quota slowdown budgets, whole-PC wire-size accounting with ACKs), `PacketScheduler` (per-flow FIFO, round-robin, CoDel drop, max wait), `UdpFragments`, `RuleEngine` (scope/family/profile matching, connection and unnamed counters), `QuotaTracker` (reset days, active hours, forecasts, history-based baselines), `RuleReconciler` (shared budgets, `skipPcLimit`, quota throttles, families), `AskGate`/`AskRules` (metered, covered prompts, wildcard/publisher answers), `BandwidthAlertTracker`, `FlowTracker` (TLS ClientHello names, name retention, name-unchecked tracking), `TrafficMonitor` (+ limit overruns, held-process PID-reuse protection), `ProcessFamilies`, `AutoPauseWatcher`, `HeldProcess`, `ProcessToken`, `ProcessImage`, `ServiceHosts` (SCM), `NetworkWatcher`/`NlmNetworks` (COM, user-metered networks), DNS resolver/cache/parser, `TlsHello`, `ConnectionLogger`, `SocketOwners`, `OsSocketTable`, WinDivert FFI + `WinDivertInterceptor` (TLS-SNI names, scope flags, families, rule counters, TCP close on block/close request), `DriverPreflight`, `DriverUnloader`, `WindowsDriverService`, `TunnelAdapters`, `RouteHops`, `LookupPortTunnels`, `TransitionServers`, `WindowsVpnServers` |
| `crates/onl-service` | `OpenNetLimit.Service` | Complete 1.3.1 service: `EngineHost` (`ServiceBackend`), Windows service host + console mode (`onl-service.exe`), ACL-protected data folder with untrusted-file handling, state files (`rules.json`, `rules.removed.json`, `alerts.json`, `quotas.json`, `pc-limit.json`, `ask-mode.json`, `profiles.json`, `auto-pause.json`, `metered-networks.json`, `history.json`, `last-error.txt`, stay-paused marker), SQLite `traffic.db` with retention and daily line-speed maxima, named-pipe server with admin checks and 1 MB elevated lines, REST API router/server with Host/Origin validation and API-key protection (DPAPI), backup/restore with validation/preview, rule explain, connection close, profiles, auto-pause, metered networks, PC-limit suggestion, VirusTotal key (Credential Manager), plugins/webhooks (https-only, redacted URLs), GeoIP (FreeIPAPI), VirusTotal, control-plane/lifecycle/pause-resume logic, `notSaved` reporting |
| `crates/onl-cli` | `OpenNetLimit.CLI` (`onl.exe`) | Complete 1.3.1 CLI: full command set with strict option parsing, speed units, new subcommands (`rules explain/missing`, `profile`, `backup`/`restore`, `data remove`, `update [install]`, `pc-limit suggest/check`, `metered`, `auto-pause`, `virustotal-key`, `connections close`, `ask metered`, `pause --for`, `history set/show`), Win32 named-pipe transport, API-key commands, `selftest`, `diagnose` (1.3.1 checks, redacted bundle), exit codes |
| `crates/onl-ui` | `OpenNetLimit.UI` | Desktop app on eframe/egui 0.38 + egui_plot + rfd: speed units (bytes or bits per second, KB/MB or KiB/MiB caps), redesigned Settings with section list and Display card (theme, language, units, text size, on-top speeds), real-time table with inline limits/Block/priority, per-app icons and Windows file descriptions, one row per app with expandable processes, pinned rows + "Pin list" freeze (`process-pins.txt` / `process-list-pin.txt`), persisted sort column, rule form sections with the 1.3.1 fields, Rules tab layout with filter and More menu, alerts, History tab (ranges, internet/local split, Top apps, CSV hourly/daily/monthly), Ask mode, whole-PC limit card, undo toasts, notification-area icon with live tooltips and balloons, single-instance guard, topmost speeds window, first-run wizard, demo fallback, crash log; all strings in EN/ES/ZH. Not yet in the UI: connection-log tab, overrun notices, in-app editors for profiles/auto-pause/metered/backup/restore |
| `crates/onl-mcp` | (new) | MCP server for AI agents: 26 tools, 5 resources, 4 prompts; legacy handshake revisions `2024-11-05`..`2025-11-25` and stateless `2026-07-28` (`server/discover`, per-request `_meta`, `resultType`, HTTP header validation `-32020`/`-32022`). Served over stdio by `onl mcp` (proxies to the service's `/mcp`, falling back to the CLI's REST/pipe transport for services without `/mcp`) and over Streamable HTTP by the service's `POST /mcp`. Security: loopback (`127.0.0.1`/`::1`) requests need no token; all other clients must send the API key token (Bearer or `X-OpenNetLimit-Key`) on every call; 401 carries `WWW-Authenticate: Bearer`, 403 when no key is configured. See `docs/mcp.md` |

Tests: **921 passing** (`cargo test --workspace`).

## Compatibility notes

- JSON is camelCase; enums serialize as the original numeric values and accept names or numbers
  on input. Rule ids remain UUIDs; duplicate-id derivation reproduces the original .NET GUID
  byte order + SHA-256 scheme.
- Pipe framing and commands mirror `LocalPipeTransport.cs`/`PipeServer.cs`; verified live by
  running the Rust `onl.exe` against the original running service (`status`, `snapshot`,
  `pc-limit`, `stats top`, `rules`, error exits).
- `rules.json` uses `{ "version": 1, "rules": [...] }`; removed-rule undo entries live in
  `rules.removed.json`. `quotas.json` keeps the C# shape and string enum names.
- Timestamps use chrono `DateTime<Utc>` (RFC 3339), dates `NaiveDate`, times `TimeOfDay`
  (`HH:mm:ss`).
- 1.3.1 data: `profiles.json`, `auto-pause.json`, `metered-networks.json` and `history.json`
  follow the upstream shapes; old `quotas.json` entries without `resetDay`/`countingSince` load
  as day 1 / now. State files not written by the service account are set aside as
  `*.untrusted` rather than loaded.

## OpenNetLimit 1.3.1 backport

Landed in full:

- Rule model and enforcement: `PortFilter` lists and ranges, `TrafficScope`, notes,
  multi-stretch schedules, `limitEachProcess`, `includeChildren`, `skipPcLimit`, `resetDay`,
  TLS-SNI domain names, match counters, over-limit tracking, alert validation.
- Data plane: shared per-app limits across processes, fair packet scheduling (per-flow FIFO
  lines, round-robin turns, CoDel head drop, max wait), wire-size whole-PC accounting with ACKs,
  UDP fragment handling, DHCP-only bypass, fatal-error pass-through, TCP close on block and
  connection-close requests.
- Service: ProgramData ACL locking and untrusted state files, Program Files install/uninstall
  scripts, REST Host/Origin 421 validation, pipe hardening and held-pipe retry, HTTPS-only
  webhooks with redacted URLs, backup/restore with preview, history retention, `notSaved`
  reporting, rule explain, connection close, profiles with triggers, anti-cheat auto-pause
  watchlist, user-marked metered networks, PC-limit suggestion from daily line-speed maxima,
  VirusTotal key in Credential Manager, `askWhenMetered`, quota reset days/forecasts.
- CLI: strict options, speed units, all new subcommands and flags, 1.3.1 diagnose checks.
- UI: speed units and bits/s, Settings redesign, rule form sections and new fields, per-app
  icons and names, grouped app rows, undo toasts, tray tooltips/balloons, single-instance guard,
  topmost speeds window, crash log, EN/ES/ZH strings, updated demo screenshots.

## Remaining gaps / TODOs

- **Not exercised live here (needs elevation + service install):** real WinDivert handle
  open/packet loop, driver unload/reload, data-folder ACL locking, SCM control of the installed
  Rust service, default `\\.\pipe\OpenNetLimit` from the Rust service, `Install-Service.ps1` /
  `Uninstall-Service.ps1` execution, and UI interaction against a live engine. All pure logic is
  unit-tested and the binaries build and start.
- **UI:** no connection-log tab, limit-overrun notices, or in-app editors yet for profiles,
  auto-pause, metered networks, backup/restore, power watch and the in-app updater; History
  retention is shown as chosen by the service rather than with its current values; the update
  check asks this repository's GitHub releases (`RoelandK/OpenNetLimit-rs`, not the original
  project's) through PowerShell once a day and only offers a newer tag (cached answers from the
  original repository are ignored); diagnostics bundle is a JSON file rather than a zip; the
  tray icon uses the generic Windows application icon.
- **Engine/monitoring:** DNS-over-HTTPS-only names rely on TLS SNI rather than ETW DNS events;
  signed-publisher verification in Ask mode and `wholePcLimit.followLine` are accepted in the
  model but not enforced; line-speed totals aggregate all recorded bytes (the monitor has no
  per-scope byte split); the driver signature-expiry check is not ported (WinDivert preflight
  covers driver/signing failures); `ServiceHosts` refreshes on its timer rather than watching
  each svchost's exit handle; `NlmNetworks` polls every 4 seconds instead of subscribing to COM
  connection-point events.
- **Service:** the C# `RunPipeServer` crash-restart backoff is not ported; maintenance runs even
  if the interceptor fails to start (keeps stats/quotas/alerts alive); logging uses `eprintln!`
  (the installer registers an event-log source, but nothing writes to it); `followLine` PC
  limits are stored without enforcement.
- **REST HTTPS listener prefixes** are accepted by options but not served (needs HTTP.sys /
  `netsh http add sslcert` TLS termination); plain HTTP loopback and remote HTTP work.
- **Packaging:** `scripts/build-release.ps1` assembles `dist/` with WinDivert 2.2.2 x64 files,
  `mcp.md` and the PowerShell install/uninstall scripts; there is no Inno Setup `.iss` installer
  and no ARM64 build yet.
- **MCP (new feature, not in the C# original):** `POST /mcp` answers `application/json` only
  (no SSE response stream; `GET`/`DELETE /mcp` return `405`, no sessions, no pagination, no
  list-changed notifications or `subscriptions/listen`). Auth uses the existing REST API key as
  the Bearer token rather than OAuth discovery/registration. `onl mcp` falls back to the CLI's
  REST/pipe transport when a service has no `/mcp`; against the service's `/mcp` on loopback no
  token or elevation is needed for writes, while the CLI fallback keeps the CLI's rules
  (Administrator prompt or API key for changes).
