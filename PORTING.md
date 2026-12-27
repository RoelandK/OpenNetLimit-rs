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
| `crates/onl-core` | `OpenNetLimit.Core` | Complete: models, JSON wire enums, rule matching, `WholePcLimit` strict parser, helpers, IPC command sets, update version logic |
| `crates/onl-engine` | `OpenNetLimit.Engine` | Complete: `TokenBucket`, `FairShare`, `PcLimitScope`, `ProcessRateLimiter`, `RuleEngine`, `QuotaTracker`, `RuleReconciler`, `AskGate`, `AskRules`, `BandwidthAlertTracker`, `FlowTracker`, `TrafficMonitor` (+ held-process PID-reuse protection), `HeldProcess`, `ProcessToken`, `ProcessImage`, `ServiceHosts` (SCM), `NetworkWatcher`/`NlmNetworks` (COM), DNS resolver/cache/parser, `ConnectionLogger`, `PacketScheduler`, `SocketOwners`, `OsSocketTable`, WinDivert FFI + `WinDivertInterceptor`, `DriverPreflight`, `DriverUnloader`, `WindowsDriverService`, `TunnelAdapters`, `RouteHops`, `LookupPortTunnels`, `TransitionServers`, `WindowsVpnServers` |
| `crates/onl-service` | `OpenNetLimit.Service` | Complete: `EngineHost` (`ServiceBackend`), Windows service host + console mode (`onl-service.exe`), state files (`rules.json`, `rules.removed.json`, `alerts.json`, `quotas.json`, `pc-limit.json`, `ask-mode.json`, `last-error.txt`, stay-paused marker), SQLite `traffic.db`, named-pipe server with admin checks, REST API router/server + API-key protection (DPAPI), plugins/webhooks, GeoIP (FreeIPAPI), VirusTotal, control-plane/lifecycle/pause-resume logic |
| `crates/onl-cli` | `OpenNetLimit.CLI` (`onl.exe`) | Complete: full command set, Win32 named-pipe transport, API-key commands, `selftest`, `diagnose` (redacted zip), exit codes |
| `crates/onl-ui` | `OpenNetLimit.UI` | Complete desktop app on eframe/egui 0.38 + egui_plot + rfd: real-time table with inline limits/Block/priority, connections, Ask mode, whole-PC limit card, rules editor + alerts, history charts + CSV export, settings (pause for games, diagnose, update toggle, language, theme), first-run wizard, demo fallback, pinned ("sticky") processes that stay at the top in pin order plus a whole-overview "Pin list" freeze (saved in `process-pins.txt` / `process-list-pin.txt`; explicit column sorts still apply and keep pinned apps on top), notification-area icon (the original OpenNetLimit.ico, also set as the window/taskbar icon) with minimize-to-tray, Show / Pause / Resume / Stay paused / Exit menu and live tooltips; tests cover the pure view-model logic |
| `crates/onl-mcp` | (new) | MCP server for AI agents: 26 tools, 5 resources, 4 prompts; legacy handshake revisions `2024-11-05`..`2025-11-25` and stateless `2026-07-28` (`server/discover`, per-request `_meta`, `resultType`, HTTP header validation `-32020`/`-32022`). Served over stdio by `onl mcp` (proxies to the service's `/mcp`, falling back to the CLI's REST/pipe transport for services without `/mcp`) and over Streamable HTTP by the service's `POST /mcp`. Security: loopback (`127.0.0.1`/`::1`) requests need no token; all other clients must send the API key token (Bearer or `X-OpenNetLimit-Key`) on every call; 401 carries `WWW-Authenticate: Bearer`, 403 when no key is configured. See `docs/mcp.md` |

Tests: **707 passing** (`cargo test --workspace`).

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

## Remaining gaps / TODOs

- **1.3.1 backport in progress:** landed so far are the rule model additions (`PortFilter`
  ranges and lists, `TrafficScope`, `note`, multi-stretch schedules, the `limitEachProcess`,
  `includeChildren` and `skipPcLimit` flags, and their validation), the filled full-minute live
  chart, remembered sort column, `onl help` exit code, the History tab (ranges, internet/local
  totals, Top apps) and Rules tab layout, and the update check pointed at this repository.
  Still to port: shared per-app limits across processes and packet pacing/fairness, wire-size
  whole-PC accounting with ACKs, TLS-SNI domain matching, enforcement of the new rule fields,
  security/service hardening (ProgramData ACLs, installing into Program Files, API host and pipe
  checks, backup/restore), CLI parity (speed parsing, strict arguments, new subcommands), UI
  polish (toasts with Undo, rule form sections, per-app icons, text size, connection log,
  profiles and auto-pause) and the in-app updater.
- **Not exercised live here (needs elevation + service install):** real WinDivert handle
  open/packet loop, driver unload/reload, SCM control of the installed Rust service, default
  `\\.\pipe\OpenNetLimit` from the Rust service, and UI interaction against a live engine. All
  pure logic is unit-tested and the binaries build and start.
- **REST HTTPS listener prefixes** are accepted by options but not served (needs HTTP.sys /
  `netsh http add sslcert` TLS termination); plain HTTP loopback and remote HTTP work.
- **UI:** tray balloon notifications and single-instance guard are not implemented (the tray
  icon itself, minimize-to-tray, tooltips and the Show/Pause/Resume/Stay paused/Exit menu are);
  diagnostics bundle is a JSON file rather than a zip; the update check asks this repository's
  GitHub releases (`RoelandK/OpenNetLimit-rs`, not the original project's) through PowerShell
  once a day and only offers a newer tag (cached answers from the original repository are
  ignored); the tray icon uses the generic Windows application icon.
- **Service:** the C# `RunPipeServer` crash-restart backoff and the driver signature-expiry
  check are not ported (WinDivert preflight covers driver/signing failures); maintenance runs
  even if the interceptor fails to start (keeps stats/quotas/alerts alive); logging uses
  `eprintln!` (no Windows Event Log source).
- **Monitoring:** `ServiceHosts` refreshes on its timer and on fast-refresh rather than watching
  each svchost's exit handle; `NlmNetworks` polls every 4 seconds instead of subscribing to COM
  connection-point events.
- **Packaging:** `scripts/build-release.ps1` assembles `dist/` with WinDivert 2.2.2 x64 files,
  `mcp.md` and PowerShell install/uninstall scripts; there is no Inno Setup `.iss` installer yet.
- **MCP (new feature, not in the C# original):** `POST /mcp` answers `application/json` only
  (no SSE response stream; `GET`/`DELETE /mcp` return `405`, no sessions, no pagination, no
  list-changed notifications or `subscriptions/listen`). Auth uses the existing REST API key as
  the Bearer token rather than OAuth discovery/registration. `onl mcp` falls back to the CLI's
  REST/pipe transport when a service has no `/mcp`; against the service's `/mcp` on loopback no
  token or elevation is needed for writes, while the CLI fallback keeps the CLI's rules
  (Administrator prompt or API key for changes).
