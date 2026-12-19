# OpenNetLimit — Rust port

A Rust rewrite of [OpenNetLimit](https://github.com/SysAdminDoc/OpenNetLimit) v1.1.0 (MIT).
The original C# source is kept as a read-only reference at `OpenNetLimit-main`.

## Toolchain on this machine

- Rust 1.100.1, host `x86_64-pc-windows-gnu` (the VS 2026 install has no C++ workload, so the
  GNU toolchain is used with MinGW-w64 gcc 16.2 at `the MinGW-w64 bin folder`).
- git (MinGit) at `the Git cmd folder`.
- Add `%USERPROFILE%\.cargo\bin`, `the MinGW-w64 bin folder` and
  `the Git cmd folder` to `PATH` in new shells (already persisted to the user PATH).

```
cargo test --workspace
```

## Workspace layout

| Crate | Original project | Role |
|---|---|---|
| `crates/onl-core` | `OpenNetLimit.Core` | Models, JSON wire enums, rule matching, utilities, IPC protocol, update version logic |
| `crates/onl-engine` | `OpenNetLimit.Engine` | Rate limiting, rules, quotas, alerts, Ask mode, flow tracking, monitoring & WinDivert interception |
| `crates/onl-service` | `OpenNetLimit.Service` | Windows service host, SQLite history, state files, named-pipe IPC, REST API, plugins, GeoIP/VirusTotal |
| `crates/onl-cli` | `OpenNetLimit.CLI` (`onl.exe`) | CLI client over the named pipe / REST API |
| `crates/onl-ui` | `OpenNetLimit.UI` | Desktop dashboard |

## Porting status

### Done (building, tested)

- **onl-core**: all models (`BandwidthRule`, `QuotaConfig`, `RuleSchedule`, `WholePcLimit` strict
  parser, `ProcessTrafficInfo`, `ConnectionInfo`/`FlowKey`, `NetworkState`, Ask mode, alerts,
  GeoIP/VirusTotal/plugin models, snapshots), JSON enum helper (names or numbers in, numbers out),
  `ProcessNames`, `WildcardMatcher`, `WindowsFolders`, `ByteFormatting`, `EnvHelper`, IPC command
  sets, update-check version/state logic.
- **onl-engine / rate limiting**: `TokenBucket`, `FairShare`, `PcLimitScope`,
  `ProcessRateLimiter` (per-app limits, whole-PC limit with weighted fair shares, debt carry-over).
- **onl-engine / rules**: `RuleEngine` (validation, priority ordering, undo/removed persistence,
  import/export, file format compatible with `rules.json`/`rules.removed.json`), `QuotaTracker`
  (daily/weekly/monthly periods, warnings, exceed actions, network-scoped quotas, save/restore),
  `AskRules`, `AskGate`, `BandwidthAlertTracker`, `RuleReconciler`.
- **onl-engine / interception**: `FlowTracker` (incl. clock-rollback-safe forget cutoffs),
  `PacketScheduler` (pacer thread, batched sends, staged epochs, per-direction lanes),
  `WinDivertAddress`, `PacketEndpoints`, `OsSocketTable` (IP Helper TCP/UDP owner tables),
  `SocketOwners` (adopting pre-existing sockets, System-PID resolution, forget cutoffs).
- **onl-engine / monitoring**: `ProtectedProcesses`, `TrafficMonitor` (rates, snapshots, usage
  deltas, exited-process folding, held-process PID-reuse protection, Block-rule status),
  `HeldProcess` (Win32 process holds), `ProcessToken` (SID evaluation + cache), `ProcessImage` +
  Appx package lookup, `ServiceHosts` (SCM enumeration, fast refresh), `NlmNetworks` /
  `NetworkWatcher` (Network List Manager COM reader + polling), `ConnectionLogger`, and the
  service-host / traffic-usage traits.

### Remaining

1. **Monitoring (small)**: `DnsResolver`/`DnsDomainCache`/`DnsResponseParser` (DNS-over-UDP name
   learning for domain rules and remote host names). `ServiceHosts` currently refreshes on its
   timer instead of watching each svchost's exit handle, and `NlmNetworks` polls instead of
   subscribing to COM connection-point events.
2. **Interception & packet loop**: WinDivert FFI (`WinDivertOpen/RecvEx/SendEx/Shutdown`), packet
   parsing/classification, `WinDivertInterceptor` (the ~1,200-line packet loop, Ask-mode packet
   holding, unowned traffic), `DriverPreflight`, `DriverUnloader`, `WinDivertDriverService`,
   VPN/tunnel adapters, route hops, port tunnels, transition servers, Windows VPN servers.
3. **Service**: Windows service host + `EngineWorker` + `PeriodicMaintenanceRunner`,
   `StateFileStore`, `TrafficStatsDb` (SQLite `traffic.db`), `PipeServer` (named pipe + ACLs),
   `RestApiServer`/`RestApiRouter` + options/key store (DPAPI) + rate limits,
   `EngineLifecycleController`, `PluginManager`, GeoIP resolver, VirusTotal verifier.
4. **CLI** (`onl.exe`): argument parsing, pipe transport, all commands including `selftest`,
   `diagnose`, `pause`/`resume`, `api-key`, stats, ask mode.
5. **UI**: toolkit choice (Slint / iced / egui / Tauri), dashboard, rules editor, history charts,
   Ask prompt window, setup wizard, tray icon/notifications, themes, English/Spanish/Chinese.
6. **Packaging**: Inno Setup installer, service install/uninstall scripts, WinDivert driver files
   (`WinDivert.dll`, `WinDivert64.sys`) next to the service binary, side-by-side validation.

## Compatibility notes

- JSON is camelCase; enums serialize as their original numeric values and accept names or numbers
  on input. `BandwidthRule` ids remain UUIDs; duplicate-id derivation reproduces the original
  .NET GUID byte order + SHA-256 scheme.
- `rules.json` uses `{ "version": 1, "rules": [...] }`; removed-rule undo entries live in
  `rules.removed.json`.
- Timestamps use chrono `DateTime<Utc>` (RFC 3339), dates `NaiveDate`, times `TimeOfDay`
  (`HH:mm:ss`).
