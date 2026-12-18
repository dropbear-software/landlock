## 1.0.0

- Initial release of `package:landlock` (`sdk: ^3.3.0`), a zero-C-compiler pure-Dart Linux Landlock LSM self-sandboxing library for 64-bit `x86_64` and `arm64` Linux (`glibc` and `musl`).
- Added `Landlock.probe()` for uncached capability detection across Landlock ABI v1–v8+ (`LANDLOCK_CREATE_RULESET_VERSION` and `LANDLOCK_CREATE_RULESET_ERRATA`).
- Added `Landlock.abiV8()` reusable policy builder enforcing whole-VM thread synchronization via `LANDLOCK_RESTRICT_SELF_TSYNC` (mainline Linux 7.0+) across four independent opt-in dimensions:
  - Filesystem (`restrictFilesystem`, `allowReadDirs`, `allowReadWriteDirs`, `allowReadExecuteDirs`, `allowReadFiles`, `allowReadWriteFiles`, `allowExecuteFiles`, `allowPath`) with `SYS_openat2` (`O_PATH | O_CLOEXEC`, optional `RESOLVE_NO_SYMLINKS`) and `SYS_statx` inode verification.
  - Inbound TCP `bind(2)` (`denyBindTcp`, `allowBindTcp`, `allowBindEphemeralTcp`).
  - Outbound TCP `connect(2)` (`denyConnectTcp`, `allowConnectTcp`, `denyAllTcp`).
  - IPC scoping (`isolateIpc` for `IpcScope.abstractUnixSocket` and `IpcScope.signal`) and `AuditPolicy` (`withAuditPolicy`).
- Added explicit terminal methods: fail-closed `enforce()`, progressive `@useResult tryEnforce()`, and non-mutating dry-run `@useResult validate()` for `dart test` suites, returning structured `LandlockPolicySnapshot` diagnostics and typed `LandlockException` subclasses.
- Added safe `LandlockUnsupported` fallbacks across macOS, Windows, Web/Wasm (`dart2js` and `dart2wasm`), gVisor, and pre-7.0 Linux kernels.
