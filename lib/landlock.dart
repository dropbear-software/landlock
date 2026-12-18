/// Pure-Dart Linux Landlock LSM self-sandboxing library (`x86_64` and `arm64`, Linux 7.0+ `TSYNC`).
///
/// Use [Landlock.probe] to inspect kernel Landlock support and [Landlock.abiV8]
/// to construct a reusable [LandlockBuilder] policy across four independent,
/// opt-in dimensions:
///
/// 1. **Filesystem** ([LandlockBuilder.restrictFilesystem],
///    [LandlockBuilder.allowReadDirs], [LandlockBuilder.allowReadWriteDirs],
///    [LandlockBuilder.allowReadExecuteDirs], [LandlockBuilder.allowReadFiles],
///    [LandlockBuilder.allowReadWriteFiles],
///    [LandlockBuilder.allowExecuteFiles], [LandlockBuilder.allowPath]).
/// 2. **Inbound TCP `bind(2)`** ([LandlockBuilder.denyBindTcp],
///    [LandlockBuilder.allowBindTcp], [LandlockBuilder.allowBindEphemeralTcp]).
/// 3. **Outbound TCP `connect(2)`** ([LandlockBuilder.denyConnectTcp],
///    [LandlockBuilder.allowConnectTcp], [LandlockBuilder.denyAllTcp]).
/// 4. **IPC Scoping** ([LandlockBuilder.isolateIpc]).
///
/// ## Multithreaded Dart VM Requirement (Linux 7.0+ / ABI v8 `TSYNC`)
///
/// Because the Dart VM spawns background worker and `dart:io` thread pools
/// before `main()` runs, single-thread `landlock_restrict_self` on older Linux
/// 5.13..6.19 kernels (ABI v1..v7) leaves asynchronous file I/O and rescheduled
/// `Isolate` tasks unsandboxed. [LandlockBuilder.enforce] and
/// [LandlockBuilder.tryEnforce] therefore require Landlock ABI v8+
/// (`LANDLOCK_RESTRICT_SELF_TSYNC`, mainline Linux 7.0+) and never fall back to
/// single-thread restriction.
///
/// ## Six Landlock ABI v8 Kernel Threat-Model Boundaries
///
/// 1. **Pre-existing open file descriptors are exempt:** Landlock enforces
///    access at `open(2)` time and does not restrict `read`, `write`, or `mmap`
///    on descriptors opened before [LandlockBuilder.enforce]. Always close
///    startup secret and configuration file handles before enforcing.
/// 2. **Outbound pathname UNIX sockets and UDP are unconfined in ABI v8:**
///    Prior to Landlock ABI v9, filesystem rules plus
///    [IpcScope.abstractUnixSocket] do not block `connect(2)` to existing
///    external pathname UNIX domain sockets (such as `/var/run/docker.sock`),
///    and TCP rules do not restrict UDP (`RawDatagramSocket`, QUIC, DNS over
///    UDP) or `AF_VSOCK`.
/// 3. **`/proc` memory and environment exposure:** Never grant writable access
///    to `/proc` or `'/'` (`/proc/self/mem` and `/proc/thread-self/mem` can
///    overwrite read-only executable pages, and `/proc/self/environ` exposes
///    startup secrets). If `ProcessInfo.currentRss` is needed, allow only
///    `allowReadFiles(['/proc/self/statm', '/proc/self/status'])`.
/// 4. **Inode pinning across atomic file rotations:** `O_PATH` rules pin the
///    startup **inode**, not the path string. Files rotated via `rename(2)` or
///    Kubernetes `ConfigMap`/`Secret` symlink swaps (`/etc/resolv.conf`,
///    hot-reloaded TLS certificates, SQLite WAL sidecars) require allowing
///    their parent directory via `*Dirs`.
/// 5. **Ephemeral port `0` permits listening sockets:** Because Landlock hooks
///    `bind(2)` rather than `listen(2)`, [LandlockBuilder.allowBindEphemeralTcp]
///    also permits `ServerSocket.bind(address, 0)` listeners.
/// 6. **[AuditPolicy] log-suppression caveats:** Disabling
///    [AuditPolicy.logSameExec] suppresses all kernel Landlock denial audit
///    records emitted by the current executable, and disabling
///    [AuditPolicy.logSubdomains] permanently mutes audit logs for all future
///    nested child Landlock domains stacked in the same process.
library;

export 'src/bitmasks.dart';
export 'src/builder.dart';
export 'src/constants.dart';
export 'src/exceptions.dart';
export 'src/outcomes.dart';
export 'src/snapshot.dart';
