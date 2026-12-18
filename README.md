# landlock

Pure-Dart Linux process self-sandboxing library (`sdk: ^3.3.0`) built on the Linux kernel's unprivileged **Landlock** Linux Security Module (LSM).

`package:landlock` lets 64-bit Linux Dart servers and CLI tools (`x86_64` and `arm64`, across both `glibc` and `musl`) drop their own filesystem, TCP network, and IPC privileges at runtime—without root privileges, external wrapper binaries, C/Rust compilers, or native build hooks (`hook/build.dart`). On macOS, Windows, Web/Wasm (`dart2js` and `dart2wasm`), gVisor, and pre-7.0 Linux kernels, the library compiles cleanly and returns typed `LandlockUnsupported` outcomes.

---

## Requirements & Platform Matrix

| Target Platform | Compile & Unit Tests | Live Kernel Enforcement | Behavior |
| :--- | :--- | :--- | :--- |
| **Linux 7.0+ (`x86_64`, `arm64`, Landlock ABI v8+)** | Supported | **Enforced (`TSYNC`)** | Atomically restricts all Dart VM worker, `Isolate`, and `dart:io` threads |
| **Linux 5.13–6.19 (Landlock ABI v1–v7)** | Supported | Not enforced | `probe()` reports `abiVersion: 1..7` (`canEnforceTsync: false`); `tryEnforce()` returns `LandlockUnsupported(abiVersionTooOld)` |
| **Linux without Landlock / gVisor / `seccomp`-blocked** | Supported | Not enforced | `tryEnforce()` returns `LandlockUnsupported` (`kernelUnsupported`, `lsmDisabled`, or `blockedBySeccomp`) |
| **macOS, Windows, Web/Wasm, 32-bit or RISC-V Linux** | Supported | Not enforced | `tryEnforce()` returns `LandlockUnsupported` (`unsupportedOs` or `unsupportedArchitecture`) |

### Why Linux 7.0+ (Landlock ABI v8 `TSYNC`) Is Required for Dart

Unlike single-threaded C programs, the Dart VM spawns background worker threads and dedicated `dart:io` asynchronous I/O threads before `main()` executes. On Landlock ABI v1–v7 (Linux 5.13–6.19), `landlock_restrict_self(2)` restricted only the single calling OS thread—leaving `await File(...).readAsString()` and rescheduled `Isolate` tasks unsandboxed.

Landlock **ABI v8** (mainline **Linux 7.0+**) introduces `LANDLOCK_RESTRICT_SELF_TSYNC`, which propagates a Landlock domain and `no_new_privs` atomically across **all** sibling OS threads in the process. `package:landlock` requires ABI v8+ for enforcement and never falls back to unsafe single-thread sandboxing.

---

## Quickstart: Post-Startup HTTP Server Privilege Drop

A common pattern for Dart AOT backend servers (`package:shelf`, `dart:io` `HttpServer`) is to read startup configuration/secrets, close those startup descriptors, bind listening sockets, and then lock down the process before serving untrusted traffic:

```dart
import 'dart:convert';
import 'dart:io';

import 'package:landlock/landlock.dart';

Future<void> main() async {
  // 1. Boot: load secrets/config, close file handles, and bind listening port.
  final server = await HttpServer.bind(InternetAddress.anyIPv4, 8080);

  // 2. Build an explicit ABI v8 policy at a quiescent startup checkpoint.
  final policy = Landlock.abiV8()
    ..allowReadDirs(['/srv/public'])
    ..allowReadDirs(
      ['/etc/ssl/certs', '/usr/share/ca-certificates'],
      ifExists: true,
    )
    ..allowReadFiles(
      ['/etc/resolv.conf', '/etc/hosts', '/etc/gai.conf'],
      ifExists: true,
    )
    ..allowReadWriteDirs(['/tmp/uploads'])
    ..denyBindTcp()
    ..isolateIpc();

  // 3. Progressive hardening across dev laptops and Linux fleets:
  final outcome = policy.tryEnforce();
  switch (outcome) {
    case LandlockEnforced(:final snapshot):
      stdout.writeln('Sandbox active: ${jsonEncode(snapshot.toMap())}');
    case LandlockPartiallyEnforced(:final snapshot, :final effectiveAbiVersion):
      stdout.writeln(
        'Sandbox active (ABI v$effectiveAbiVersion): ${jsonEncode(snapshot.toMap())}',
      );
    case LandlockUnsupported(:final reason, :final message):
      stderr.writeln('Sandbox skipped (${reason.code}): $message');
  }

  // Use policy.enforce() instead of tryEnforce() when Linux 7.0+ enforcement is mandatory.
  await for (final request in server) {
    request.response
      ..write('OK')
      ..close();
  }
}
```

See `example/probe.dart` and `example/http_server_sandbox.dart` for runnable examples.

---

## Choosing Between `enforce()`, `tryEnforce()`, and `validate()`

`Landlock.abiV8()` returns a reusable, non-destructive `LandlockBuilder` supporting three terminal methods:

| Method | Mutates Process? | Unsupported Host / Kernel `< 7.0` | Missing Required Path / Invalid Rule | Typical Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **`enforce()`** | **Yes** (irreversible, all threads) | Throws `LandlockUnsupportedException` | Throws `LandlockPathException` / `LandlockNetException` / `LandlockSyscallException` | Fail-closed production Linux 7.0+ deployments |
| **`tryEnforce()`** | **Yes** when supported; **No** if unsupported | Returns `LandlockUnsupported` | Throws `LandlockPathException` / `LandlockNetException` / `LandlockSyscallException` | Mixed macOS/Windows dev laptops and pre-7.0 + 7.0+ fleets |
| **`validate()`** | **Never** (closes `rulesetFd` without `restrict_self`) | Returns `LandlockUnsupported` | Throws `LandlockPathException` / `LandlockNetException` / `LandlockSyscallException` | Unit tests (`dart test`) and canary preflight checks |

> **Warning:** Never call `enforce()` or `tryEnforce()` directly inside a `dart test` process on a Linux 7.0+ machine—`landlock_restrict_self` is permanent and will sandbox the `dart test` runner itself. Use `validate()` for in-process policy verification in unit tests, and spawn short-lived child processes (`Process.run`) when testing post-sandbox `EACCES` behavior.

---

## Independent Opt-In Dimensions

Every dimension in `Landlock.abiV8()` starts **untouched** (unrestricted) until opted into:

1. **Filesystem (`handled_access_fs`)**
   - `restrictFilesystem()` — Deny all filesystem opens/mutations unless explicitly allowed.
   - `allowReadDirs(paths, {followSymlinks, ifExists})` — Read and list directory hierarchies (`readFile | readDir`).
   - `allowReadWriteDirs(paths, {allowRefer = false, allowSymlinks = false, followSymlinks, ifExists})` — Narrow read-write directory access (includes `truncate`; disables cross-directory `refer` and `makeSym` by default).
   - `allowReadExecuteDirs(paths, {followSymlinks, ifExists})` — Read, list, and execute binaries/shared libraries (`readFile | readDir | execute`).
   - `allowReadFiles(paths, ...)` / `allowReadWriteFiles(paths, {allowIoctlDev = false, ...})` / `allowExecuteFiles(paths, ...)` — Non-directory file and character-device rules (such as `/dev/null`).
   - `allowPath(path, access, ...)` — Custom `FsAccess` mask; automatically strips directory-only bits when `path` resolves to a non-directory inode.
2. **Inbound TCP (`BIND_TCP`)**
   - `denyBindTcp()` — Block all future `ServerSocket.bind` / `HttpServer.bind` calls while leaving outbound TCP untouched.
   - `allowBindTcp([8080, 8443])` — Allow binding specific ports (`1..65535`).
   - `allowBindEphemeralTcp()` — Allow binding port `0` (ephemeral port assignment).
3. **Outbound TCP (`CONNECT_TCP`)**
   - `denyConnectTcp()` — Block all outbound TCP `connect(2)` calls while leaving inbound `BIND_TCP` untouched.
   - `allowConnectTcp([443, 5432])` — Allow outbound TCP connections only to specific destination ports (`1..65535`).
   - `denyAllTcp()` — Shorthand for `denyBindTcp()` + `denyConnectTcp()`.
4. **IPC Scope (`scoped`)**
   - `isolateIpc([IpcScope.allAbiV8])` — Blocks connecting to abstract `AF_UNIX` sockets (`IpcScope.abstractUnixSocket`) and sending POSIX signals (`IpcScope.signal`) outside the current Landlock domain.
5. **Kernel Audit Policy**
   - `withAuditPolicy(AuditPolicy(...))` — Configures Landlock ABI v7+ `LANDLOCK_RESTRICT_SELF_LOG_*` flags (defaults to `AuditPolicy.kernelDefault`).

### Landlock ABI v1–v8 Feature Matrix

| Landlock ABI | Mainline Linux | Kernel Capability | `Landlock.probe()` | `Landlock.abiV8()` Enforcement |
| :--- | :--- | :--- | :--- | :--- |
| **v1** | 5.13 | Base filesystem `PATH_BENEATH` rules | `abiVersion: 1` | `LandlockUnsupported(abiVersionTooOld)` |
| **v2** | 5.19 | Cross-directory file `REFER` (`rename` / `link`) | `abiVersion: 2` | `LandlockUnsupported(abiVersionTooOld)` |
| **v3** | 6.2 | File `TRUNCATE` (`O_TRUNC` / `ftruncate`) | `abiVersion: 3` | `LandlockUnsupported(abiVersionTooOld)` |
| **v4** | 6.7 | TCP `BIND_TCP` and `CONNECT_TCP` port rules | `abiVersion: 4` | `LandlockUnsupported(abiVersionTooOld)` |
| **v5** | 6.10 | Device `IOCTL_DEV` filtering | `abiVersion: 5` | `LandlockUnsupported(abiVersionTooOld)` |
| **v6** | 6.12 | IPC `ABSTRACT_UNIX_SOCKET` and `SIGNAL` scoping | `abiVersion: 6` | `LandlockUnsupported(abiVersionTooOld)` |
| **v7** | 6.15 | `LANDLOCK_RESTRICT_SELF_LOG_*` audit flags & errata mask | `abiVersion: 7` | `LandlockUnsupported(abiVersionTooOld)` |
| **v8** | **7.0+** | **`LANDLOCK_RESTRICT_SELF_TSYNC` (multithreaded sync)** | `abiVersion: 8, canEnforceTsync: true` | **Supported (`LandlockEnforced`)** |

---

## Six Landlock ABI v8 Threat-Model Boundaries

Review these six kernel behaviors carefully when designing a sandbox policy:

1. **Pre-existing open file descriptors are exempt:** Landlock enforces filesystem checks at `open(2)` time and does not restrict `read`, `write`, `mmap`, or directory listing on descriptors opened prior to `enforce()`. Always `.close()` startup secret and configuration files before enforcing.
2. **Outbound pathname UNIX sockets and UDP are unconfined in ABI v8:** Prior to Landlock ABI v9 (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`), filesystem restrictions plus `IpcScope.abstractUnixSocket` do **not** block `connect(2)` to existing pathname UNIX domain sockets (such as `/var/run/docker.sock`, whereas creating a new socket via `bind(2)` is governed by `FsAccess.makeSock`). Similarly, TCP rules do **not** restrict UDP (`RawDatagramSocket`, DNS-over-UDP, QUIC) or `AF_VSOCK`.
3. **`/proc` memory and environment secret exposure:** Never grant writable access to `/proc` or `'/'`. In Linux, `/proc/self/mem` and `/proc/thread-self/mem` use `FOLL_FORCE` and can overwrite read-only executable `.text` pages, while `/proc/self/environ` exposes startup environment secrets.
   - To read `ProcessInfo.currentRss` safely, grant narrow file access: `allowReadFiles(['/proc/self/statm', '/proc/self/status'])`.
   - Note: if a sandboxed process spawns a *new Dart VM/AOT subprocess* via `execve(2)` on `glibc` Linux, `glibc`'s `pthread_getattr_np` reads `/proc/self/maps` during child VM initialization (whereas standard C utilities like `/usr/bin/git` do not).
4. **Inode pinning across atomic file rotations:** `O_PATH` rules bind to the **inode** resolved at setup time, not the pathname string. If an external agent rotates a file via atomic `rename(2)` or Kubernetes swaps a `ConfigMap`/`Secret` `..data` symlink (common for `/etc/resolv.conf`, hot-reloaded TLS certificates, and SQLite WAL sidecars), opening the newly created inode will fail with `EACCES` unless the **parent directory** is allowed via `allowReadDirs` / `allowReadWriteDirs`.
5. **Ephemeral port `0` permits listening sockets:** Because Landlock hooks `bind(2)` rather than `listen(2)`, calling `allowBindEphemeralTcp()` (port `0`) permits `ServerSocket.bind(address, 0)` listeners in addition to explicit client ephemeral port binds.
6. **`AuditPolicy` log-suppression caveats:** Setting `AuditPolicy(logSameExec: false)` on a server that denies `FsAccess.execute` suppresses all kernel Landlock denial audit records generated by the server binary itself (prefer `allowReadFiles(['/etc/gai.conf'], ifExists: true)` to silence benign `libc` probes instead). In multi-stage stacked policies, setting `logSubdomains: false` in an outer domain permanently mutes kernel audit logs for all inner domains.

---

## Container Filesystem & Symlink Notes

- **Symlink target hierarchies (`Debian` / `Ubuntu` TLS certificates):** Symbolic links *inside* an allowed directory that resolve *outside* that directory require allowing both hierarchies. On Debian, Ubuntu, Chiselled Ubuntu, and Google Distroless `base`/`cc`, `/etc/ssl/certs` contains symlinks into `/usr/share/ca-certificates` (or `/etc/ssl/certs/ca-certificates.crt`); grant `allowReadDirs(['/etc/ssl/certs', '/usr/share/ca-certificates'], ifExists: true)`.
- **Cross-architecture optional directories (`ifExists: true`):** Pass `ifExists: true` for architecture- or distro-dependent paths such as `/lib64` (present on `x86_64` `glibc`, absent on `arm64` or Alpine `musl`). `ifExists: true` skips **strictly** `ENOENT` (`errno == 2`) and records skipped paths in `snapshot.skippedOptionalPaths`; malformed paths (`ENOTDIR`) and permission errors (`EACCES`) still fail fast with `LandlockPathException`.
- **Cross-directory atomic renames (`allowRefer`):** When `allowReadWriteDirs` is called with default `allowRefer: false`, `rename(2)` between two different subdirectories fails with `EXDEV` (`errno == 18`). Enable `allowRefer: true` on a dedicated workspace tree when atomic cross-subdirectory temp-file renames are required, and avoid enabling `allowRefer: true` simultaneously on `/tmp` and sensitive application data directories in the same ruleset layer.
- **Diagnosing `EACCES` in minimal containers:** Log `jsonEncode(outcome.snapshot.toMap())` at startup. Each `applied_paths` entry records `dev_major`, `dev_minor`, `inode`, and `effective_access_formatted`, allowing you to compare the pinned startup inode against rotated container files (`stat -c '%d:%i %n'`) even when host `auditd` (`AUDIT_LANDLOCK_ACCESS`, audit type `1423`) is inaccessible from inside the container.

---

## License

Apache License 2.0 — Copyright 2026 Dropbear Software. See `LICENSE`.
