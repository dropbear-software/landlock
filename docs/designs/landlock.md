# `package:landlock` — Pure-Dart Linux Self-Sandboxing Library

*   **Author:** mark
*   **Status:** Draft
*   **Date:** 2026-12-17

--------------------------------------------------------------------------------

## Overview

`package:landlock` is a pure-Dart library (`sdk: ^3.3.0`) that allows 64-bit Linux Dart applications (`x86_64` and `arm64`) to drop their own filesystem, Transmission Control Protocol (TCP) network, and Inter-Process Communication (IPC) privileges at runtime without root access, external wrapper binaries, or a C compiler. It builds directly on **Landlock**, an unprivileged Linux Security Module (LSM) built into the Linux kernel that lets any process place permanent, kernel-enforced access restrictions on itself and its future child processes. This design replaces the repository's initial unimplemented `dart create` package scaffold (`sdk: ^3.14.0` with placeholder `Awesome` files).

The package targets two main audiences:

1.  **Backend server authors** running Ahead-of-Time (AOT) compiled Dart services (such as `package:shelf` HTTP servers in minimal Chiselled Ubuntu, Google Distroless `base`/`cc`, or Alpine Linux containers) who need to read startup secrets, load Transport Layer Security (TLS) certificates, and bind listening sockets during initialization—and then revoke access to configuration directories, system executables, and future port bindings before serving untrusted network requests.
2.  **Command-line interface (CLI) tool authors** distributing cross-platform Dart packages on `pub.dev` who want kernel-enforced sandboxing on supported Linux hosts while compiling and returning typed `LandlockUnsupported` outcomes on macOS, Windows, Web/WebAssembly (Wasm), and older Linux kernels.

--------------------------------------------------------------------------------

## The Problem

### Limits of Current Practice in Dart

Today, Dart server and CLI developers rely on external container or supervisor sandboxes—such as Docker security profiles, Kubernetes `readOnlyRootFilesystem` and `NetworkPolicy`, `systemd` unit directives, or wrapper tools like `bubblewrap` (`bwrap`). While outer container isolation restricts what the container as a whole can access, it cannot solve the **initialization-versus-serving privilege gap**:

*   **Startup secrets remain exposed during request handling:** A Dart HTTP server often needs filesystem access to startup configuration files, TLS private keys, or database credentials, and needs permission to bind listening TCP ports during startup initialization. Under an outer container policy, any file or port grant needed at startup remains available for the entire lifetime of the server. If a request handler later suffers a path-traversal bug, Server-Side Request Forgery (SSRF), or arbitrary code execution vulnerability, the attacker inherits every startup permission.
*   **Multithreaded runtime hazard on older Landlock interfaces:** Unlike single-threaded C programs, the Dart Virtual Machine (VM) spawns a background pool of operating system threads and dedicated asynchronous file input/output (`dart:io`) worker threads before `main()` executes. On earlier Linux kernels (Landlock Application Binary Interface [ABI] versions 1 through 7, Linux 5.13–6.19), the `landlock_restrict_self` system call restricted only the single calling operating system thread—leaving Dart's asynchronous `dart:io` worker threads and rescheduled `Isolate` tasks unsandboxed.
*   **Native build friction for `pub.dev` consumers:** Existing bindings in other ecosystems rely on C or Rust toolchains (`gcc`, `clang`, or `libpsx`). Requiring native build hooks (`hook/build.dart`) forces downstream Dart developers and Continuous Integration (CI) pipelines to install C compilers and cross-compilation toolchains just to invoke three standard C library (`libc`) entrypoints already loaded in every dynamically linked Linux Dart process.

### Proposed Solution

`package:landlock` provides a single-entrypoint, zero-C-compiler Dart library (`./lib/landlock.dart`) using Dart's Foreign Function Interface (`dart:ffi`) over three standard C library symbols (`syscall`, `close`, and `__errno_location`) already resident in the running process. To eliminate the multithreaded bypass hazard, enforcement requires **Landlock ABI v8** (mainline **Linux 7.0+**, which adds `LANDLOCK_RESTRICT_SELF_TSYNC` to propagate a Landlock domain atomically across all sibling operating system threads in the process).

The library exposes a live capability probe (`Landlock.probe()`) and a reusable, pinned policy builder (`Landlock.abiV8()`) with four independent, opt-in restriction dimensions (Filesystem, Inbound TCP `bind`, Outbound TCP `connect`, and IPC scoping) and three explicit terminal operations:

*   `enforce()` for fail-closed deployments where Linux 7.0+ sandboxing is mandatory,
*   `tryEnforce()` for progressive hardening across mixed development laptops and pre-7.0 Linux container fleets while explicitly reporting unsupported hosts instead of silently skipping enforcement, and
*   `validate()` for non-mutating kernel ruleset verification inside `dart test` suites and canary rollouts without permanently restricting the test runner process.

--------------------------------------------------------------------------------

## Goals

*   **Zero-C-toolchain distribution:** Ship a pure-Dart package (`sdk: ^3.3.0`) depending at runtime only on `package:ffi` and `package:meta`, requiring zero C/Rust compilers or native build hooks on 64-bit Linux (`x86_64` and `arm64`) across both GNU C Library (`glibc`) and `musl` (Alpine Linux) runtimes.
*   **Whole-VM thread safety:** Guarantee that every enforced policy applies atomically across all Dart VM worker threads, `Isolate`s, and `dart:io` background threads by requiring Landlock ABI v8+ (`LANDLOCK_RESTRICT_SELF_TSYNC`, mainline Linux 7.0+), refusing to fall back to unsafe single-thread enforcement on ABI v1–v7 kernels.
*   **Cross-platform compile and developer-workflow compatibility:** Compile, analyze (`dart analyze`), and run unit tests without analyzer warnings or test failures on macOS, Windows, Linux, and Web/Wasm (`dart2js` and `dart2wasm`) without `platforms:` restrictions in `./pubspec.yaml` that would penalize downstream cross-platform packages on `pub.dev`.
*   **Explicit failure and dry-run semantics:** Separate strict enforcement (`enforce()`), progressive best-effort enforcement (`@useResult tryEnforce()`), and side-effect-free kernel validation (`@useResult validate()`) so callers can distinguish unsupported pre-7.0 hosts and dry-run checks from active sandboxing and validate policies in `dart test` without restricting the test runner VM.
*   **Independent, least-privilege resource controls:** Allow callers to restrict filesystem paths, inbound TCP listening ports, outbound TCP destination ports, and IPC scopes independently—with narrow write defaults that disable cross-directory file reparenting (`REFER`) and symbolic link creation (`MAKE_SYM`) unless explicitly enabled.
*   **Container-ready runtime diagnostics:** Return structured policy snapshots (including device-qualified file inodes, applied paths, skipped optional paths, audit settings, and JSON-serializable snapshot maps) and typed exceptions so operators can diagnose runtime `EACCES` ("Permission denied") errors without needing direct access to host kernel `auditd` logs.
*   **Automated verification:** Achieve **95%+ line coverage** across all pure-Dart core modules on any host OS via an internal syscall-driver test seam, paired with a single-compile AOT subprocess integration test suite exercising real kernel enforcement on Linux 7.0+ hosts.

--------------------------------------------------------------------------------

## Non-Goals

*   **Public low-level FFI entrypoint (`./lib/raw.dart`):** v1 will not export raw Linux kernel C structs or system call wrappers as public API, avoiding semantic versioning breakage when future kernel ABIs grow struct sizes and preventing unsafe single-thread `restrict_self` calls without `TSYNC`.
*   **In-process enforcement on pre-7.0 Linux kernels (Landlock ABI v1–v7):** v1 will not implement `libpsx`-style POSIX signal injection, single-thread `Isolate` pinning, or automatic `execve` self-re-execution wrappers to work around missing `TSYNC` on older kernels.
*   **Additional Linux CPU architectures in v1:** 32-bit ARM, 32-bit x86, RISC-V (`riscv32` and `riscv64`), PowerPC, and s390x are out of scope for v1.
*   **Hardcoded Linux distribution path presets:** v1 will not ship convenience presets such as `allowSystemDnsAndTls()` because certificate store symlinks (for example `/etc/ssl/certs` pointing into `/usr/share/ca-certificates`) and resolver files differ across Debian/Ubuntu, Alpine, and Distroless images.
*   **Non-Landlock Linux sandboxing primitives:** System call filtering (`seccomp-bpf`), Linux namespaces (`unshare` / `bubblewrap`), control groups (`cgroups`), AppArmor, and Security-Enhanced Linux (SELinux) are out of scope.

--------------------------------------------------------------------------------

## Open Questions

*   None.

--------------------------------------------------------------------------------

## Critical User Journeys (CUJs)

### CUJ 1: Post-Startup Privilege Drop in a Containerized Dart HTTP Server

*   **Given**: A `package:shelf` AOT binary running inside a minimal Linux container on a Linux 7.0+ (`x86_64` or `arm64`) host. During startup, the server reads its configuration and TLS private keys, explicitly closes those startup file handles, and binds its listening `HttpServer` to TCP port `8080`.
*   **When**: Before accepting client requests, the server builds a `Landlock.abiV8()` policy that restricts the filesystem to read-only static assets under `/srv/public`, read-only DNS resolver files (`/etc/resolv.conf` and `/etc/hosts` via `allowReadFiles`, with `ifExists: true`), read-only certificate authority directories (`/etc/ssl/certs` and `/usr/share/ca-certificates` via `allowReadDirs`, with `ifExists: true`), and read-write temporary storage under `/tmp/uploads` (with cross-directory `allowRefer` disabled). The policy also denies all future TCP `bind()` calls (`denyBindTcp()`) while leaving outbound TCP `connect()` unrestricted, isolates abstract UNIX sockets and external signals, and calls `enforce()`.
*   **Then**: `enforce()` atomically applies the Landlock domain across all Dart VM and `dart:io` threads and returns a `LandlockEnforced` outcome containing the startup `LandlockPolicySnapshot`. Serving files from `/srv/public` and outbound HTTPS requests continue working, while any subsequent attempt (whether synchronous or `async` `dart:io`) to read `/etc/passwd`, execute `/bin/sh`, or bind a second TCP listener fails immediately with `EACCES`.

### CUJ 2: Progressive Hardening Across macOS Laptops and Pre-7.0 Cloud Fleets

*   **Given**: A cross-platform Dart backend team developing locally on macOS laptops and deploying the same codebase across both Ubuntu 24.04 LTS container nodes (Linux 6.8, Landlock ABI v4) and Linux 7.0+ container nodes (Landlock ABI v8).
*   **When**: Application startup constructs a `Landlock.abiV8()` policy and calls `final outcome = policy.tryEnforce();`, switching exhaustively over `LandlockEnforced`, `LandlockPartiallyEnforced`, and `LandlockUnsupported` to log structured startup diagnostics.
*   **Then**: Eager pure-Dart policy checks (such as invalid port ranges, interior NUL characters in paths, or conflicting TCP calls) execute identically on macOS, Ubuntu 24.04, and Linux 7.0+ so configuration bugs fail immediately during local development. On macOS and Ubuntu 24.04, `tryEnforce()` leaves the process untouched and returns `LandlockUnsupported` with a structured reason (`unsupportedOs` or `abiVersionTooOld` with `detectedAbiVersion: 4`); on Linux 7.0+, `tryEnforce()` enforces the sandbox VM-wide and returns `LandlockEnforced`.

### CUJ 3: Safe Policy Preflight Inside `dart test` Without Restricting the Test Runner

*   **Given**: An application developer writing unit tests for their server's production `Landlock.abiV8()` policy and running `dart test` directly on a Linux 7.0+ workstation or CI runner.
*   **When**: The unit test invokes `final check = buildServerSandboxPolicy().validate();` instead of `enforce()`.
*   **Then**: `validate()` probes kernel ABI v8+ support, creates a real kernel Landlock ruleset descriptor, opens every configured path via `SYS_openat2` (`O_PATH | O_CLOEXEC`), verifies directory versus non-directory inode types via `SYS_statx`, executes `landlock_add_rule` for every path and TCP port, closes all descriptors, and returns `LandlockValid`—without setting `no_new_privs` or restricting the `dart test` VM process so subsequent tests continue running normally.

### CUJ 4: Sandboxing a Linux Dart CLI Tool That Spawns Allowed Subprocesses

*   **Given**: A Linux Dart CLI tool running on Linux 7.0+ that processes untrusted project files in a workspace directory and needs to invoke `/usr/bin/git` without allowing arbitrary writes outside the workspace.
*   **When**: The CLI inspects `Landlock.probe()`, verifies `probe is LandlockProbeSupported && probe.canEnforceTsync`, configures `Landlock.abiV8()` with `allowReadWriteDirs([workspacePath])`, `allowReadExecuteDirs(['/usr', '/bin', '/lib', '/lib64'], ifExists: true)` (skipping `/lib64` on `arm64` or Alpine where it does not exist), `allowReadFiles(['/etc/gitconfig', '/etc/ld.so.cache'], ifExists: true)`, and `allowReadWriteFiles(['/dev/null'])`, and calls `enforce()`.
*   **Then**: `Process.run('/usr/bin/git', ['status'])` succeeds inside the inherited Landlock domain (and missing `/lib64` is recorded in `skippedOptionalPaths`), while any attempt by the CLI or its spawned `git` child process to read `~/.ssh/id_ed25519` or modify files outside `workspacePath` is blocked by the kernel with `EACCES`.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### 1. Component Boundaries & Multi-Target Isolation

`package:landlock` exposes a single public library entrypoint (`./lib/landlock.dart`) and keeps all Linux kernel constants, Foreign Function Interface (FFI) structs, and system call dispatch internal under `./lib/src/`.

To allow cross-platform packages to compile across Linux, macOS, Windows, and Web/WebAssembly (`dart2js` and `dart2wasm`) without `platforms:` restrictions in `./pubspec.yaml`, shared pure-Dart modules never import `dart:io`, `dart:ffi`, or `package:ffi`. Because `dart2wasm` exposes `dart.library.ffi == true` while `package:ffi` transitively imports `dart:io`, platform selection gates on `if (dart.library.io)` beneath a pure-Dart pipeline executor and a narrow OS-primitive `LandlockSyscallDriver` interface:

```mermaid
flowchart TD
    Pub["./lib/landlock.dart (Single Public Entrypoint)"] --> Builder["Pure-Dart Policy Builder & Validator (./lib/src/builder.dart)"]
    Pub --> Types["Public Value Types: bitmasks.dart, constants.dart, exceptions.dart, snapshot.dart, outcomes.dart"]
    Builder --> Plan["Immutable CompiledLandlockPlan (./lib/src/plan.dart)"]
    Plan --> Exec["Pure-Dart LandlockPipelineExecutor (./lib/src/backend.dart)"]
    Exec --> Seam["Internal LandlockSyscallDriver Interface (./lib/src/backend.dart)"]
    Seam -->|"dart.library.io == false (Web: dart2js & dart2wasm)"| Stub["Stub Driver (./lib/src/backend_stub.dart): LandlockUnsupported(unsupportedOs)"]
    Seam -->|"dart.library.io == true (Native VM / AOT)"| NativeGuard["FFI Driver (./lib/src/backend_ffi.dart): Abi.current() Gate"]
    NativeGuard -->|"macOS / Windows / Android / 32-bit or RISC-V Linux"| UnsupAbi["Returns unsupportedOs or unsupportedArchitecture"]
    NativeGuard -->|"Abi.linuxX64 or Abi.linuxArm64"| Libc["DynamicLibrary.process() Eager Lookup: syscall, close, __errno_location"]
    Seam -.->|"Direct import by ./test/"| Fake["Mock Syscall Driver (Tests Real Pipeline on Any OS)"]
```

*   **No `dart:io` imports anywhere in `./lib/`:** Using `if (dart.library.io)` routes both `dart2js` and `dart2wasm` to `./lib/src/backend_stub.dart`, while `./lib/src/backend_ffi.dart` uses `dart:ffi`'s `Abi.current()` to distinguish `Abi.linuxX64` and `Abi.linuxArm64` from non-Linux OSes and unsupported Linux architectures (`Abi.linuxArm`, `Abi.linuxIA32`, `Abi.linuxRiscv32`, `Abi.linuxRiscv64`).
*   **Web-safe bitwise math:** Shared bitmask operations avoid unary bitwise complement (`~`, which truncates to unsigned 32-bit values under `dart2js`) and clear bits via bounded exclusive-OR against the ABI v8 mask.
*   **Cross-platform pipeline testability:** All post-probe orchestration—`ifExists` handling, inode-type validation, non-directory bit stripping, `PR_GET_NO_NEW_PRIVS` tracking, and the `<= 2` open file-descriptor loop—lives inside pure-Dart `LandlockPipelineExecutor` above `LandlockSyscallDriver`, allowing unit tests on macOS, Windows, and pre-7.0 Linux CI to execute the production state machine directly.

### 2. Public API Surface & Type Contracts

#### Entrypoints & Reusable Builder (`Landlock` & `LandlockBuilder`)

`Landlock` acts as a static namespace with two entrypoints:

*   `static LandlockProbeResult probe()` — Live, uncached capability check (never caches results so post-startup `seccomp` filter installation is reflected; never throws on any platform). On Linux hosts with Landlock ABI `v >= 1`, `probe()` returns `LandlockProbeSupported(abiVersion: v, errataBitmask: errata, canEnforceTsync: v >= 8)` (querying `LANDLOCK_CREATE_RULESET_ERRATA` only when `v >= 7` and degrading any negative return or `v < 7` to `errataBitmask: 0`, where `errataBitmask` is the kernel's bitmask of backported Landlock behavioral fixes).
*   `static LandlockBuilder abiV8()` — Creates a reusable, non-destructive policy builder pinned to Landlock ABI v8 (`targetAbiVersion = 8`, freezing ABI v8 handled-right masks across `v1.x`). Every configuration method returns `LandlockBuilder` (`this`) to enable fluent `.` method chaining (while remaining usable with `..` cascades), and terminal methods (`validate()`, `tryEnforce()`, `enforce()`) compile an immutable plan without consuming the builder.

The builder separates policy configuration into four independent, opt-in dimensions plus audit policy:

| Dimension | Opt-In Builder Methods (all return `LandlockBuilder`) | Default State & Interaction Rules |
| :--- | :--- | :--- |
| **1. Filesystem (`handled_access_fs`)** | `restrictFilesystem()`, `allowReadDirs(paths, ...)`, `allowReadWriteDirs(paths, ...)`, `allowReadExecuteDirs(paths, ...)`, `allowReadFiles(paths, ...)`, `allowReadWriteFiles(paths, ...)`, `allowExecuteFiles(paths, ...)`, `allowPath(path, access, ...)` | Untouched unless opted in. `restrictFilesystem()` composes with `allow*` calls, and any call (including an empty iterable such as `allowReadDirs(const [])`) enables `handled_access_fs = FsAccess.allAbiV8` (deny-all filesystem except explicit rules). All path helpers accept `{bool followSymlinks = true, bool ifExists = false}`. `allowReadWriteDirs` additionally accepts `{bool allowRefer = false, bool allowSymlinks = false}`. Only `allowReadWriteFiles` additionally accepts `{bool allowIoctlDev = false}`. `*Files` helpers eagerly reject paths ending in `'/'` with `ArgumentError`. `allowPath` requires `S_IFDIR` whenever `path.endsWith('/')`; on non-directory inodes (`!S_IFDIR`), `allowPath` intersects `access` with `FsAccess.nonDirectoryMaskAbiV8` and throws `LandlockPathException` if the resulting mask is empty. |
| **2. Inbound TCP (`BIND_TCP`, net bit `0x1`)** | `denyBindTcp()`, `allowBindTcp(Iterable<int> ports)`, `allowBindEphemeralTcp()` | Untouched unless opted in (`CONNECT_TCP` remains unrestricted). `allowBindTcp(const [])` and `denyBindTcp()` both enable `BIND_TCP` handling with zero allowed ports; repeated `denyBindTcp()` calls are idempotent, while combining `denyBindTcp()` with any prior or subsequent `allowBindTcp` or `allowBindEphemeralTcp` call throws `StateError`. `allowBindTcp` requires ports in `1..65535` (`RangeError` otherwise; port `0` is dedicated to `allowBindEphemeralTcp()`, which records `0` in `allowedBindTcpPorts`). Bind ports are deduplicated independently of connect ports. |
| **3. Outbound TCP (`CONNECT_TCP`, net bit `0x2`)** | `denyConnectTcp()`, `allowConnectTcp(Iterable<int> ports)`, `denyAllTcp()` | Untouched unless opted in (`BIND_TCP` remains unrestricted). `allowConnectTcp(const [])` enables `CONNECT_TCP` handling with zero allowed ports; repeated `denyConnectTcp()` calls are idempotent, while combining `denyConnectTcp()` with `allowConnectTcp` throws `StateError`. Ports must be in `1..65535` (`RangeError` on `0` or out-of-bounds). Connect ports are deduplicated independently of bind ports. `denyAllTcp()` invokes `denyBindTcp()` and `denyConnectTcp()`. |
| **4. IPC Scope (`scoped`)** | `isolateIpc([IpcScope scopes = IpcScope.allAbiV8])` | Untouched unless opted in. `IpcScope.abstractUnixSocket` (`0x1`) blocks connecting to abstract `AF_UNIX` sockets created outside the Landlock domain; `IpcScope.signal` (`0x2`) blocks sending POSIX signals to processes outside the domain. Rejects `IpcScope.none` with `ArgumentError`; multiple calls union their masks. |
| **Audit Logging (ABI v7+ flags)** | `withAuditPolicy(AuditPolicy policy)` | Defaults to `AuditPolicy.kernelDefault` (`logSameExec: true, logNewExec: false, logSubdomains: true`, encoding `0` raw flags). Controls kernel `AUDIT_LANDLOCK_ACCESS` generation for the current executable (`LOG_SAME_EXEC_OFF`), post-`execve` child executables (`LOG_NEW_EXEC_ON`), and nested child Landlock domains (`LOG_SUBDOMAINS_OFF`). |

#### Encapsulated Bitmasks (`extension type`)

`FsAccess` and `IpcScope` are zero-cost `extension type` wrappers over `int` with private primary constructors and without `implements int`, preventing callers from forging out-of-ABI bit positions. Because omitting `implements int` hides underlying `int` operators while Dart 3 `extension type`s inherit `int` equality and cannot override `Object.toString()`, both types explicitly define `|`, `&`, `without(mask)`, `contains(other)`, `isEmpty`, `isNotEmpty`, `rawValue`, and `String format()` for human-readable flag formatting.

`FsAccess` flags and uniform preset constants:

| Flag / Preset | Bit Position / Composition | Kernel Eligibility & Purpose |
| :--- | :--- | :--- |
| `FsAccess.execute` / `writeFile` / `readFile` | Bits `0`, `1`, `2` | File-eligible (`execute` governs `execve`, not POSIX directory traversal) |
| `FsAccess.readDir` / `removeDir` / `removeFile` | Bits `3`, `4`, `5` | Directory-only (`removeFile` / `removeDir` are parent-directory rights) |
| `FsAccess.makeChar` / `makeDir` / `makeReg` / `makeSock` / `makeFifo` / `makeBlock` / `makeSym` | Bits `6`..`12` | Directory-only (`makeChar`, `makeBlock`, `makeSock`, and `makeFifo` excluded from presets; `makeSym` opt-in via `allowSymlinks: true`) |
| `FsAccess.refer` | Bit `13` (ABI v2+) | Directory-only (opt-in via `allowRefer: true` to prevent cross-directory hardlink/rename escapes within a layer) |
| `FsAccess.truncate` | Bit `14` (ABI v3+) | File-eligible (required for `O_TRUNC` / `File.writeAsString()`) |
| `FsAccess.ioctlDev` | Bit `15` (ABI v5+) | File-eligible (opt-in via `allowIoctlDev: true` on `allowReadWriteFiles` for post-sandbox TTYs) |
| `FsAccess.readFileOnly` | `readFile` | Preset for `allowReadFiles` |
| `FsAccess.readWriteFile` | `readFile \| writeFile \| truncate` | Preset for `allowReadWriteFiles` (plus `ioctlDev` when `allowIoctlDev: true`) |
| `FsAccess.executeFile` | `readFile \| execute` | Preset for `allowExecuteFiles` |
| `FsAccess.readDirOnly` | `readFile \| readDir` | Preset for `allowReadDirs` |
| `FsAccess.readExecuteDir` | `readFile \| readDir \| execute` | Preset for `allowReadExecuteDirs` |
| `FsAccess.readWriteDir` | `readFile \| writeFile \| truncate \| readDir \| removeDir \| removeFile \| makeDir \| makeReg` | Narrow default for `allowReadWriteDirs` (plus `refer` if `allowRefer: true`, `makeSym` if `allowSymlinks: true`) |
| `FsAccess.nonDirectoryMaskAbiV8` | `execute \| writeFile \| readFile \| truncate \| ioctlDev` | Exact `ACCESS_FILE` mask valid on non-directory (`!S_IFDIR`) inodes |
| `FsAccess.allAbiV8` | Bits `0`..`15` | Full `handled_access_fs` mask pinned by `Landlock.abiV8()` |

#### Outcomes, Policy Snapshots, and Extensible Diagnostics

All `sealed` outcome types and their six concrete `final class` subtypes reside in `./lib/src/outcomes.dart` with public named-parameter constructors so `LandlockUnsupported` implements all three sealed supertypes under Dart 3's same-library sealing rule and downstream unit tests can instantiate every `switch` branch:

*   `sealed class LandlockProbeResult` (`LandlockProbeSupported`, `LandlockUnsupported`)
*   `sealed class LandlockOutcome` — returned by `@useResult tryEnforce()` (`LandlockEnforced`, `LandlockPartiallyEnforced` reserved in `v1.0.0` for future `v1.x` `abiV9+` builders, `LandlockUnsupported`). Strict `enforce()` returns `LandlockEnforced` directly.
*   `sealed class LandlockValidationOutcome` — returned by `@useResult validate()` (`LandlockValid`, `LandlockPartiallyValid` reserved in `v1.0.0`, `LandlockUnsupported`).

`LandlockEnforced`, `LandlockPartiallyEnforced`, `LandlockValid`, and `LandlockPartiallyValid` each carry `LandlockPolicySnapshot snapshot` and expose `List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths`. `LandlockPolicySnapshot` exposes `int targetAbiVersion`, `int detectedAbiVersion`, `int errataBitmask`, `FsAccess handledAccessFs`, `int handledAccessNetMask` (`0x1` = `BIND_TCP`, `0x2` = `CONNECT_TCP`), `IpcScope scopedIpc`, `AuditPolicy auditPolicy`, `List<AppliedPathRule> appliedPaths`, `List<String> skippedOptionalPaths`, `List<int> allowedBindTcpPorts`, `List<int> allowedConnectTcpPorts`, and JSON-encodable `Map<String, Object> toMap()`.

To allow adding new steps, reasons, or exception subtypes in minor `v1.x` releases without breaking `switch` exhaustiveness:

*   `final class LandlockUnsupportedReason` uses a private constructor with `static const` instances: `unsupportedOs`, `unsupportedArchitecture`, `missingNativeSymbols`, `kernelUnsupported`, `lsmDisabled`, `blockedBySeccomp`, and `abiVersionTooOld`.
*   `final class LandlockStep` uses a private constructor with `static const` instances: `probeVersion`, `createRuleset`, `openPath`, `statxPath`, `addPathRule`, `addNetPortRule`, `getNoNewPrivs`, `setNoNewPrivs`, and `restrictSelfTsync`.
*   `abstract base class LandlockException implements Exception` (not `sealed`) exposes `LandlockStep step`, `int? errno`, `String? errnoName`, `bool noNewPrivsMutated`, and `String message`, with concrete subclasses:
    *   `final class LandlockUnsupportedException extends LandlockException` (`LandlockUnsupported unsupported`, with convenience getters `reason` and `detectedAbiVersion`)
    *   `final class LandlockPathException extends LandlockException` (`String path`, `FsAccess requestedAccess`)
    *   `final class LandlockNetException extends LandlockException` (`int port`, `bool isBind`)
    *   `final class LandlockSyscallException extends LandlockException` (general Landlock syscall failures such as `E2BIG` at 16 stacked domains or `ENOMEM`)

### 3. Linux UAPI Constants & FFI Execution Pipeline

#### Architecture & UAPI Constants (`Abi.linuxX64` vs. `Abi.linuxArm64`)

| Constant / Structure | `Abi.linuxX64` (`x86_64`) | `Abi.linuxArm64` (`arm64`) | Notes |
| :--- | :--- | :--- | :--- |
| `SYS_openat2` | `437` | `437` | Unified syscall (`struct open_how` = `24` bytes, `RESOLVE_NO_SYMLINKS = 0x04`) |
| `SYS_landlock_create_ruleset` | `444` | `444` | Unified asm-generic syscall number |
| `SYS_landlock_add_rule` | `445` | `445` | Unified asm-generic syscall number |
| `SYS_landlock_restrict_self` | `446` | `446` | Unified asm-generic syscall number |
| `SYS_statx` | `332` | `291` | Architecture-specific (`AT_EMPTY_PATH \| AT_STATX_DONT_SYNC = 0x5000`, `STATX_TYPE \| STATX_INO = 0x0101`) |
| `SYS_prctl` | `157` | `167` | Architecture-specific (`PR_SET_NO_NEW_PRIVS = 38`, `PR_GET_NO_NEW_PRIVS = 39`, all 5 args passed) |
| `O_PATH \| O_CLOEXEC` | `0x200000 \| 0x80000` | `0x200000 \| 0x80000` | Hexadecimal literals |
| `LANDLOCK_RESTRICT_SELF_TSYNC` | `1 << 3` (`0x08`) | `1 << 3` (`0x08`) | Bit 3 (bits `0..2` are ABI v7 `LOG_*` audit flags) |
| `LandlockRulesetAttr` | `24` bytes (unpacked) | `24` bytes (unpacked) | `3 x Uint64`; pass explicit constant `24`, never `sizeOf` |
| `LandlockPathBeneathAttr` | `12` bytes (`@Packed(1)`) | `12` bytes (`@Packed(1)`) | `Uint64 allowedAccess` + `Int32 parentFd` |
| `LandlockNetPortAttr` | `16` bytes (unpacked) | `16` bytes (unpacked) | `Uint64 allowedAccess` + `Uint64 port` (host endian) |
| `OpenHow` (`struct open_how`) | `24` bytes (unpacked) | `24` bytes (unpacked) | `Uint64 flags` + `Uint64 mode` + `Uint64 resolve` |

#### FFI Calling Convention & `errno` Integrity Model

1.  **Eager lookup of three `libc` symbols via `DynamicLibrary.process()`:** On first native access on `Abi.linuxX64` or `Abi.linuxArm64`, the FFI driver resolves `syscall`, `close`, and `__errno_location` via `DynamicLibrary.process().lookupFunction(..., isLeaf: true)` inside a `try / on ArgumentError` guard. Eager resolution prevents lazy first-call `dlsym` lookup from clobbering `errno` and classifies statically linked `musl` embeddings lacking dynamic symbol tables as `LandlockUnsupported(missingNativeSymbols)`.
2.  **Canonical 7-argument `_syscall6`:** Both `glibc` (`x86_64/syscall.S`, reading `8(%rsp)` into `%r9`) and `musl` (`src/misc/syscall.c`, reading 6 `long` variadic arguments) read **7 total 64-bit `long` arguments**. `_syscall6` is typed with `VarArgs<(Long, Long, Long, Long, Long, Long)>` (`isLeaf: true`), zero-padding unused trailing slots. Routing `openat2`, `statx`, `prctl`, and Landlock syscalls through `_syscall6` eliminates separate variadic `open` and `prctl` FFI bindings.
3.  **Per-call thread-local `errno` capture & `Arena` memory management:** Because Dart `Isolate`s migrate across OS worker `pthread`s, the thread-local pointer returned by `__errno_location()` is never cached across calls; each leaf call zeroes thread-local `errno` immediately beforehand and copies `errno` into a Dart integer immediately on `-1` return before any helper call, `Arena` release, or `close(fd)`. Typed UAPI structs and the 256-byte `statx` buffer are allocated per invocation via `package:ffi`'s `Arena` (`using((Arena arena) => ...)`).
4.  **`EINTR` retry rule:** Under Dart's 1 kHz `SIGPROF` profiler, `SYS_openat2` and `SYS_statx` retry up to a bounded limit on `EINTR`. `close(fd)` **never** retries on `EINTR` because Linux `__close_fd` deallocates the descriptor from the process table before returning `-EINTR`.

#### Step-by-Step Enforcement & Validation Sequence

```mermaid
sequenceDiagram
    participant App as "Caller (Dart)"
    participant Exec as "Pure-Dart Validator & PipelineExecutor"
    participant FFI as "LandlockSyscallDriver (FFI / Mock)"
    participant Kernel as "Linux Kernel (ABI v8+)"

    App->>Exec: enforce() / tryEnforce() / validate()
    Exec->>Exec: Eager checks (non-empty dimensions, NUL bytes, *Files trailing slash, port bounds, TCP conflicts)
    Exec->>FFI: checkPlatformSupport() & probeAbiVersion()
    FFI->>Kernel: _syscall6(SYS_landlock_create_ruleset, 0, 0, VERSION, 0, 0, 0)
    alt Unsupported OS / ABI / ENOSYS / EOPNOTSUPP / EPERM / EACCES / ABI < 8
        Exec-->>App: tryEnforce or validate -> LandlockUnsupported | enforce -> throw LandlockUnsupportedException
    end
    FFI->>Kernel: _syscall6(SYS_landlock_create_ruleset, 0, 0, ERRATA, 0, 0, 0)
    Note over Exec,FFI: Diagnostic only (queried when v >= 7, negative return degrades to 0)
    Exec->>FFI: createRuleset(attr, size=24) -> rulesetFd
    loop Each PathRule (max 2 FDs open concurrently: rulesetFd + pathFd)
        Exec->>FFI: openPathOPath(path, resolveNoSymlinks) via SYS_openat2
        Note over Exec,FFI: If ENOENT with ifExists, skip rule and record skippedOptionalPaths
        Exec->>FFI: statxPath(pathFd, AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_TYPE | STATX_INO)
        Exec->>Exec: Verify STATX_TYPE, enforce S_IFDIR (*Dirs), !S_IFDIR (*Files), or non-empty allowPath mask
        Exec->>FFI: addPathBeneathRule(rulesetFd, pathFd, effectiveAccess)
        Exec->>FFI: closeFd(pathFd) in inner finally
    end
    loop Each deduplicated per-direction NetPortRule
        Exec->>FFI: addNetPortRule(rulesetFd, port, netBit)
    end
    alt mode == validate()
        Exec->>FFI: closeFd(rulesetFd) in outer finally
        Exec-->>App: Return LandlockValid(snapshot) (zero process mutation)
    else mode == enforce() or tryEnforce()
        Exec->>FFI: getNoNewPrivs() via SYS_prctl(PR_GET_NO_NEW_PRIVS) (verify >= 0)
        opt prior no_new_privs == 0
            Exec->>FFI: setNoNewPrivs() via SYS_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        end
        Exec->>FFI: restrictSelfTsync(rulesetFd, TSYNC | auditFlags)
        Exec->>FFI: closeFd(rulesetFd) in outer finally
        Exec-->>App: Return LandlockEnforced(snapshot)
    end
```

#### Error Classification Matrix

| Failure Condition | `enforce()` | `tryEnforce()` | `validate()` |
| :--- | :--- | :--- | :--- |
| Pure-Dart contract error (0 dimensions, conflicting `deny*`/`allow*`, port out of range, empty/`\u0000` path, `*Files` trailing `/`, empty `FsAccess`/`IpcScope`) | Throws `StateError` / `RangeError` / `ArgumentError` | Throws `StateError` / `RangeError` / `ArgumentError` | Throws `StateError` / `RangeError` / `ArgumentError` |
| Non-Linux OS, Web/Wasm, unsupported Linux CPU ABI (`unsupportedArchitecture`), or missing `libc` symbols (`missingNativeSymbols`) | Throws `LandlockUnsupportedException` | Returns `LandlockUnsupported` | Returns `LandlockUnsupported` |
| `CREATE_RULESET_VERSION` returns `ENOSYS` (`kernelUnsupported`), `EOPNOTSUPP` (`lsmDisabled`), `EPERM` or `EACCES` (`blockedBySeccomp`), other `< 0` (`kernelUnsupported`), or `1 <= ABI < 8` (`abiVersionTooOld`) | Throws `LandlockUnsupportedException` | Returns `LandlockUnsupported` | Returns `LandlockUnsupported` |
| Unmutated control-syscall rejection (`noNewPrivsMutated == false`): `EOPNOTSUPP` (`lsmDisabled`) on `create_ruleset`, or `EPERM`/`EACCES`/`ENOSYS` (`blockedBySeccomp`) on `create_ruleset`, `add_rule` (path or net, at any rule index), `prctl(PR_GET/SET_NO_NEW_PRIVS)`, or `restrict_self` when prior `no_new_privs == 1` | Throws `LandlockUnsupportedException` | Returns `LandlockUnsupported` | Returns `LandlockUnsupported` (pre-`prctl` steps) |
| Missing path (`errno == ENOENT`) with `ifExists: true` | Skips rule & records in `skippedOptionalPaths` | Skips rule & records in `skippedOptionalPaths` | Skips rule & records in `skippedOptionalPaths` |
| Missing path (`ifExists: false`), VFS `openat2`/`statx` errors (`EACCES`, `EPERM`, `ELOOP`, `ENOTDIR`, `ENAMETOOLONG`, etc.), dir/file mismatch, `allowPath` zero mask, or non-seccomp `addPathBeneathRule` domain errors (`EBADFD`, `EINVAL`, `ENOMSG`) | Throws `LandlockPathException` | Throws `LandlockPathException` | Throws `LandlockPathException` |
| Non-seccomp `addNetPortRule` domain error (for example `EAFNOSUPPORT` on `CONFIG_INET=n` kernel or `EINVAL`) | Throws `LandlockNetException` | Throws `LandlockNetException` | Throws `LandlockNetException` |
| Non-seccomp control-syscall resource/argument failure (`create_ruleset` `EMFILE`/`ENFILE`/`ENOMEM`/`E2BIG`, `prctl` `EINVAL`) or any `restrict_self` failure when `noNewPrivsMutated == true` (or non-seccomp `restrict_self` `E2BIG`/`ENOMEM` when `noNewPrivsMutated == false`) | Throws `LandlockSyscallException` | Throws `LandlockSyscallException` | Throws `LandlockSyscallException` (`create_ruleset` resource errors) |

### 4. Documented Kernel Threat-Model Boundaries

Both `./README.md` and API Dartdoc document six kernel behaviors of Landlock ABI v8 so callers do not overestimate sandbox coverage:

1.  **Pre-existing open file descriptors are exempt:** Landlock checks permissions at `open(2)` time and never restricts `read`, `write`, `mmap`, or directory listing on descriptors opened before `enforce()`. Callers must explicitly `.close()` startup secret/config files before calling `enforce()`.
2.  **Outbound pathname UNIX domain socket connections and UDP are unconfined in ABI v8:** Prior to ABI v9 (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, Linux 7.1), `restrictFilesystem()` + `IpcScope.abstractUnixSocket` does **not** block outbound `connect(2)` to existing external pathname UNIX sockets (such as `/var/run/docker.sock`, whereas creating a new pathname UNIX socket via `bind(2)` remains governed by `FsAccess.makeSock`), and TCP rules do **not** restrict UDP (`RawDatagramSocket`, DNS over UDP, QUIC) or `AF_VSOCK`.
3.  **`/proc` memory and environment secret exposure:** Granting directory access to `/proc`, `/proc/self`, `/proc/thread-self`, `/proc/<pid>`, or `'/'` (where `/proc` is a submount traversed by `PATH_BENEATH`) exposes `/proc/self/environ` secrets and `/proc/self/mem` or `/proc/thread-self/mem` (which use `FOLL_FORCE` in the Linux kernel to overwrite read-only executable `.text` pages). Docs warn never to grant writable access to `/proc` or `'/'` and direct users needing `ProcessInfo.currentRss` to grant `allowReadFiles(['/proc/self/statm', '/proc/self/status'])`.
4.  **Inode pinning across atomic file rotations:** `O_PATH` rules bind to the startup **inode**, not the path string. Files rotated via `rename()` or Kubernetes `Secret`/`ConfigMap` `..data` symlink swaps (`/etc/resolv.conf`, hot-reloaded TLS certificates, SQLite Write-Ahead Log sidecars) require allowing their parent directory via `*Dirs`.
5.  **Ephemeral port `0` binding permits listening sockets:** Because Landlock hooks `bind(2)` rather than `listen(2)`, calling `allowBindEphemeralTcp()` (port `0`) allows `ServerSocket.bind(anyIPv4, 0)` listeners in addition to outbound client ephemeral port binds.
6.  **`AuditPolicy` log-suppression caveats:** Setting `LOG_SAME_EXEC_OFF` on a server that denies `EXECUTE` suppresses all Landlock denial audit records generated by the server executable itself (callers should instead `allowReadFiles(['/etc/gai.conf'], ifExists: true)` to silence benign `libc` probes). In nested multi-domain stacking (calling `enforce()` multiple times across process phases), setting `LOG_SUBDOMAINS_OFF` in an earlier domain permanently mutes audit logs for all subsequent nested domains.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Enabling `LANDLOCK_ACCESS_FS_REFER` and `MAKE_SYM` by Default in `allowReadWriteDirs`

*   **Pros**: Allows atomic temporary-file-and-rename updates across different subdirectories inside an allowed directory tree without hitting `EXDEV` ("Invalid cross-device link"), and allows creating symbolic links in writable directories without extra flags.
*   **Cons**: In `security/landlock/fs.c`, `LANDLOCK_ACCESS_FS_REFER` is evaluated across the **entire ruleset layer** rather than isolated to a single directory subtree. Calling `allowReadWriteDirs(['/tmp', '/var/app/uploads', '/var/app/db'])` grants equal layer masks to all three directories; when they sit on the same container `overlayfs` mount, a compromised server can hardlink (`link(2)`) or `rename(2)` private database files into `/var/app/uploads` or clobber state from `/tmp`. Meanwhile, `MAKE_SYM` allows symlink-planting attacks against unsandboxed sidecar or backup processes.
*   **Reason for Rejection**: Violates least-privilege isolation between multiple writable directories. Both default to `false` (`allowRefer: false, allowSymlinks: false`) with documented opt-in named parameters.

### Alternative B: Restricting `./pubspec.yaml` to `platforms: { linux: }` or `sdk: ^3.14.0`

*   **Pros**: Badges `package:landlock` on `pub.dev` as a Linux-only package and allows using Dart 3.13/3.14 syntax conveniences inside library code.
*   **Cons**: Setting `platforms: { linux: }` causes `pub.dev`'s `pana` scoring tool to penalize downstream cross-platform CLI and backend packages that develop and run tests on macOS or Windows laptops before deploying to Linux containers. Requiring `sdk: ^3.14.0` excludes projects on Dart `3.3` through `3.13` even though every required language and FFI feature (`sealed class`, `Record`s, `VarArgs<Record>`, `extension type`, `isLeaf: true`) shipped in Dart `3.3.0`.
*   **Reason for Rejection**: Using conditional imports (`if (dart.library.io)`) with `sdk: ^3.3.0` and unrestricted `platforms:` avoids `pana` platform-score penalties for cross-platform dependents and allows `dart analyze` and `dart test` to run on non-Linux development hosts while documenting 64-bit Linux enforcement in `./pubspec.yaml` `description` and `./README.md`.

### Alternative C: Omitting `LandlockPartiallyEnforced` and `LandlockPartiallyValid` Until `v2.0.0`

*   **Pros**: Keeps `v1.0.0` `switch` statements over `LandlockOutcome` and `LandlockValidationOutcome` down to two branches (`Enforced` / `Unsupported`) while `Landlock.abiV8()` is the only builder.
*   **Cons**: Mainline Linux introduces new Landlock ABI versions roughly twice per year (ABI v9 and v10 already exist upstream). Because adding a subtype to a Dart 3 `sealed class` breaks exhaustive `switch` compilation in downstream callers, omitting partial-downgrade outcomes in `v1.0.0` would require a breaking `v2.0.0` major release to ship `Landlock.abiV9()` downgrading onto ABI v8 hosts.
*   **Reason for Rejection**: Reserving both subtypes (with public constructors for caller unit tests) in `v1.0.0` preserves `v1.x` semantic-versioning stability across upcoming Linux ABI revisions without needing dead internal `v9 -> v8` clamping code until `abiV9()` ships.

### Alternative D: Shorter Per-Arity `@Native` `syscall`/`open` Bindings or Cached `__errno_location()` Pointers

*   **Pros**: Shorter FFI declarations matching individual 2-, 3-, 4-, or 5-argument system calls, and one fewer leaf call per operation if the `errno` pointer were cached once at startup.
*   **Cons**: Both `glibc` (`x86_64/syscall.S`, reading `8(%rsp)` into `%r9`) and `musl` (`src/misc/syscall.c`, invoking `va_arg` 6 times) unconditionally read 7 `long` arguments—causing out-of-bounds caller stack reads on `x86_64` for shorter bindings—while caching a thread-local `Pointer<Int>` across Dart `Isolate` rescheduling reads or writes the wrong `pthread`'s `errno` (or triggers `SIGSEGV` after idle VM worker thread exit).
*   **Reason for Rejection**: Unsound memory and thread-safety behavior under both `glibc` and `musl`.

### Alternative E: Defaulting `.enforce()` to Silent `bestEffort` Mode

*   **Pros**: Single terminal method call that never fails on macOS, Windows, or pre-7.0 Linux servers.
*   **Cons**: Because pre-7.0 LTS Linux kernels remain common in production container fleets, a method named `enforce()` that silently returns `LandlockUnsupported` leaves production servers unsandboxed while appearing enforced in code reviews. It also offers no non-mutating preflight path for `dart test` suites running on Linux 7.0+ hosts.
*   **Reason for Rejection**: Splitting fail-closed `enforce()`, progressive `@useResult tryEnforce()`, and non-mutating `@useResult validate()` makes failure and test behavior explicit at every call site.

### Alternative F: Exporting a Public `./lib/raw.dart` Low-Level UAPI Layer

*   **Pros**: Gives low-level callers direct access to raw `<linux/landlock.h>` `dart:ffi` `Struct` definitions and syscall wrappers.
*   **Cons**: Upstream Linux expands `struct landlock_ruleset_attr` across ABI versions (24 bytes in ABI v6–v9 to 48 bytes in ABI v10); updating a public `Struct` changes `sizeOf<T>()` at compile time and breaks raw callers with `E2BIG` or `EINVAL`. Furthermore, calling raw `landlock_restrict_self` without `TSYNC` has no safe standalone use inside a multithreaded Dart VM.
*   **Reason for Rejection**: Keeping raw UAPI structs and FFI bindings private under `./lib/src/` protects semantic versioning and prevents single-thread `restrict_self` misuse.

### Alternative G: Compiling a C Wrapper Library via Dart Native Assets (`hook/build.dart` + `native_toolchain_c`)

*   **Pros**: Allows writing C helper functions around `syscall(...)` and `errno` capture directly against `<linux/landlock.h>`.
*   **Cons**: Requires `gcc` or `clang` and Linux kernel UAPI headers (`>= 7.0` for ABI v8 definitions) on every developer workstation, CI runner, and container build stage, and complicates cross-arch (`x86_64` <-> `arm64`) `dart compile exe` workflows.
*   **Reason for Rejection**: Three resident `libc` symbols accessed via `DynamicLibrary.process()` achieve identical functionality with zero C compiler or header dependencies.

### Alternative H: Single-Thread `landlock_restrict_self` Fallback or Per-Isolate `ThreadScope.currentThread` on Landlock ABI v1–v7

*   **Pros**: Would allow partial Landlock execution on older Linux 5.13–6.19 kernels (such as Ubuntu 22.04/24.04 LTS and Debian 12/13).
*   **Cons**: The Dart VM spawns shared worker pool threads and dedicated `dart:io` asynchronous I/O worker threads before `main()` runs. Single-thread `restrict_self` leaves `await File(...).readAsString()` and rescheduled `Isolate` continuations unsandboxed, and restricting a shared pool thread permanently mutates it for unrelated `Isolate`s.
*   **Reason for Rejection**: Creates a silent sandbox bypass across normal `async` Dart code.

### Alternative I: Coupled Deny-All Across Filesystem, TCP, and IPC by Default, or Bundling `BIND_TCP` and `CONNECT_TCP`

*   **Pros**: Restricts all supported resource dimensions with fewer builder calls.
*   **Cons**: Silently blocking outbound TCP and IPC when a caller only wrote filesystem path rules breaks HTTPS clients, database sockets, DNS-over-TCP fallback, and supervisor signaling. Bundling `BIND_TCP` with `CONNECT_TCP` prevents an HTTP server from locking down future listening ports (`denyBindTcp()`) without also breaking arbitrary outbound upstream connections.
*   **Reason for Rejection**: Independent opt-in across the four dimensions matches least-surprise modular composition.

### Alternative J: Shipping a Built-In `allowSystemDnsAndTls()` Distro Path Preset

*   **Pros**: One-line helper for outbound HTTPS and DNS resolution after filesystem lockdown.
*   **Cons**: Certificate directories such as `/etc/ssl/certs` on Debian and Ubuntu contain symbolic links pointing outside `/etc/ssl/certs` into `/usr/share/ca-certificates`, `/etc/resolv.conf` often links into `/run/systemd/resolve/`, and Chiselled, Distroless, and Alpine containers use incompatible directory layouts or omit `/etc/nsswitch.conf`.
*   **Reason for Rejection**: Hardcoded distro path presets fail across container base images with different directory layouts; explicit per-distribution path examples in documentation avoid hidden path assumptions.

### Alternative K: Keeping ABI v7 Audit Flags Inaccessible from the High-Level Builder

*   **Pros**: Smaller public API surface on `LandlockBuilder`.
*   **Cons**: Prevents high-throughput services running untrusted in-process code from muting `kauditd` log floods (`LOG_SAME_EXEC_OFF`) and prevents hardened servers from turning on post-`execve` child-process denial logging (`LOG_NEW_EXEC_ON`, which the kernel disables by default across `execve`).
*   **Reason for Rejection**: Exposing `AuditPolicy` (defaulting to kernel `0`) supports production audit tuning without exposing raw FFI.

### Alternative L: Checking File Types via `dart:io` `stat` Before `open(O_PATH)` or Binding `libc` `fstat`

*   **Pros**: Uses familiar `FileSystemEntity.typeSync` or POSIX `fstat`.
*   **Cons**: Inspecting a path before opening it introduces a Time-of-Check to Time-of-Use (TOCTOU) symlink race, while `libc` `struct stat` has different binary field offsets on `x86_64` versus `arm64` and lacked an exported `fstat` symbol in `glibc < 2.33`.
*   **Reason for Rejection**: Invoking `SYS_statx` with `AT_EMPTY_PATH | AT_STATX_DONT_SYNC` on the already-opened `O_PATH` file descriptor is race-free and uses an identical 256-byte UAPI layout across `x86_64` and `arm64`.

### Alternative M: Depending on `package:stdlibc` or `package:posix`

*   **Pros**: Reuses existing community wrappers for `close`, `prctl`, or `errno`.
*   **Cons**: Pulls in large unrelated POSIX API surfaces, introduces Mozilla Public License 2.0 (`MPL-2.0`) licensing (`package:stdlibc`), or hardcodes `DynamicLibrary.open('libc.so.6')` which fails on Alpine `musl`.
*   **Reason for Rejection**: Binding three symbols directly via `package:ffi` keeps dependencies minimal, BSD/Apache-compatible, and `musl`-safe.

--------------------------------------------------------------------------------

## Non-Functional Requirements

### Security & Failure Atomicity

*   **Zero privilege mutation during ruleset construction:** `SYS_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` runs only after ABI `>= 8` verification, `landlock_create_ruleset`, and every `openat2`, `statx`, and `landlock_add_rule` call succeed—and only when `SYS_prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)` succeeds and returns `0` (`< 0` fails immediately before mutating thread state). When `PR_GET_NO_NEW_PRIVS` already returns `1` (as in Kubernetes pods with `allowPrivilegeEscalation: false` or Docker `no-new-privileges`), `PR_SET_NO_NEW_PRIVS` is skipped (`noNewPrivsMutated == false`), so an outer `seccomp` filter blocking `restrict_self` leaves all threads unmutated and returns `LandlockUnsupported(blockedBySeccomp)` in `tryEnforce()`. If `SYS_landlock_restrict_self` fails after `PR_SET_NO_NEW_PRIVS` transitioned `0 -> 1` on the calling worker thread, `LandlockException.noNewPrivsMutated` is `true` and documentation directs callers to terminate the process rather than continuing with asymmetric thread privilege state.
*   **Startup quiescence for `isLeaf: true` calls:** Because `isLeaf: true` prevents Dart VM safepoint transitions between `_syscall6` and reading `errno`, garbage collection across the `IsolateGroup` waits until each leaf syscall returns. `SYS_statx` passes `AT_STATX_DONT_SYNC` (`0x4000`) to avoid remote filesystem round-trips, and documentation specifies invoking `enforce()`, `tryEnforce()`, and `validate()` at a quiescent startup checkpoint rather than against slow network mounts under heavy multi-Isolate traffic.
*   **Input & VFS boundary hardening:** Interior NUL characters (`\u0000`), empty path strings, trailing `'/'` on `*Files` helpers, forged out-of-ABI `FsAccess` bits, and any terminal or intermediate symbolic links when `followSymlinks: false` (`SYS_openat2` `RESOLVE_NO_SYMLINKS`) are rejected before `landlock_restrict_self`.

### Performance, Memory & Kernel Quota Budgets

| Resource / Metric | Target / Hard Ceiling | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Runtime steady-state Dart overhead** | **Zero** after `enforce()` returns | Enforcement runs once at startup; runtime checks happen purely inside Linux kernel LSM hooks |
| **Concurrent open file descriptors** | **`<= 2` FDs** (`rulesetFd` + 1 transient `pathFd`) | Inner `try / finally` closes every `O_PATH` FD per loop iteration, preventing `EMFILE` under tight `1024` container `RLIMIT_NOFILE` quotas |
| **Native heap scratch memory** | **Bounded `O(1)` `Arena` struct buffers** + transient `utf8Len(path) + 1` bytes | Typed `package:ffi` `Arena` (`using((Arena arena) => ...)`) frees all UAPI structs and the 256-byte `statx` buffer on return (zero per-Isolate static leaks) |
| **Stacked Landlock domains per process** | **`1`–`2` recommended** (`16` hard kernel `LANDLOCK_MAX_NUM_LAYERS` ceiling) | Documented as a startup / phase-transition call, never per-request or per-Isolate |
| **Discrete TCP port rules** | Deduplicated per direction; documented warning above **`1024` ports** | Each `LandlockNetPortAttr` allocates a kernel red-black tree node (`GFP_KERNEL_ACCOUNT`); ephemeral binds use port `0` |
| **CI live-enforcement memory footprint** | **`<= 15` MB RSS / `<= 15` ms** per subprocess case | Single `dart compile exe` worker binary compiled once into `./.dart_tool/test_build/` during `setUpAll` |

### Rollout & Rollback

*   **Staged adoption path:** Services migrating to `package:landlock` progress through `validate()` (verifying path resolution and inode types in production container images and `dart test` without enforcing restrictions) -> `tryEnforce()` (enforcing on Linux 7.0+ nodes while logging structured JSON policy snapshots across mixed fleets) -> `enforce()` (fail-closed enforcement once Linux 7.0+ host nodes are part of the deployment contract).
*   **Configuration-driven enforcement bypass:** Because Landlock domains cannot be removed in-process after `restrict_self`, services wiring an application environment flag (selecting between skipping enforcement, `validate()`, `tryEnforce()`, and `enforce()`) can roll back an overly restrictive policy via a configuration restart without rebuilding AOT container images.

--------------------------------------------------------------------------------

### Additional Resources

*   Linux Kernel UAPI Header: `/usr/include/linux/landlock.h` (ABI v1–v8 definitions, `LANDLOCK_RESTRICT_SELF_TSYNC`, and `LANDLOCK_ACCESS_FS_REFER` constraints)
*   Linux Kernel Documentation: `Documentation/userspace-api/landlock.rst` and `man 7 landlock`
*   Reference Ecosystem Designs: [`rust-landlock`](https://docs.rs/landlock/) and [`go-landlock`](https://pkg.go.dev/github.com/landlock-lsm/go-landlock/landlock)

### Future Improvements

*   **Landlock ABI v9 and v10+ builders (`Landlock.abiV9()`, `Landlock.abiV10()`):** Add opt-in pathname UNIX domain socket scoping (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, Linux 7.1) and UDP / 48-byte `quiet_access_*` ruleset extensions in minor `v1.x` releases using the reserved `LandlockPartiallyEnforced` / `LandlockPartiallyValid` outcomes.
*   **Additional 64-bit Linux architectures (`Abi.linuxRiscv64`):** Extend the architecture constant table (`SYS_statx`, `SYS_prctl`) once official Dart SDK Linux `riscv64` AOT builds and CI runners are available.
*   **Child-process `execve` sandbox launcher:** Consider an optional companion utility for sandboxing external child binaries prior to `execve` on pre-7.0 Linux hosts where in-process `TSYNC` is unavailable.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Implementation Phases & Checkpoints

Work is partitioned into five incremental phases so the repository compiles and passes `dart analyze --fatal-infos` and `dart test` at every checkpoint:

1.  **Phase 1 — Package Manifest, Archive Exclusions, Scaffold Cleanup & Pure-Dart Value Types:** Update `./pubspec.yaml` and `./analysis_options.yaml`; create `./.pubignore` (retaining the existing `./LICENSE` file with `Apache-2.0`, `Copyright 2026 Dropbear Software`); delete all three `Awesome` scaffold files (`./lib/src/landlock_base.dart`, `./test/landlock_test.dart`, `./example/landlock_example.dart`); create `./lib/src/bitmasks.dart`, `./lib/src/constants.dart`, `./lib/src/exceptions.dart`, `./lib/src/snapshot.dart`, and `./lib/src/outcomes.dart` (all pure-Dart `dart:core` + `package:meta`, zero `dart:io` or `dart:ffi`, avoiding Dart >3.3 syntax such as digit separators); update `./lib/landlock.dart` to export the Phase 1 value types (deferring `[Landlock]` and `[LandlockBuilder]` doc-comment references until Phase 2); and create `./test/bitmasks_and_types_test.dart`.
2.  **Phase 2 — Policy Compiler, Pure-Dart Pipeline Executor & Cross-Platform Unit Tests:** Create `./lib/src/plan.dart`, `./lib/src/backend.dart` (defining `LandlockSyscallDriver` and `LandlockPipelineExecutor`, initially importing only `'backend_stub.dart'`), `./lib/src/backend_stub.dart`, and `./lib/src/builder.dart`; update `./lib/landlock.dart` to export `'src/builder.dart'` and add complete library-level Dartdoc; and create `./test/builder_validation_test.dart` and `./test/backend_pipeline_unit_test.dart`.
3.  **Phase 3 — 64-Bit Linux UAPI & FFI Driver:** Create `./lib/src/uapi_ffi.dart` and `./lib/src/backend_ffi.dart`, update `./lib/src/backend.dart` to wire `import 'backend_stub.dart' if (dart.library.io) 'backend_ffi.dart';`, and create `./test/uapi_layout_test.dart`.
4.  **Phase 4 — Single-Compile AOT Live Kernel Integration Tests:** Create `./test/fixtures/sandbox_worker.dart` and `./test/live_kernel_integration_test.dart`.
5.  **Phase 5 — Runnable Examples & Package Documentation:** Create `./example/probe.dart` and `./example/http_server_sandbox.dart`, and update `./README.md` and `./CHANGELOG.md`.

### Target Files to Create/Modify

#### 1. `./pubspec.yaml` (Modify)

*   **Type / Scope**: Dart Package Manifest
*   **Rationale**: Sets the SDK constraint to Dart `^3.3.0`, declares the two runtime dependencies (`package:ffi` and `package:meta`), widens `dev_dependencies` ranges so resolution works across Dart `3.3.0` through `3.14+` without network cache misses, and omits a Linux-only `platforms:` tag so `pub.dev` (`pana`) verifies cross-platform compilation without restricting downstream platform scores or resolution on macOS and Windows hosts.
*   **Proposed Changes**: Retain `repository: https://github.com/dropbear-software/landlock` (already configured in `./pubspec.yaml`); set `description` (`60..180` characters) to `'Pure-Dart Linux Landlock LSM self-sandboxing library (x86_64/arm64, Linux 7.0+ TSYNC) with typed cross-platform fallback.'`; set `version: 1.0.0`; set `environment: { sdk: ^3.3.0 }`; set `dependencies: { ffi: ^2.1.3, meta: ^1.12.0 }`; set `dev_dependencies: { coverage: '>=1.7.0 <2.0.0', lints: '>=3.0.0 <7.0.0', test: '>=1.25.0 <2.0.0' }`.

#### 1a. `./.pubignore` (Create)

*   **Type / Scope**: `pub.dev` Archive Exclusion Rules
*   **Rationale**: Keeps build outputs, lockfiles, generated API docs, and internal design documents and multi-stage review report markdown artifacts out of the published `pub.dev` tarball (carrying forward `./.gitignore` entries because `./.pubignore` overrides `./.gitignore` in `dart pub`) while preserving tracked files and the existing root `./LICENSE` (`Apache-2.0`, `Copyright 2026 Dropbear Software`) in Git.
*   **Proposed Changes**: Exclude `.dart_tool/`, `pubspec.lock`, `doc/`, `coverage/`, `docs/`, `concepts_brief.md`, `design_draft.md`, and `*_report.md`.

#### 2. `./analysis_options.yaml` (Modify)

*   **Type / Scope**: Static Analyzer & Linter Configuration
*   **Rationale**: Enforces strict static type safety, exhaustive pattern-matching checks, `@useResult` warnings, and public API documentation coverage across the package.
*   **Proposed Changes**: Keep `include: package:lints/recommended.yaml`; enable `analyzer.language` flags `strict-casts: true`, `strict-inference: true`, and `strict-raw-types: true`; enable lint rules `public_member_api_docs`, `unawaited_futures`, `close_sinks`, `cancel_subscriptions`, and `prefer_final_locals`.

#### 3. `./lib/src/landlock_base.dart` (Delete)

*   **Type / Scope**: Scaffold Placeholder Cleanup
*   **Rationale**: Removes the `dart create` `Awesome` placeholder class in Phase 1.
*   **Proposed Changes**: Delete the file.

#### 4. `./lib/src/bitmasks.dart` (Create)

*   **Type / Scope**: Pure-Dart Public Bitmasks & Audit Configuration (`dart:core` + `package:meta` only)
*   **Rationale**: Provides encapsulated, zero-allocation bitmask types that cannot be forged with out-of-ABI integers and use Web-safe bitwise operations (`dart2js`-safe XOR masking rather than unary `~`).
*   **Proposed Changes**:
    *   Define `extension type const FsAccess._(int _bits)` (no `implements int`) with `static const` flags `none` (`0`), `execute` (`1 << 0`), `writeFile` (`1 << 1`), `readFile` (`1 << 2`), `readDir` (`1 << 3`), `removeDir` (`1 << 4`), `removeFile` (`1 << 5`), `makeChar` (`1 << 6`), `makeDir` (`1 << 7`), `makeReg` (`1 << 8`), `makeSock` (`1 << 9`), `makeFifo` (`1 << 10`), `makeBlock` (`1 << 11`), `makeSym` (`1 << 12`), `refer` (`1 << 13`), `truncate` (`1 << 14`), `ioctlDev` (`1 << 15`), plus presets initialized with raw integer bit masks (avoiding Dart 3 `const_eval_extension_type_method` on custom `|`): `readFileOnly` (`0x0004`), `readWriteFile` (`0x4006`), `executeFile` (`0x0005`), `readDirOnly` (`0x000c`), `readExecuteDir` (`0x000d`), `readWriteDir` (`0x41be`), `nonDirectoryMaskAbiV8` (`0xc007`), and `allAbiV8` (`0xffff`). Implement `int get rawValue => _bits`, `bool get isEmpty => _bits == 0`, `bool get isNotEmpty => _bits != 0`, `operator |(FsAccess other)`, `operator &(FsAccess other)`, `FsAccess without(FsAccess mask)` using `FsAccess._(_bits & (0xffff ^ mask._bits))`, `bool contains(FsAccess other) => (_bits & other._bits) == other._bits`, and `String format()` returning `'FsAccess.none'` when `0` or `'FsAccess(flagA | flagB)'` joining set flag names in bit order `0..15`.
    *   Define `extension type const IpcScope._(int _bits)` with `none` (`0`), `abstractUnixSocket` (`1 << 0`), `signal` (`1 << 1`), and `allAbiV8` (`0x3`), implementing `rawValue`, `isEmpty`, `isNotEmpty`, `|`, `&`, `IpcScope without(IpcScope mask)` using `IpcScope._(_bits & (0x3 ^ mask._bits))`, `contains(IpcScope other)`, and `String format()` (`'IpcScope.none'` or `'IpcScope(abstractUnixSocket | signal)'`).
    *   Define `@immutable final class AuditPolicy` with `const AuditPolicy({this.logSameExec = true, this.logNewExec = false, this.logSubdomains = true})`, `static const kernelDefault = AuditPolicy()`, `int get rawRestrictSelfFlags` encoding bit `0` (`!logSameExec` -> `1 << 0`), bit `1` (`logNewExec` -> `1 << 1`), and bit `2` (`!logSubdomains` -> `1 << 2`), value equality, `hashCode`, and `toString()`.

#### 5. `./lib/src/constants.dart` (Create)

*   **Type / Scope**: Pure-Dart SemVer-Extensible Diagnostic Constants
*   **Rationale**: Avoids Dart 3 `enum` exhaustiveness breakage when future minor `v1.x` releases add new steps or unsupported reasons, while keeping every top-level declaration in `./lib/src/constants.dart` 100% public-facing.
*   **Proposed Changes**:
    *   Define `@immutable final class LandlockStep` with private constructor `const LandlockStep._(this.name)` (`final String name` using `snake_case`) and `static const` instances: `probeVersion` (`'probe_version'`), `createRuleset` (`'create_ruleset'`), `openPath` (`'open_path'`), `statxPath` (`'statx_path'`), `addPathRule` (`'add_path_rule'`), `addNetPortRule` (`'add_net_port_rule'`), `getNoNewPrivs` (`'get_no_new_privs'`), `setNoNewPrivs` (`'set_no_new_privs'`), `restrictSelfTsync` (`'restrict_self_tsync'`), overriding `toString() => name`.
    *   Define `@immutable final class LandlockUnsupportedReason` with private constructor `const LandlockUnsupportedReason._(this.code)` (`final String code` using `snake_case`) and `static const` instances: `unsupportedOs` (`'unsupported_os'`), `unsupportedArchitecture` (`'unsupported_architecture'`), `missingNativeSymbols` (`'missing_native_symbols'`), `kernelUnsupported` (`'kernel_unsupported'`), `lsmDisabled` (`'lsm_disabled'`), `blockedBySeccomp` (`'blocked_by_seccomp'`), `abiVersionTooOld` (`'abi_version_too_old'`), overriding `toString() => code`.

#### 6. `./lib/src/exceptions.dart` (Create)

*   **Type / Scope**: Pure-Dart Typed Exception Hierarchy & Private Linux `errno` Mapper
*   **Rationale**: Exposes structured failure metadata (`step`, `errno`, `errnoName`, offending `path` or `port`, and calling-thread `noNewPrivsMutated` state) without sealing the base class so future `v1.x` releases can add specialized exception types without breaking SemVer.
*   **Proposed Changes**:
    *   Define library-private `String? _lookupLinuxErrnoName(int? errno)` mapping standard asm-generic Linux error integers (`EPERM: 1`, `ENOENT: 2`, `EINTR: 4`, `E2BIG: 7`, `EBADF: 9`, `ENOMEM: 12`, `EACCES: 13`, `EFAULT: 14`, `EXDEV: 18`, `ENOTDIR: 20`, `EISDIR: 21`, `EINVAL: 22`, `ENFILE: 23`, `EMFILE: 24`, `ENAMETOOLONG: 36`, `ENOSYS: 38`, `ELOOP: 40`, `ENOMSG: 42`, `EBADFD: 77`, `EOPNOTSUPP: 95`, `EAFNOSUPPORT: 97`).
    *   Define `abstract base class LandlockException implements Exception` with named-parameter constructor `LandlockException({required this.step, required this.message, this.errno, String? errnoName, this.noNewPrivsMutated = false}) : errnoName = errnoName ?? _lookupLinuxErrnoName(errno)` and formatted `toString()`.
    *   Define `final class LandlockUnsupportedException extends LandlockException` with `LandlockUnsupportedException({required this.unsupported, LandlockStep step = LandlockStep.probeVersion, super.noNewPrivsMutated = false}) : super(step: step, message: unsupported.message, errno: unsupported.rawErrno)` (`final LandlockUnsupported unsupported`, plus convenience getters `LandlockUnsupportedReason get reason => unsupported.reason` and `int? get detectedAbiVersion => unsupported.detectedAbiVersion`).
    *   Define `final class LandlockPathException extends LandlockException` with `LandlockPathException({required this.path, required this.requestedAccess, required super.step, required super.message, super.errno, super.errnoName, super.noNewPrivsMutated = false})`.
    *   Define `final class LandlockNetException extends LandlockException` with `LandlockNetException({required this.port, required this.isBind, required super.step, required super.message, super.errno, super.errnoName, super.noNewPrivsMutated = false})`.
    *   Define `final class LandlockSyscallException extends LandlockException` with `LandlockSyscallException({required super.step, required String message, int? errno, super.errnoName, super.noNewPrivsMutated = false}) : super(message: _appendSyscallHint(message, errno), errno: errno)` where `_appendSyscallHint` appends diagnostic hints when `errno == 7` (`E2BIG`, 16-domain stacking ceiling) or `errno == 1` / `13` (`EPERM` / `EACCES`, outer `seccomp` filter).

#### 7. `./lib/src/snapshot.dart` (Create)

*   **Type / Scope**: Pure-Dart Immutable Policy Snapshot & Serializer
*   **Rationale**: Gives containerized services startup visibility into applied rules, device-qualified file inodes (for diagnosing rotated `ConfigMap`/`Secret` or `/etc/resolv.conf` `EACCES` failures), and stripped `!S_IFDIR` bits without third-party logging dependencies.
*   **Proposed Changes**:
    *   Define `@immutable final class AppliedPathRule` with public named constructor `AppliedPathRule({required String inputPath, required bool isDirectory, required int devMajor, required int devMinor, required int inode, required FsAccess requestedAccess, required FsAccess effectiveAccess})`, value `operator ==`, `hashCode`, `toString()`, and `Map<String, Object> toMap()` returning keys `'input_path'` (`String`), `'is_directory'` (`bool`), `'dev_major'` (`int`), `'dev_minor'` (`int`), `'inode'` (`int`), `'requested_access'` (`requestedAccess.rawValue`), `'requested_access_formatted'` (`requestedAccess.format()`), `'effective_access'` (`effectiveAccess.rawValue`), and `'effective_access_formatted'` (`effectiveAccess.format()`).
    *   Define `@immutable final class LandlockPolicySnapshot` (retaining `Object` identity equality so list-bearing snapshots compare via `toMap()` or typed fields without `package:collection` boilerplate) with public named constructor wrapping all list fields in `List.unmodifiable`: `int targetAbiVersion`, `int detectedAbiVersion`, `int errataBitmask`, `FsAccess handledAccessFs`, `int handledAccessNetMask`, `IpcScope scopedIpc`, `AuditPolicy auditPolicy`, `List<AppliedPathRule> appliedPaths`, `List<String> skippedOptionalPaths`, `List<int> allowedBindTcpPorts`, `List<int> allowedConnectTcpPorts`, `Map<String, Object> toMap()` returning `'target_abi'` (`targetAbiVersion`), `'detected_abi'` (`detectedAbiVersion`), `'errata_mask'` (`errataBitmask`), `'handled_access_fs'` (`handledAccessFs.rawValue`), `'handled_access_net'` (`handledAccessNetMask`), `'scoped_ipc'` (`scopedIpc.rawValue`), `'audit_flags'` (`auditPolicy.rawRestrictSelfFlags`), `'applied_paths'` (`List<Map<String, Object>>.unmodifiable(appliedPaths.map((r) => r.toMap()))`), `'skipped_optional_paths'` (`skippedOptionalPaths`), `'allowed_bind_tcp_ports'` (`allowedBindTcpPorts`), and `'allowed_connect_tcp_ports'` (`allowedConnectTcpPorts`), plus `toString()` formatting ABI versions and applied/skipped rule counts.

#### 8. `./lib/src/outcomes.dart` (Create)

*   **Type / Scope**: Pure-Dart Same-Library `sealed` Outcome Hierarchy
*   **Rationale**: Houses `LandlockProbeResult`, `LandlockOutcome`, `LandlockValidationOutcome`, and all six concrete `final class` subtypes in one Dart library file under Dart 3 same-library sealed subtype rules so `LandlockUnsupported` implements all three sealed interfaces and downstream callers can construct every subtype in unit tests.
*   **Proposed Changes**:
    *   Declare `sealed class LandlockProbeResult`, `sealed class LandlockOutcome`, and `sealed class LandlockValidationOutcome`.
    *   Declare `@immutable` public named-constructor `final class` subtypes with formatted `toString()` implementations (implementing value `operator ==` and `hashCode` on scalar `LandlockProbeSupported` and `LandlockUnsupported`, and retaining `Object` identity equality on the four snapshot-bearing outcomes `LandlockEnforced`, `LandlockPartiallyEnforced`, `LandlockValid`, and `LandlockPartiallyValid`):
        *   `LandlockProbeSupported({required int abiVersion, required int errataBitmask, required bool canEnforceTsync})`
        *   `LandlockEnforced({required LandlockPolicySnapshot snapshot})` (with `List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths`)
        *   `LandlockPartiallyEnforced({required LandlockPolicySnapshot snapshot, required int requestedAbiVersion, required int effectiveAbiVersion})` (with `skippedOptionalPaths` getter)
        *   `LandlockValid({required LandlockPolicySnapshot snapshot})` (with `skippedOptionalPaths` getter)
        *   `LandlockPartiallyValid({required LandlockPolicySnapshot snapshot, required int requestedAbiVersion, required int effectiveAbiVersion})` (with `skippedOptionalPaths` getter)
        *   `LandlockUnsupported({required LandlockUnsupportedReason reason, required String message, int? detectedAbiVersion, int? rawErrno})` (implementing all three sealed supertypes).

#### 9. `./lib/src/plan.dart` (Create)

*   **Type / Scope**: Internal Immutable Compiled Execution Plan
*   **Rationale**: Freezes builder state into a validated, immutable value object prior to opening file descriptors or issuing system calls, guaranteeing non-destructive builder reuse across `validate()`, `tryEnforce()`, and `enforce()`.
*   **Proposed Changes**: Define `const int targetLandlockAbiV8 = 8`, `const int landlockRulesetAttrSizeV8 = 24`, `enum PathKindExpectation { directoryOnly, nonDirectoryOnly, any }`, `enum PlanExecutionMode { enforceStrict, tryEnforceBestEffort, validateOnly }`, `@immutable final class CompiledPathRule` (`String inputPath`, `FsAccess requestedAccess`, `PathKindExpectation expectation`, `bool followSymlinks`, `bool ifExists`), `@immutable final class CompiledNetPortRule` (`int port`, `bool isBind`), and `@immutable final class CompiledLandlockPlan` (`int targetAbiVersion`, `FsAccess handledAccessFs`, `int handledAccessNetMask`, `IpcScope scopedIpc`, `AuditPolicy auditPolicy`, `List<CompiledPathRule> pathRules`, `List<CompiledNetPortRule> netPortRules`).

#### 10. `./lib/src/backend.dart` (Create)

*   **Type / Scope**: Internal OS-Syscall Driver Interface, Pure-Dart Pipeline Executor, Conditional Router & Test Seam
*   **Rationale**: Places all post-probe control flow, `ifExists` branching, `!S_IFDIR` bit stripping, `PR_GET_NO_NEW_PRIVS` tracking, and `<= 2` open-FD cleanup in pure Dart above a thin `LandlockSyscallDriver` interface, routing to `'backend_ffi.dart'` under `if (dart.library.io)` and `'backend_stub.dart'` on Web/Wasm (`dart2js` and `dart2wasm`).
*   **Proposed Changes**:
    *   Define pure-Dart result records/value classes `SyscallResult` (`int value`, `int errno`), `StatxInfo` (`bool hasType`, `bool isDirectory`, `int devMajor`, `int devMinor`, `int inode`), and `abstract interface class LandlockSyscallDriver` with methods: `LandlockUnsupported? checkPlatformSupport()`, `SyscallResult probeAbiVersion()`, `SyscallResult probeErrata()`, `SyscallResult createRuleset({required int handledFs, required int handledNet, required int scopedIpc, required int attrSize})`, `SyscallResult openPathOPath(String path, {required bool resolveNoSymlinks})`, `(StatxInfo?, int errno) statxPath(int fd)`, `int addPathBeneathRule(int rulesetFd, {required int parentFd, required int allowedAccess})`, `int addNetPortRule(int rulesetFd, {required int port, required bool isBind})`, `SyscallResult getNoNewPrivs()`, `int setNoNewPrivs()`, `int restrictSelfTsync(int rulesetFd, {required int auditFlags})`, and `void closeFd(int fd)`. The four `int`-returning control methods (`addPathBeneathRule`, `addNetPortRule`, `setNoNewPrivs`, `restrictSelfTsync`) return `0` on success and a positive Linux `errno` (`> 0`) on `-1` failure.
    *   Implement pure-Dart `final class LandlockPipelineExecutor` enforcing the Section 3 Error Classification Matrix:
        1. `probe()`: if `checkPlatformSupport()` returns non-null, return that `LandlockUnsupported` result immediately; call `probeAbiVersion()` (mapping `ENOSYS [38] -> kernelUnsupported`, `EOPNOTSUPP [95] -> lsmDisabled`, `EPERM [1] | EACCES [13] -> blockedBySeccomp`, and any other `< 1` result to `kernelUnsupported` with `rawErrno`); when `abi >= 7`, query `probeErrata()` and degrade any negative return to `0` (`errata = rc.value >= 0 ? rc.value : 0`); return `LandlockProbeSupported(abiVersion: abi, errataBitmask: errata, canEnforceTsync: abi >= 8)`.
        2. `execute(CompiledLandlockPlan plan, PlanExecutionMode mode)` preflight & ruleset creation: run `probe()`, returning `LandlockUnsupported` (or `abiVersionTooOld` when `abi < 8`) in `tryEnforceBestEffort` / `validateOnly` and throwing `LandlockUnsupportedException(step: probeVersion)` in `enforceStrict`. Call `createRuleset`, classifying `EOPNOTSUPP` as `lsmDisabled`, `EPERM`/`EACCES`/`ENOSYS` as `blockedBySeccomp` (`LandlockUnsupported` vs. `LandlockUnsupportedException(step: createRuleset)`), and resource/other errors (`EMFILE`, `ENFILE`, `ENOMEM`, `E2BIG`) as `LandlockSyscallException(step: createRuleset, noNewPrivsMutated: false)`. Wrap `rulesetFd` in an outer `try / finally` calling `closeFd(rulesetFd)`.
        3. Path-rule loop (at most `rulesetFd` + 1 `pathFd` open concurrently): call `openPathOPath`; if `value < 0`, skip and record `inputPath` in `skippedOptionalPaths` strictly when `ifExists && errno == 2` (`ENOENT`), otherwise throw `LandlockPathException(step: openPath)`. Inside an inner `try / finally` closing `pathFd`, call `statxPath`, throwing `LandlockPathException(step: statxPath)` with `errno: statxErrno` if `statxInfo == null`, `errno: 22` (`EINVAL`) if `!hasType`, `errno: 20` (`ENOTDIR`) if `directoryOnly && !isDirectory`, `errno: 21` (`EISDIR`) if `nonDirectoryOnly && isDirectory`, or `errno: 22` (`EINVAL`) if `any && !isDirectory` and `(requestedAccess & FsAccess.nonDirectoryMaskAbiV8).isEmpty`. Call `addPathBeneathRule`, classifying `EPERM`/`EACCES`/`ENOSYS` (at any rule index) as `blockedBySeccomp` (`LandlockUnsupported` vs. `LandlockUnsupportedException(step: addPathRule)`) and any other non-zero `errno` as `LandlockPathException(step: addPathRule)`.
        4. Network-rule loop: for each `CompiledNetPortRule`, call `addNetPortRule`, classifying `EPERM`/`EACCES`/`ENOSYS` as `blockedBySeccomp` (`LandlockUnsupported` vs. `LandlockUnsupportedException(step: addNetPortRule)`) and any other non-zero `errno` (such as `EAFNOSUPPORT` or `EINVAL`) as `LandlockNetException(step: addNetPortRule)`.
        5. Dry-run vs. enforcement commit: if `mode == validateOnly`, return `LandlockValid(snapshot: snapshot)` (outer `finally` closes `rulesetFd`). Otherwise call `getNoNewPrivs()`; if `value < 0`, classify `EPERM`/`EACCES`/`ENOSYS` as `blockedBySeccomp` (`LandlockUnsupported` vs. `LandlockUnsupportedException(step: getNoNewPrivs)`) and other errors as `LandlockSyscallException(step: getNoNewPrivs, noNewPrivsMutated: false)`. When `value == 0`, call `setNoNewPrivs()`; if non-zero, classify `EPERM`/`EACCES`/`ENOSYS` as `blockedBySeccomp` (`step: setNoNewPrivs`) and other errors as `LandlockSyscallException(step: setNoNewPrivs, noNewPrivsMutated: false)`; once `setNoNewPrivs()` returns `0`, set `didMutateNoNewPrivs = true`. Call `restrictSelfTsync`; on non-zero `errno`, if `!didMutateNoNewPrivs` and `errno` is `EPERM`/`EACCES`/`ENOSYS`, return `LandlockUnsupported(blockedBySeccomp)` in `tryEnforceBestEffort` (or throw `LandlockUnsupportedException(step: restrictSelfTsync)` in `enforceStrict`), otherwise throw `LandlockSyscallException(step: restrictSelfTsync, errno: err, noNewPrivsMutated: didMutateNoNewPrivs)`. Return `LandlockEnforced(snapshot: snapshot)`.
    *   Expose package-internal `LandlockSyscallDriver? debugSyscallDriverOverride` (imported directly by `./test/`) and conditionally import `'backend_stub.dart' if (dart.library.io) 'backend_ffi.dart'`.

#### 11. `./lib/src/backend_stub.dart` (Create)

*   **Type / Scope**: Pure-Dart Web/Wasm (`dart2js` & `dart2wasm`) Syscall Driver
*   **Rationale**: Allows `package:landlock` to compile without errors or warnings on both `dart2js` and `dart2wasm`, reporting `LandlockUnsupportedReason.unsupportedOs`.
*   **Proposed Changes**: Implement `LandlockSyscallDriver createPlatformSyscallDriver()` returning `StubLandlockSyscallDriver` whose `checkPlatformSupport()` returns `LandlockUnsupported(reason: LandlockUnsupportedReason.unsupportedOs, message: 'Landlock requires a 64-bit Linux kernel (Linux 7.0+ / ABI v8+).')` and whose remaining 11 unreachable driver methods throw `UnsupportedError`.

#### 12. `./lib/src/uapi_ffi.dart` (Create)

*   **Type / Scope**: Private Linux `<linux/landlock.h>`, `open_how`, & `statx` FFI Structs and Architecture Constants (`dart:ffi` only)
*   **Rationale**: Concentrates all binary UAPI struct definitions, byte offsets, and `x86_64` versus `arm64` syscall numbers in one module without exposing `Struct` layouts publicly.
*   **Proposed Changes**:
    *   Declare `final class LandlockRulesetAttr extends Struct` with `@Uint64() external int handledAccessFs`, `@Uint64() external int handledAccessNet`, and `@Uint64() external int scoped` in that exact memory order, alongside `const int landlockRulesetAttrSizeV6 = 24`.
    *   Declare `@Packed(1) final class LandlockPathBeneathAttr extends Struct` (`@Uint64() external int allowedAccess`, `@Int32() external int parentFd`) with `const int landlockPathBeneathAttrSize = 12`.
    *   Declare `final class LandlockNetPortAttr extends Struct` (`@Uint64() external int allowedAccess`, `@Uint64() external int port`) with `const int landlockNetPortAttrSize = 16`.
    *   Declare `final class OpenHow extends Struct` (`@Uint64() external int flags`, `@Uint64() external int mode`, `@Uint64() external int resolve`) with `const int openHowStructSize = 24` and `const int resolveNoSymlinks = 0x04`.
    *   Define UAPI constants (`sysOpenat2 = 437`, `sysLandlockCreateRuleset = 444`, `sysLandlockAddRule = 445`, `sysLandlockRestrictSelf = 446`, `landlockCreateRulesetVersion = 1 << 0`, `landlockCreateRulesetErrata = 1 << 1`, `landlockRulePathBeneath = 1`, `landlockRuleNetPort = 2`, `landlockAccessNetBindTcp = 1 << 0`, `landlockAccessNetConnectTcp = 1 << 1`, `landlockRestrictSelfTsync = 1 << 3`, `prSetNoNewPrivs = 38`, `prGetNoNewPrivs = 39`, `atFdcwd = -100`, `atEmptyPath = 0x1000`, `atStatxDontSync = 0x4000`, `oPath = 0x200000`, `oCloexec = 0x80000`, `statxType = 0x0001`, `statxIno = 0x0100`, `sIfmt = 0xf000`, `sIfdir = 0x4000`) and `statx` byte offsets with their exact integer widths (`stxMaskOffset = 0` [`Uint32`], `stxModeOffset = 28` [`Uint16`, followed by 2 bytes of `__spare0` padding], `stxInoOffset = 32` [`Uint64`], `stxDevMajorOffset = 136` [`Uint32`], `stxDevMinorOffset = 140` [`Uint32`], `statxStructSize = 256`).
    *   Define `typedef ArchSyscallConfig = ({int sysStatx, int sysPrctl});` and `ArchSyscallConfig? resolveLinux64ArchConfig(Abi abi)` returning `(sysStatx: 332, sysPrctl: 157)` for `Abi.linuxX64`, `(sysStatx: 291, sysPrctl: 167)` for `Abi.linuxArm64`, and `null` otherwise, plus `bool isUnsupportedLinuxAbi(Abi abi)` matching `Abi.linuxArm`, `Abi.linuxIA32`, `Abi.linuxRiscv32`, and `Abi.linuxRiscv64`.

#### 13. `./lib/src/backend_ffi.dart` (Create)

*   **Type / Scope**: Native 64-Bit Linux FFI Syscall Driver (`dart:ffi` + `package:ffi`)
*   **Rationale**: Implements thin `glibc`- and `musl`-safe 7-argument leaf `_syscall6` bindings over three resident `libc` symbols (`syscall`, `close`, `__errno_location`), per-call thread-local `errno` capture, `Arena` struct allocation, and bounded `EINTR` retries.
*   **Proposed Changes**:
    *   Export `LandlockSyscallDriver createPlatformSyscallDriver()` matching `./lib/src/backend_stub.dart`.
    *   In `checkPlatformSupport()`, inspect `Abi.current()`: return `LandlockUnsupported(unsupportedArchitecture)` when `isUnsupportedLinuxAbi(abi)` is `true`, return `LandlockUnsupported(unsupportedOs)` for all non-Linux `Abi` values (throwing `UnsupportedError` if any of the remaining 11 driver methods are invoked on unsupported ABIs), and on `Abi.linuxX64` or `Abi.linuxArm64` execute eager `libc` symbol resolution before returning `null`.
    *   Eagerly resolve the three `libc` symbols once on supported 64-bit Linux via `DynamicLibrary.process().lookupFunction(..., isLeaf: true)` inside `try / on ArgumentError` (returning `LandlockUnsupported(missingNativeSymbols)` on lookup failure):
        1. `syscall`: `Long Function(Long, VarArgs<(Long, Long, Long, Long, Long, Long)>)` -> `int Function(int, int, int, int, int, int, int)`
        2. `close`: `Int Function(Int)` -> `int Function(int)`
        3. `__errno_location`: `Pointer<Int> Function()` -> `Pointer<Int> Function()`
    *   Enforce per-call `errno` and `EINTR` discipline:
        *   Zero thread-local `*errnoPtr = 0` immediately before each leaf `_syscall6` invocation and capture `errnoPtr.value` immediately on `-1` return before any `Arena` release or `closeFd`, returning `0` on success and positive `errno` (`> 0`) on `-1` failure for the four `int`-returning driver methods.
        *   Retry `SYS_openat2` (`openPathOPath`) and `SYS_statx` (`statxPath`) up to `16` times on `EINTR` (`4`), and perform **zero** `EINTR` retries on `close(fd)`.
    *   Allocate structs via `using((Arena arena) => ...)` (`package:ffi`) and pass these exact 7-argument `_syscall6` tuples (zero-padding trailing arguments):
        *   `probeAbiVersion()`: `_syscall6(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion, 0, 0, 0)`
        *   `probeErrata()`: `_syscall6(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetErrata, 0, 0, 0)`
        *   `createRuleset(...)`: `_syscall6(sysLandlockCreateRuleset, attrPtr.address, attrSize, 0, 0, 0, 0)`
        *   `openPathOPath(...)`: `_syscall6(sysOpenat2, atFdcwd, pathPtr.address, howPtr.address, openHowStructSize, 0, 0)` (`flags = oPath | oCloexec`, `mode = 0`, `resolve = resolveNoSymlinks ? 0x04 : 0`)
        *   `statxPath(fd)`: `_syscall6(arch.sysStatx, fd, emptyStrPtr.address, atEmptyPath | atStatxDontSync, statxType | statxIno, bufPtr.address, 0)` (defaulting `inode` to `0` if `statxIno` is unset in `stx_mask`)
        *   `addPathBeneathRule(...)`: `_syscall6(sysLandlockAddRule, rulesetFd, landlockRulePathBeneath, attrPtr.address, 0, 0, 0)` (`arg4` is `flags = 0`, no struct size parameter)
        *   `addNetPortRule(...)`: `_syscall6(sysLandlockAddRule, rulesetFd, landlockRuleNetPort, attrPtr.address, 0, 0, 0)` (`arg4` is `flags = 0`, no struct size parameter)
        *   `getNoNewPrivs()`: `_syscall6(arch.sysPrctl, prGetNoNewPrivs, 0, 0, 0, 0, 0)`
        *   `setNoNewPrivs()`: `_syscall6(arch.sysPrctl, prSetNoNewPrivs, 1, 0, 0, 0, 0)`
        *   `restrictSelfTsync(...)`: `_syscall6(sysLandlockRestrictSelf, rulesetFd, landlockRestrictSelfTsync | auditFlags, 0, 0, 0, 0)`

#### 14. `./lib/src/builder.dart` (Create)

*   **Type / Scope**: Pure-Dart `Landlock` Namespace & Validated `LandlockBuilder`
*   **Rationale**: Implements the reusable policy builder and runs all pure-Dart input validations eagerly across every host OS before delegating to `LandlockPipelineExecutor`.
*   **Proposed Changes**:
    *   Implement `final class Landlock` (private constructor `Landlock._()`) with `static LandlockProbeResult probe()` and `static LandlockBuilder abiV8()`.
    *   Implement `final class LandlockBuilder` (private constructor `LandlockBuilder._()`):
        *   Return `LandlockBuilder` (`return this;`) from every configuration method to enable fluent chaining and cascades.
        *   Validate method arguments eagerly: throw `ArgumentError` on empty path, interior `\u0000`, trailing `'/'` passed to `*Files`, `FsAccess.none`, or `IpcScope.none`; throw `RangeError` on TCP ports outside `1..65535`; throw `StateError` on `deny*Tcp` + `allow*Tcp`/`allowBindEphemeralTcp` conflicts while keeping repeated `deny*Tcp()` calls idempotent.
        *   Upgrade `allowPath` expectation to `PathKindExpectation.directoryOnly` whenever `path.endsWith('/')`, and deduplicate bind ports and connect ports independently in insertion order.
        *   At terminal call time (`enforce()`, `@useResult tryEnforce()`, `@useResult validate()`), verify that at least one dimension is active (`StateError` otherwise) and execute non-destructively via `LandlockPipelineExecutor`.

#### 15. `./lib/landlock.dart` (Modify)

*   **Type / Scope**: Single Public Barrel Export
*   **Rationale**: Exposes the complete public API while keeping all FFI structs, raw syscalls, internal plan models, and driver test seams private.
*   **Proposed Changes**: In Phase 1, export `'src/bitmasks.dart'`, `'src/constants.dart'`, `'src/exceptions.dart'`, `'src/snapshot.dart'`, and `'src/outcomes.dart'`; in Phase 2, add `export 'src/builder.dart';` alongside library-level Dartdoc referencing `[Landlock]` and `[LandlockBuilder]` and explaining the Linux 7.0+ (`TSYNC`) baseline and all six ABI v8 threat boundaries.

#### 16. `./test/landlock_test.dart` (Delete)

*   **Type / Scope**: Scaffold Placeholder Test Cleanup
*   **Rationale**: Removes the `Awesome` placeholder test in Phase 1.
*   **Proposed Changes**: Delete the file.

#### 17. `./test/bitmasks_and_types_test.dart` (Create)

*   **Type / Scope**: Pure-Dart Unit Test Suite
*   **Rationale**: Verifies bitmask algebra, Web-safe `without()` XOR bit clearing, narrow preset compositions, `AuditPolicy` flag bit positions (`0..2` vs `TSYNC` bit `3`), outcome construction, and snapshot serialization.
*   **Proposed Changes**: Test every `FsAccess` and `IpcScope` flag, `without()`, `contains()`, `format()`, and preset (`FsAccess.readWriteDir` excluding `refer`, `makeSym`, `makeChar`, `makeBlock`, `makeSock`, `makeFifo`, `ioctlDev`, `execute`; `FsAccess.readWriteFile` including `truncate` and excluding `ioctlDev`); test `AuditPolicy.rawRestrictSelfFlags`; test public named-constructor instantiation, `toString()`, and exhaustive `switch` matching across `LandlockOutcome`, `LandlockValidationOutcome`, and `LandlockProbeResult`; test value `operator ==` and `hashCode` on `AuditPolicy`, `AppliedPathRule`, `LandlockProbeSupported`, and `LandlockUnsupported`; test `LandlockUnsupportedException` `errno`/`errnoName` forwarding and `LandlockSyscallException` `E2BIG` (`7`) and `seccomp` (`1` / `13`) diagnostic hint enrichment; and test JSON-encodable `AppliedPathRule.toMap()` and `LandlockPolicySnapshot.toMap()`.

#### 18. `./test/builder_validation_test.dart` (Create)

*   **Type / Scope**: Cross-Platform Pure-Dart Builder Validation Test Suite
*   **Rationale**: Verifies that invalid configurations throw identically on macOS, Windows, Web/Wasm, and Linux before issuing kernel syscalls, without invoking live `restrict_self` inside the `dart test` runner VM.
*   **Proposed Changes**: Install a deterministic mock `LandlockSyscallDriver` via `debugSyscallDriverOverride` (reset in `tearDown`) for all valid-policy terminal calls (`validate()`, `tryEnforce()`, `enforce()`), and test fluent chaining (`builder.allowReadDirs(...).validate()`) and `..` cascades, zero-dimension `StateError`, interior `\u0000` NUL-byte `ArgumentError`, empty path `ArgumentError`, trailing-slash `ArgumentError` on `*Files` (`allowReadFiles(['/etc/hosts/'])`), `allowPath('/srv/', ...)` upgrading expectation to `directoryOnly`, empty-iterable opt-in (`allowReadDirs(const [])`, `allowBindTcp(const [])`, `allowConnectTcp(const [])`), idempotent repeated `deny*Tcp()` calls, order-independent `denyBindTcp`/`allowBindTcp`/`allowBindEphemeralTcp` and `denyConnectTcp`/`allowConnectTcp` `StateError` conflicts, TCP port `RangeError` (`0`, `-1`, `65536`), independent per-direction port deduplication (such as port `443` in both `allowBindTcp` and `allowConnectTcp`), and non-destructive builder reusability (`validate()` followed by `tryEnforce()` and `enforce()` against the mock driver).

#### 19. `./test/backend_pipeline_unit_test.dart` (Create)

*   **Type / Scope**: Mock Syscall-Driver Pipeline Unit Test Suite
*   **Rationale**: Exercises post-probe control-flow branches inside the production `LandlockPipelineExecutor` (`ifExists` branching, `statx` inode classification, `PR_GET_NO_NEW_PRIVS` pre-checking, and file-descriptor cleanup) on any OS or pre-7.0 CI runner without invoking `restrict_self`.
*   **Proposed Changes**: Inject a deterministic mock `LandlockSyscallDriver` via `package:landlock/src/backend.dart` (`debugSyscallDriverOverride`, reset in `tearDown`) to verify:
    *   `Landlock.probe()` returning `LandlockProbeSupported(canEnforceTsync: false, errataBitmask: 0)` on ABI `1..6` without calling `probeErrata()`, and degrading negative `probeErrata()` returns (`EINVAL`, `EPERM`) on ABI `>= 7` to `errataBitmask: 0`.
    *   `ENOSYS`, `EOPNOTSUPP`, `EPERM`, `EACCES`, and `1 <= ABI < 8` classification across `enforce()`, `tryEnforce()`, and `validate()`, plus post-probe `createRuleset` `EOPNOTSUPP` / `seccomp` (`EPERM`/`EACCES`/`ENOSYS`) vs. `EMFILE`/`ENOMEM` (`LandlockSyscallException`).
    *   VFS `openPathOPath` `EACCES` throwing `LandlockPathException` rather than being misclassified as `blockedBySeccomp`.
    *   `ifExists: true` skipping `ENOENT` (`errno == 2`) and recording `skippedOptionalPaths`, while throwing `LandlockPathException(ENOTDIR)` on any `ENOTDIR` (`errno == 20`, such as `'/etc/hosts/'` or `'/etc/hosts/sub'`).
    *   `followSymlinks: false` passing `resolveNoSymlinks: true` and surfacing `ELOOP` (`40`) as `LandlockPathException`.
    *   Character devices (`!isDirectory` `/dev/null`) succeeding on `*Files`, `statxPath` `(null, EACCES)` failure throwing `LandlockPathException(step: statxPath, errno: 13)`, and `allowPath` stripping directory-only bits on `!isDirectory` while throwing `LandlockPathException(step: statxPath, errno: 22)` if the stripped mask is empty.
    *   `addPathBeneathRule` and `addNetPortRule` classifying `EPERM`/`EACCES`/`ENOSYS` (at any rule index, including TCP-only policies) as `blockedBySeccomp`, `EBADFD` (`77`) as `LandlockPathException(step: addPathRule)`, and `EAFNOSUPPORT` (`97`) as `LandlockNetException(step: addNetPortRule)`.
    *   `getNoNewPrivs()` `< 0` and `setNoNewPrivs()` non-zero error handling (`blockedBySeccomp` vs. `LandlockSyscallException` with `noNewPrivsMutated: false`).
    *   `restrictSelfTsync` failure classification when `PR_GET_NO_NEW_PRIVS` returned `1` (`noNewPrivsMutated: false` -> `LandlockUnsupported(blockedBySeccomp)` on `EPERM` in `tryEnforce()`, `LandlockSyscallException` on `E2BIG`) versus when `PR_GET_NO_NEW_PRIVS` returned `0` and `PR_SET_NO_NEW_PRIVS` succeeded before `restrictSelfTsync` failed (`LandlockSyscallException` with `noNewPrivsMutated: true`).
    *   Open-FD tracking asserting `peakConcurrentOpenFds <= 2` and `finalOpenFds == 0` across every success and failure path.

#### 20. `./test/uapi_layout_test.dart` (Create)

*   **Type / Scope**: VM-Only FFI Binary Layout & Live Non-Mutating Probe Test Suite (`@TestOn('vm')`)
*   **Rationale**: Verifies binary ABI compatibility against `<linux/landlock.h>` and `<linux/openat2.h>` and runs safe in-process `Landlock.probe()` and `validate()` checks without restricting the `dart test` runner.
*   **Proposed Changes**: Annotate with `@TestOn('vm')`; assert `sizeOf<LandlockRulesetAttr>() == landlockRulesetAttrSizeV6` (`24`), `sizeOf<LandlockPathBeneathAttr>() == landlockPathBeneathAttrSize` (`12`, `@Packed(1)`), `sizeOf<LandlockNetPortAttr>() == landlockNetPortAttrSize` (`16`), and `sizeOf<OpenHow>() == openHowStructSize` (`24`); verify `resolveLinux64ArchConfig` for `Abi.linuxX64` (`sysStatx: 332, sysPrctl: 157`), `Abi.linuxArm64` (`sysStatx: 291, sysPrctl: 167`), and `isUnsupportedLinuxAbi` (`linuxArm`, `linuxIA32`, `linuxRiscv32`, `linuxRiscv64`); and execute `final probe = Landlock.probe();` and `final outcome = (Landlock.abiV8()..allowReadDirs([Directory.systemTemp.path])).validate();` asserting valid non-throwing results on the host machine.

#### 21. `./test/fixtures/sandbox_worker.dart` (Create)

*   **Type / Scope**: Subprocess AOT Live Kernel Enforcement Worker Fixture
*   **Rationale**: Isolates irreversible `landlock_restrict_self(..., TSYNC)` calls inside short-lived child processes so live kernel tests never restrict the `dart test` runner VM.
*   **Proposed Changes**: Implement a CLI fixture supporting `--noop` (immediate exit `0`) and 11 subcommand scenarios (using separate child runs whenever comparing `blocked` vs. `allowed` policies because `landlock_restrict_self` is irreversible per process):
    1. `fs_read_isolation`: allow `allowReadDirs([allowedDir])`; assert reading `$allowedDir/ok.txt` succeeds while reading sibling `$forbiddenDir/secret.txt` fails with `PathAccessException` (`errno == 13`, `EACCES`).
    2. `fs_write_and_truncate`: allow `allowReadDirs([roDir])` and `allowReadWriteDirs([rwDir])`; assert creating/truncating files in `roDir` fails with `EACCES` (`13`) while creating, writing, and `O_TRUNC` overwriting in `rwDir` succeeds.
    3. `fs_refer_blocked_vs_allowed`: in `--blocked` mode (`allowReadWriteDirs([dirA, dirB])`, default `allowRefer: false`), assert `File('$dirA/f').renameSync('$dirB/f')` fails with `FileSystemException` (`errno == 18`, `EXDEV`); in `--allowed` mode (`allowRefer: true`), assert the cross-directory `renameSync` succeeds.
    4. `fs_nofollow_symlink`: with `followSymlinks: false` (`RESOLVE_NO_SYMLINKS`), assert both a terminal trailing-slash directory symlink and a path traversing an intermediate directory symlink throw `LandlockPathException` (`errno == 40`, `ELOOP`) before `restrict_self`.
    5. `fs_async_io_threadpool_tsync`: warm up Dart's lazy `dart:io` worker thread pool via `await File('$allowedDir/ok.txt').readAsString()` **before** calling `enforce()`, then enforce `allowReadDirs([allowedDir])` and assert both synchronous `readAsStringSync()` and `await File('$forbiddenDir/secret.txt').readAsString()` on pre-existing `dart:io` worker threads fail with `EACCES` (`13`), proving VM-wide `TSYNC` propagation.
    6. `fs_exec_blocked_vs_allowed`: grant `allowReadExecuteDirs(['/usr', '/bin', '/lib', '/lib64'], ifExists: true)` and `allowReadFiles(['/etc/ld.so.cache'], ifExists: true)`; in `--blocked` mode (`allowReadFiles([workerExe])`), assert `Process.run(workerExe, ['--noop'])` fails with `ProcessException` (`EACCES`, `13`); in `--allowed` mode (`allowExecuteFiles([workerExe])`), assert exit `0`.
    7. `tcp_bind_and_connect_decoupled`: bind a parent loopback listener on `allowedConnectPort` and another on `blockedConnectPort`; enforce `allowBindTcp([allowedBindPort])` + `allowConnectTcp([allowedConnectPort])` on `127.0.0.1`, asserting `ServerSocket.bind` succeeds on `allowedBindPort` and fails with `SocketException` (`EACCES`, `13`) on another port, while `Socket.connect` succeeds to `allowedConnectPort` and fails with `SocketException` (`EACCES`, `13`) to `blockedConnectPort`.
    8. `tcp_ephemeral_port_zero`: enforce `allowBindEphemeralTcp()` (`port == 0`) + `denyConnectTcp()`; assert `ServerSocket.bind(InternetAddress.loopbackIPv4, 0)` succeeds while binding an explicit non-zero port and outbound `Socket.connect` both fail with `EACCES` (`13`).
    9. `ipc_signal_isolation`: invoke `libc` `kill(targetPid, 0)` via `isLeaf: true` `dart:ffi` paired with per-call `isLeaf: true` `__errno_location()` zeroing/capture to verify `0` pre-sandbox against `parentPid`, enforce `isolateIpc(IpcScope.signal)`, and assert `-1` with `errno == 1` (`EPERM`) against the unsandboxed `parentPid` (with zero signal delivery) and `0` against the worker's own `pid`.
    10. `ipc_abstract_unix_socket_isolation`: connect via `isLeaf: true` `dart:ffi` `DynamicLibrary.process()` (`socket(AF_UNIX = 1, SOCK_STREAM | SOCK_CLOEXEC = 1 | 0x80000, 0)` and `connect` paired with per-call `isLeaf: true` `__errno_location()` zeroing/capture, using a raw `sockaddr_un`: `sun_family = 1`, `sun_path[0] = 0` + UTF-8 socket name, `addrlen = 3 + nameBytes.length` so behavior is identical across Dart `3.3.0`..`3.14+`) to an abstract `AF_UNIX` listener bound by the unsandboxed parent; after `isolateIpc(IpcScope.abstractUnixSocket)`, assert cross-domain `connect` returns `-1` with `errno == 1` (`EPERM`) while connecting to an in-domain abstract `AF_UNIX` listener created by the worker itself returns `0`.
    11. `two_stage_stacked_revocation`: call `enforce()` first allowing `[dirA, dirB]`, verify both readable, then call `enforce()` a second time allowing only `[dirA]`, and assert `dirA` remains readable while `dirB` fails with `EACCES` (`13`).

#### 22. `./test/live_kernel_integration_test.dart` (Create)

*   **Type / Scope**: Single-Compile AOT Subprocess Integration Test Suite (`@TestOn('vm')`, `@Timeout(Duration(minutes: 3))`)
*   **Rationale**: Validates real Linux 7.0+ (`ABI >= 8`) kernel enforcement and AOT `DynamicLibrary.process()` symbol resolution while keeping per-test subprocess overhead at `~10` MB RSS instead of `~120` MB JIT cold starts.
*   **Proposed Changes**: Annotate with `@TestOn('vm')` and `@Timeout(Duration(minutes: 3))`. In `setUpAll`, call `Landlock.probe()`; if `probe` is `LandlockUnsupported` or `!probe.canEnforceTsync`, assert `tryEnforce()` returns `LandlockUnsupported` in-process and skip live enforcement subcases without failing the suite. When `canEnforceTsync` is `true`, locate the `dart` SDK CLI executable (checking sibling `dart` next to `Platform.resolvedExecutable` when its basename is `dartvm` or `dartaotruntime`, otherwise resolving `dart` on `PATH`), compile `./test/fixtures/sandbox_worker.dart` once via `dart compile exe` to `./.dart_tool/test_build/sandbox_worker_$pid` (avoiding `noexec` `/tmp` mounts and `ETXTBSY` collisions), bind the parent loopback TCP listeners and `dart:ffi` abstract `AF_UNIX` listener (`socket(1, 1 | 0x80000, 0)` with `SOCK_CLOEXEC`, `bind` with matching `sun_family = 1`, `sun_path[0] = 0`, `addrlen = 3 + nameBytes.length`, and `listen(fd, 8)`) needed by scenarios 7 and 10 (closing all listeners and deleting `sandbox_worker_$pid` in `tearDownAll`), and execute all 11 `sandbox_worker` scenarios (including separate `--blocked` and `--allowed` runs for scenarios 3 and 6) via `Process.run`.

#### 23. `./example/landlock_example.dart` (Delete)

*   **Type / Scope**: Scaffold Placeholder Example Cleanup
*   **Rationale**: Removes the `Awesome` placeholder example in Phase 1.
*   **Proposed Changes**: Delete the file.

#### 24. `./example/probe.dart` (Create)

*   **Type / Scope**: Runnable Capability Probe Example (`dart run ./example/probe.dart`)
*   **Rationale**: Demonstrates `Landlock.probe()`, ABI version and errata inspection, and JSON-serialized policy snapshot output across all Dart targets (including Web/Wasm smoke compilation).
*   **Proposed Changes**: Import only `dart:convert` and `package:landlock/landlock.dart` (zero `dart:io` imports); switch exhaustively on `Landlock.probe()` to print detected ABI support, `canEnforceTsync`, `errataBitmask`, or `LandlockUnsupported` reason, and run `final validation = (Landlock.abiV8()..allowReadDirs(['.'])).validate();`, printing `jsonEncode(validation.snapshot.toMap())` when `LandlockValid` or `LandlockPartiallyValid` and the unsupported diagnostic summary when `LandlockUnsupported`.

#### 25. `./example/http_server_sandbox.dart` (Create)

*   **Type / Scope**: Runnable Post-Boot Privilege-Drop HTTP Server Example (`dart run ./example/http_server_sandbox.dart`)
*   **Rationale**: Demonstrates the primary production server workflow (boot: read config, explicitly close secret file handle, bind `HttpServer` -> serve: restrict filesystem to read-only static directory, `denyBindTcp()`, isolate IPC scopes, and call `tryEnforce()` with startup snapshot logging).
*   **Proposed Changes**: When invoked without `--worker`, create a temporary directory in `Directory.systemTemp` containing `boot_secret.txt` and `public/index.html`, spawn `Platform.resolvedExecutable` with `[if (Platform.script.toFilePath() != Platform.resolvedExecutable) Platform.script.toFilePath(), '--worker', tempDir.path]` (working under both `dart run` and `dart compile exe` without recursive forking), delete `tempDir` in an unsandboxed `finally` block (avoiding post-sandbox `EACCES` on `REMOVE_FILE`/`REMOVE_DIR` and avoiding `/tmp` leaks), and exit with the worker's status (`0`). In `--worker <tempDir>` mode, read and explicitly close `boot_secret.txt`, bind `HttpServer` to numeric `InternetAddress.loopbackIPv4` (`127.0.0.1`, port `0`), apply a `Landlock.abiV8()` policy (`allowReadDirs(['$tempDir/public'])`, `denyBindTcp()`, `isolateIpc()`) via `tryEnforce()`, switch exhaustively on `LandlockOutcome` (logging `snapshot.toMap()` and asserting `EACCES` on re-opening `boot_secret.txt` and binding a second `ServerSocket` when `LandlockEnforced`, logging a degraded-enforcement warning when `LandlockPartiallyEnforced`, or logging `LandlockUnsupported` on non-Linux / pre-7.0 hosts), fetch `http://127.0.0.1:$port/index.html` over numeric loopback (`200 OK`), close the server, and exit `0`.

#### 26. `./README.md` (Modify)

*   **Type / Scope**: Package Documentation & Operational Guide
*   **Rationale**: Documents Landlock ABI v8 (`Linux 7.0+` `TSYNC`) semantics, Dart VM multithreading constraints, container symlink and inode-rotation handling, and runtime failure diagnosis.
*   **Proposed Changes**: Document quickstart usage, `enforce()` vs. `tryEnforce()` vs. `validate()`, the Landlock ABI v1–v8 compatibility matrix (explaining why Dart VM worker/`dart:io` thread pools require ABI v8 `TSYNC`), independent FS / `BIND_TCP` / `CONNECT_TCP` / IPC controls, all six ABI v8 threat-model boundaries, container filesystem examples (Chiselled Ubuntu, Distroless `base`/`cc`, Alpine `musl`, Debian/Ubuntu `/etc/ssl/certs` -> `/usr/share/ca-certificates` symlinks, rotated Kubernetes `ConfigMap`/`Secret` parent directories), and host `auditd` / `LandlockPolicySnapshot` diagnostic steps.

#### 27. `./CHANGELOG.md` (Modify)

*   **Type / Scope**: Release History
*   **Rationale**: Records the `1.0.0` initial public release scope and Linux 7.0+ (`ABI v8`) enforcement requirement for `pub.dev` publishing compliance.
*   **Proposed Changes**: Replace placeholder `1.0.0` entry with concise release notes summarizing `Landlock.probe()`, `Landlock.abiV8()`, `enforce()` / `tryEnforce()` / `validate()`, decoupled FS/TCP/IPC dimensions, and pure-Dart zero-C-toolchain FFI support on 64-bit Linux (`x86_64` and `arm64`).

### Verification Plan

*   **Static Analysis, Linting & Dartdoc Links**: `dart analyze --fatal-infos` across `./lib/`, `./test/`, and `./example/` and `dart doc --validate-links --output=./.dart_tool/doc` must exit `0` with zero errors, warnings, or broken doc links.
*   **Formatting & Pub Validation**: `dart format --output=none --set-exit-if-changed ./lib ./test ./example` and `dart pub publish --dry-run` (with a clean Git working tree containing the existing `./LICENSE` and created `./.pubignore`) must exit `0` with zero warnings.
*   **In-Process Unit, Layout & Coverage Checks (All Platforms)**: `dart test ./test/bitmasks_and_types_test.dart ./test/builder_validation_test.dart ./test/backend_pipeline_unit_test.dart ./test/uapi_layout_test.dart` must pass on any host OS/kernel (including `finalOpenFds == 0` and `peakConcurrentOpenFds <= 2` assertions across every mocked failure path), and `rm -rf ./.dart_tool/coverage && dart test --coverage=./.dart_tool/coverage ./test/bitmasks_and_types_test.dart ./test/builder_validation_test.dart ./test/backend_pipeline_unit_test.dart && dart run coverage:format_coverage --lcov --in=./.dart_tool/coverage --out=./.dart_tool/coverage/lcov.info --report-on=lib/src/bitmasks.dart --report-on=lib/src/constants.dart --report-on=lib/src/exceptions.dart --report-on=lib/src/snapshot.dart --report-on=lib/src/outcomes.dart --report-on=lib/src/plan.dart --report-on=lib/src/builder.dart --report-on=lib/src/backend.dart` must achieve **`>= 95%` line coverage** across the eight pure-Dart core modules.
*   **Web & Wasm Compilation Checks**: `mkdir -p ./.dart_tool/test_build && dart compile js ./example/probe.dart -o ./.dart_tool/test_build/probe.js && dart compile wasm ./example/probe.dart -o ./.dart_tool/test_build/probe.wasm` must exit `0` to confirm zero leaked `dart:io` imports and valid `if (dart.library.io)` stub routing on both Web targets.
*   **Live Linux 7.0+ AOT Subprocess Integration Suite**: `dart test ./test/live_kernel_integration_test.dart` on a Linux 7.0+ (`ABI >= 8`, `x86_64` or `arm64`) host must compile `sandbox_worker` via `dart compile exe` and pass all 11 live kernel enforcement scenarios (verifying synchronous and `async` `dart:io` thread-pool blocking under `TSYNC`, `TRUNCATE`, opt-in `REFER`, `SYS_openat2` `RESOLVE_NO_SYMLINKS` on terminal and intermediate symlinks, `FsAccess.execute`, decoupled `BIND_TCP` / `CONNECT_TCP` / ephemeral port `0`, `IpcScope.signal` via `kill(parentPid, 0)`, `IpcScope.abstractUnixSocket`, and nested two-domain revocation).
*   **Runnable Examples**: `dart run ./example/probe.dart` and `dart run ./example/http_server_sandbox.dart` must execute and exit `0`.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via the Elephant-Goldfish Model (EGM). -->

*Drafted with the Elephant-Goldfish Model (EGM)*
