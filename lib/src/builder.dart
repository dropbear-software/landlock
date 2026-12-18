import 'package:meta/meta.dart';

import 'backend.dart';
import 'bitmasks.dart';
import 'exceptions.dart';
import 'outcomes.dart';
import 'plan.dart';

/// Entrypoint for probing Linux Landlock capabilities and creating pinned policy builders.
///
/// Whole-process multithreaded enforcement in Dart requires **Landlock ABI v8**
/// (`LANDLOCK_RESTRICT_SELF_TSYNC`, mainline **Linux 7.0+**) on 64-bit `x86_64`
/// or `arm64` Linux so the Landlock domain applies atomically across all Dart VM
/// worker threads, `Isolate`s, and `dart:io` background threads.
final class Landlock {
  Landlock._(); // coverage:ignore-line

  /// Probes live Linux kernel Landlock capabilities on the current host.
  ///
  /// Never caches results (so post-startup `seccomp` filter installation is
  /// reflected) and never throws on any operating system or Web/Wasm target.
  static LandlockProbeResult probe() =>
      LandlockPipelineExecutor(resolveActiveSyscallDriver()).probe();

  /// Creates a reusable policy builder pinned to Landlock ABI v8 (`Linux 7.0+`).
  ///
  /// All four restriction dimensions (Filesystem, Inbound TCP `bind`, Outbound
  /// TCP `connect`, and IPC scoping) start untouched until explicitly opted into
  /// on the returned [LandlockBuilder].
  static LandlockBuilder abiV8() => LandlockBuilder._();
}

/// Reusable, non-destructive policy builder pinned to Landlock ABI v8 (`Linux 7.0+`).
///
/// Every configuration method returns `this` to support both fluent `.` chaining
/// and `..` cascades. Terminal operations ([validate], [tryEnforce], and
/// [enforce]) compile an immutable execution plan without consuming the builder.
///
/// Call terminal operations at a quiescent startup checkpoint (after reading
/// startup secrets, closing their file handles, and binding listening sockets,
/// before serving concurrent multi-Isolate traffic).
final class LandlockBuilder {
  LandlockBuilder._();

  bool _restrictFs = false;
  final List<CompiledPathRule> _pathRules = <CompiledPathRule>[];

  bool _denyBindTcp = false;
  bool _calledAllowBindTcp = false;
  bool _handleBindTcp = false;
  final Set<int> _bindTcpPorts = <int>{};

  bool _denyConnectTcp = false;
  bool _calledAllowConnectTcp = false;
  bool _handleConnectTcp = false;
  final Set<int> _connectTcpPorts = <int>{};

  IpcScope _scopedIpc = IpcScope.none;
  AuditPolicy _auditPolicy = AuditPolicy.kernelDefault;

  static void _validatePathString(
    String path, {
    required String paramName,
    required bool forbidTrailingSlash,
  }) {
    if (path.isEmpty) {
      throw ArgumentError.value(
        path,
        paramName,
        'Filesystem path must not be empty.',
      );
    }
    if (path.contains('\u0000')) {
      throw ArgumentError.value(
        path,
        paramName,
        'Filesystem path must not contain interior NUL ("\\u0000") bytes.',
      );
    }
    if (forbidTrailingSlash && path.endsWith('/')) {
      throw ArgumentError.value(
        path,
        paramName,
        'Non-directory file path helpers reject paths ending in "/".',
      );
    }
  }

  static List<String> _validatePathList(
    Iterable<String> paths, {
    required bool forbidTrailingSlash,
  }) {
    final validated = <String>[];
    for (final path in paths) {
      _validatePathString(
        path,
        paramName: 'paths',
        forbidTrailingSlash: forbidTrailingSlash,
      );
      validated.add(path);
    }
    return validated;
  }

  static List<int> _validateTcpPorts(Iterable<int> ports) {
    final validated = <int>[];
    for (final port in ports) {
      RangeError.checkValueInInterval(port, 1, 65535, 'ports');
      validated.add(port);
    }
    return validated;
  }

  void _addPathRules(
    List<String> validatedPaths, {
    required FsAccess access,
    required PathKindExpectation expectation,
    required bool followSymlinks,
    required bool ifExists,
  }) {
    _restrictFs = true;
    for (final path in validatedPaths) {
      _pathRules.add(
        CompiledPathRule(
          inputPath: path,
          requestedAccess: access,
          expectation: expectation,
          followSymlinks: followSymlinks,
          ifExists: ifExists,
        ),
      );
    }
  }

  /// Enables deny-all filesystem handling (`FsAccess.allAbiV8`) for this ruleset.
  ///
  /// Composes with `allow*` path helpers; calling this alone denies all
  /// filesystem `open(2)` / directory mutations across the entire VFS while
  /// leaving already-open file descriptors, TCP, and IPC untouched.
  LandlockBuilder restrictFilesystem() {
    _restrictFs = true;
    return this;
  }

  /// Grants read-only directory hierarchy access ([FsAccess.readDirOnly]) to [paths].
  ///
  /// Enables filesystem restriction (`FsAccess.allAbiV8`), even if [paths] is
  /// empty. Note that symbolic links inside an allowed directory pointing
  /// outside that directory hierarchy (such as `/etc/ssl/certs` linking into
  /// `/usr/share/ca-certificates`) require allowing the target hierarchy too.
  ///
  /// When [followSymlinks] is `false`, `SYS_openat2` enforces
  /// `RESOLVE_NO_SYMLINKS` and rejects any terminal or intermediate symlink with
  /// `ELOOP`. When [ifExists] is `true`, paths failing strictly with `ENOENT`
  /// are skipped and recorded in `skippedOptionalPaths`.
  LandlockBuilder allowReadDirs(
    Iterable<String> paths, {
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: false);
    _addPathRules(
      validated,
      access: FsAccess.readDirOnly,
      expectation: PathKindExpectation.directoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants narrow read-write directory hierarchy access ([FsAccess.readWriteDir]) to [paths].
  ///
  /// By default, [allowRefer] (`LANDLOCK_ACCESS_FS_REFER`) and [allowSymlinks]
  /// (`LANDLOCK_ACCESS_FS_MAKE_SYM`) are disabled to prevent cross-directory
  /// hardlink/rename escapes between multiple writable directories in the same
  /// layer (for example `/tmp` and `/var/app/db`) and symlink-planting attacks.
  ///
  /// Set [allowRefer] to `true` when your application performs atomic
  /// temp-file-and-rename updates across different subdirectories within an
  /// allowed directory tree (avoiding `EXDEV`), and avoid enabling [allowRefer]
  /// simultaneously on untrusted `/tmp` and sensitive data directories in the
  /// same ruleset layer. Never grant writable access to `/proc` or `'/'`.
  LandlockBuilder allowReadWriteDirs(
    Iterable<String> paths, {
    bool allowRefer = false,
    bool allowSymlinks = false,
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: false);
    var access = FsAccess.readWriteDir;
    if (allowRefer) {
      access = access | FsAccess.refer;
    }
    if (allowSymlinks) {
      access = access | FsAccess.makeSym;
    }
    _addPathRules(
      validated,
      access: access,
      expectation: PathKindExpectation.directoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants read-and-execute directory hierarchy access ([FsAccess.readExecuteDir]) to [paths].
  ///
  /// Suitable for read-only executable and shared-library trees such as `/usr`,
  /// `/bin`, `/lib`, and `/lib64` (with `ifExists: true` for cross-arch
  /// portability).
  LandlockBuilder allowReadExecuteDirs(
    Iterable<String> paths, {
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: false);
    _addPathRules(
      validated,
      access: FsAccess.readExecuteDir,
      expectation: PathKindExpectation.directoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants read-only access ([FsAccess.readFileOnly]) to non-directory [paths].
  ///
  /// Rejects paths ending in `'/'` eagerly with [ArgumentError], and rejects
  /// directory inodes at validation/enforcement time with [LandlockPathException]
  /// (`EISDIR`). Remember that file rules pin the startup **inode**; files
  /// replaced via atomic `rename(2)` or Kubernetes `Secret`/`ConfigMap` swaps
  /// require allowing their parent directory via [allowReadDirs].
  LandlockBuilder allowReadFiles(
    Iterable<String> paths, {
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: true);
    _addPathRules(
      validated,
      access: FsAccess.readFileOnly,
      expectation: PathKindExpectation.nonDirectoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants read, write, and truncate access ([FsAccess.readWriteFile]) to non-directory [paths].
  ///
  /// Set [allowIoctlDev] to `true` only when opening character or block devices
  /// (such as interactive TTYs) after sandboxing that require `ioctl(2)`.
  /// Rejects paths ending in `'/'` eagerly with [ArgumentError].
  LandlockBuilder allowReadWriteFiles(
    Iterable<String> paths, {
    bool allowIoctlDev = false,
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: true);
    final access = allowIoctlDev
        ? (FsAccess.readWriteFile | FsAccess.ioctlDev)
        : FsAccess.readWriteFile;
    _addPathRules(
      validated,
      access: access,
      expectation: PathKindExpectation.nonDirectoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants read-and-execute access ([FsAccess.executeFile]) to non-directory executable [paths].
  ///
  /// Rejects paths ending in `'/'` eagerly with [ArgumentError].
  LandlockBuilder allowExecuteFiles(
    Iterable<String> paths, {
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    final validated = _validatePathList(paths, forbidTrailingSlash: true);
    _addPathRules(
      validated,
      access: FsAccess.executeFile,
      expectation: PathKindExpectation.nonDirectoryOnly,
      followSymlinks: followSymlinks,
      ifExists: ifExists,
    );
    return this;
  }

  /// Grants custom [access] rights to [path], adapting non-directory targets automatically.
  ///
  /// Throws [ArgumentError] if [path] is empty, contains NUL bytes, or [access]
  /// is [FsAccess.none]. When [path] ends with `'/'`, the target must resolve to
  /// a directory (`S_IFDIR`). When [path] resolves to a non-directory inode,
  /// [access] is intersected with [FsAccess.nonDirectoryMaskAbiV8] (throwing
  /// [LandlockPathException] with `EINVAL` if the resulting mask is empty).
  LandlockBuilder allowPath(
    String path,
    FsAccess access, {
    bool followSymlinks = true,
    bool ifExists = false,
  }) {
    _validatePathString(
      path,
      paramName: 'path',
      forbidTrailingSlash: false,
    );
    if (access.isEmpty) {
      throw ArgumentError.value(
        access,
        'access',
        'FsAccess mask must not be empty (FsAccess.none).',
      );
    }
    _restrictFs = true;
    _pathRules.add(
      CompiledPathRule(
        inputPath: path,
        requestedAccess: access,
        expectation: path.endsWith('/')
            ? PathKindExpectation.directoryOnly
            : PathKindExpectation.any,
        followSymlinks: followSymlinks,
        ifExists: ifExists,
      ),
    );
    return this;
  }

  /// Denies all future inbound TCP `bind(2)` calls while leaving outbound `CONNECT_TCP` untouched.
  ///
  /// Idempotent across repeated calls. Throws [StateError] if combined with
  /// [allowBindTcp] or [allowBindEphemeralTcp].
  LandlockBuilder denyBindTcp() {
    if (_calledAllowBindTcp) {
      throw StateError(
        'Cannot combine denyBindTcp() with allowBindTcp() or allowBindEphemeralTcp().',
      );
    }
    _denyBindTcp = true;
    _handleBindTcp = true;
    return this;
  }

  /// Restricts inbound TCP `bind(2)` to the deduplicated ports in [ports] (`1..65535`).
  ///
  /// Leaves outbound `CONNECT_TCP` untouched unless configured separately.
  /// Passing an empty iterable enables `BIND_TCP` handling with zero allowed
  /// ports. Avoid adding more than ~1,024 discrete ports (each rule allocates a
  /// kernel red-black tree node). Use [allowBindEphemeralTcp] for port `0`.
  ///
  /// Throws [RangeError] if any port is outside `1..65535`, or [StateError] if
  /// combined with [denyBindTcp].
  LandlockBuilder allowBindTcp(Iterable<int> ports) {
    if (_denyBindTcp) {
      throw StateError(
        'Cannot combine allowBindTcp() with denyBindTcp().',
      );
    }
    final validated = _validateTcpPorts(ports);
    _calledAllowBindTcp = true;
    _handleBindTcp = true;
    _bindTcpPorts.addAll(validated);
    return this;
  }

  /// Allows binding ephemeral TCP ports (`port == 0` in `bind(2)`).
  ///
  /// Note that Linux Landlock hooks `bind(2)` rather than `listen(2)`, so
  /// permitting port `0` also permits `ServerSocket.bind(address, 0)` listening
  /// sockets in addition to explicit client ephemeral binds.
  ///
  /// Throws [StateError] if combined with [denyBindTcp].
  LandlockBuilder allowBindEphemeralTcp() {
    if (_denyBindTcp) {
      throw StateError(
        'Cannot combine allowBindEphemeralTcp() with denyBindTcp().',
      );
    }
    _calledAllowBindTcp = true;
    _handleBindTcp = true;
    _bindTcpPorts.add(0);
    return this;
  }

  /// Denies all future outbound TCP `connect(2)` calls while leaving inbound `BIND_TCP` untouched.
  ///
  /// Idempotent across repeated calls. Throws [StateError] if combined with
  /// [allowConnectTcp].
  LandlockBuilder denyConnectTcp() {
    if (_calledAllowConnectTcp) {
      throw StateError(
        'Cannot combine denyConnectTcp() with allowConnectTcp().',
      );
    }
    _denyConnectTcp = true;
    _handleConnectTcp = true;
    return this;
  }

  /// Restricts outbound TCP `connect(2)` destination ports to [ports] (`1..65535`).
  ///
  /// Leaves inbound `BIND_TCP` untouched unless configured separately. Note
  /// that Landlock TCP rules do not restrict UDP (`RawDatagramSocket`, QUIC,
  /// DNS over UDP) or pathname UNIX domain sockets in ABI v8.
  ///
  /// Throws [RangeError] if any port is outside `1..65535`, or [StateError] if
  /// combined with [denyConnectTcp].
  LandlockBuilder allowConnectTcp(Iterable<int> ports) {
    if (_denyConnectTcp) {
      throw StateError(
        'Cannot combine allowConnectTcp() with denyConnectTcp().',
      );
    }
    final validated = _validateTcpPorts(ports);
    _calledAllowConnectTcp = true;
    _handleConnectTcp = true;
    _connectTcpPorts.addAll(validated);
    return this;
  }

  /// Denies both inbound TCP `bind(2)` and outbound TCP `connect(2)`.
  ///
  /// Equivalent to calling [denyBindTcp] and [denyConnectTcp]. Throws
  /// [StateError] if either direction was previously configured with `allow*Tcp`.
  LandlockBuilder denyAllTcp() {
    if (_calledAllowBindTcp) {
      throw StateError(
        'Cannot combine denyAllTcp() with allowBindTcp() or allowBindEphemeralTcp().',
      );
    }
    if (_calledAllowConnectTcp) {
      throw StateError(
        'Cannot combine denyAllTcp() with allowConnectTcp().',
      );
    }
    return denyBindTcp().denyConnectTcp();
  }

  /// Isolates IPC primitives in [scopes] from processes outside this Landlock domain.
  ///
  /// Defaults to [IpcScope.allAbiV8] ([IpcScope.abstractUnixSocket] and
  /// [IpcScope.signal]). Multiple calls union their scope masks. Throws
  /// [ArgumentError] if [scopes] is [IpcScope.none].
  LandlockBuilder isolateIpc([IpcScope scopes = IpcScope.allAbiV8]) {
    if (scopes.isEmpty) {
      throw ArgumentError.value(
        scopes,
        'scopes',
        'IpcScope mask must not be empty (IpcScope.none).',
      );
    }
    _scopedIpc = _scopedIpc | scopes;
    return this;
  }

  /// Sets the kernel `AUDIT_LANDLOCK_ACCESS` audit logging policy for this domain.
  ///
  /// Defaults to [AuditPolicy.kernelDefault] (`0` raw flags).
  LandlockBuilder withAuditPolicy(AuditPolicy policy) {
    _auditPolicy = policy;
    return this;
  }

  CompiledLandlockPlan _compilePlan() {
    final handledFs = _restrictFs ? FsAccess.allAbiV8 : FsAccess.none;
    final handledNet = (_handleBindTcp ? landlockNetBindTcpBit : 0) |
        (_handleConnectTcp ? landlockNetConnectTcpBit : 0);
    if (handledFs.isEmpty && handledNet == 0 && _scopedIpc.isEmpty) {
      throw StateError(
        'At least one Landlock restriction dimension (filesystem, inbound TCP, '
        'outbound TCP, or IPC scope) must be configured before calling '
        'validate(), tryEnforce(), or enforce().',
      );
    }
    final netRules = <CompiledNetPortRule>[
      for (final port in _bindTcpPorts)
        CompiledNetPortRule(port: port, isBind: true),
      for (final port in _connectTcpPorts)
        CompiledNetPortRule(port: port, isBind: false),
    ];
    return CompiledLandlockPlan(
      targetAbiVersion: targetLandlockAbiV8,
      handledAccessFs: handledFs,
      handledAccessNetMask: handledNet,
      scopedIpc: _scopedIpc,
      auditPolicy: _auditPolicy,
      pathRules: _pathRules,
      netPortRules: netRules,
    );
  }

  /// Enforces this Landlock policy across all threads in the Dart VM (fail-closed).
  ///
  /// Requires 64-bit Linux (`x86_64` or `arm64`) running Linux 7.0+ (Landlock
  /// ABI v8+ with `LANDLOCK_RESTRICT_SELF_TSYNC`). Throws [StateError] if zero
  /// restriction dimensions were configured, or a [LandlockException] subclass
  /// ([LandlockUnsupportedException], [LandlockPathException],
  /// [LandlockNetException], or [LandlockSyscallException]) if the host or any
  /// rule cannot be enforced.
  LandlockEnforced enforce() {
    final plan = _compilePlan();
    return LandlockPipelineExecutor(resolveActiveSyscallDriver()).enforce(plan);
  }

  /// Enforces this policy when supported, returning a typed [LandlockOutcome] on unsupported hosts.
  ///
  /// Returns [LandlockUnsupported] without mutating any OS thread when running
  /// on macOS, Windows, Web/Wasm, gVisor, pre-7.0 Linux kernels (`ABI < 8`), or
  /// containers whose `seccomp` filter blocks Landlock control syscalls. Still
  /// throws [StateError] on empty policies and [LandlockPathException] /
  /// [LandlockNetException] / [LandlockSyscallException] on invalid rules or
  /// missing required paths (`ifExists: false`).
  @useResult
  LandlockOutcome tryEnforce() {
    final plan = _compilePlan();
    return LandlockPipelineExecutor(resolveActiveSyscallDriver())
        .tryEnforce(plan);
  }

  /// Performs a non-mutating kernel preflight check of all rules without restricting the process.
  ///
  /// Creates a real kernel Landlock ruleset descriptor, opens every configured
  /// path with `O_PATH | O_CLOEXEC`, validates directory vs. non-directory inode
  /// types via `SYS_statx`, registers all path and TCP rules via
  /// `landlock_add_rule`, and closes every descriptor **without** setting
  /// `no_new_privs` or calling `landlock_restrict_self`. Safe to run directly
  /// inside `dart test` suites on Linux 7.0+ hosts.
  @useResult
  LandlockValidationOutcome validate() {
    final plan = _compilePlan();
    return LandlockPipelineExecutor(resolveActiveSyscallDriver())
        .validate(plan);
  }
}
