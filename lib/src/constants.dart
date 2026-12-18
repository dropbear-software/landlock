import 'package:meta/meta.dart';

/// Identifies the execution pipeline stage where a Landlock operation failed.
///
/// Implemented as a final class with a private constructor rather than an
/// `enum` so new pipeline stages can be added in minor `v1.x` releases without
/// breaking exhaustive `switch` statements in downstream packages.
@immutable
final class LandlockStep {
  const LandlockStep._(this.name);

  /// Machine-readable `snake_case` identifier for this pipeline stage.
  final String name;

  /// Probing platform architecture, native symbols, and Landlock ABI version.
  static const LandlockStep probeVersion = LandlockStep._('probe_version');

  /// Creating the kernel Landlock ruleset file descriptor (`landlock_create_ruleset`).
  static const LandlockStep createRuleset = LandlockStep._('create_ruleset');

  /// Opening a filesystem target with `SYS_openat2` (`O_PATH | O_CLOEXEC`).
  static const LandlockStep openPath = LandlockStep._('open_path');

  /// Inspecting an opened `O_PATH` file descriptor via `SYS_statx`.
  static const LandlockStep statxPath = LandlockStep._('statx_path');

  /// Attaching a `LANDLOCK_RULE_PATH_BENEATH` rule via `landlock_add_rule`.
  static const LandlockStep addPathRule = LandlockStep._('add_path_rule');

  /// Attaching a `LANDLOCK_RULE_NET_PORT` rule via `landlock_add_rule`.
  static const LandlockStep addNetPortRule =
      LandlockStep._('add_net_port_rule');

  /// Querying current calling-thread `no_new_privs` state via `prctl(PR_GET_NO_NEW_PRIVS)`.
  static const LandlockStep getNoNewPrivs = LandlockStep._('get_no_new_privs');

  /// Enabling `no_new_privs` via `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
  static const LandlockStep setNoNewPrivs = LandlockStep._('set_no_new_privs');

  /// Committing the ruleset across all process threads via `landlock_restrict_self(..., TSYNC)`.
  static const LandlockStep restrictSelfTsync =
      LandlockStep._('restrict_self_tsync');

  @override
  String toString() => name;
}

/// Identifies why Landlock ABI v8+ whole-process sandboxing is unavailable on the current host.
///
/// Implemented as a final class with a private constructor rather than an
/// `enum` so additional platform diagnostics can be introduced in minor `v1.x`
/// releases without breaking SemVer `switch` exhaustiveness.
@immutable
final class LandlockUnsupportedReason {
  const LandlockUnsupportedReason._(this.code);

  /// Machine-readable `snake_case` diagnostic reason code.
  final String code;

  /// The running operating system or Web/Wasm target is not Linux.
  static const LandlockUnsupportedReason unsupportedOs =
      LandlockUnsupportedReason._('unsupported_os');

  /// The running Linux CPU ABI is outside the supported 64-bit `x86_64` and `arm64` targets.
  static const LandlockUnsupportedReason unsupportedArchitecture =
      LandlockUnsupportedReason._('unsupported_architecture');

  /// Required `libc` symbols (`syscall`, `close`, `__errno_location`) could not be resolved dynamically.
  static const LandlockUnsupportedReason missingNativeSymbols =
      LandlockUnsupportedReason._('missing_native_symbols');

  /// The kernel lacks Landlock system calls (`ENOSYS`, e.g., older kernel or gVisor).
  static const LandlockUnsupportedReason kernelUnsupported =
      LandlockUnsupportedReason._('kernel_unsupported');

  /// Landlock is compiled into the kernel but disabled at boot (`EOPNOTSUPP`).
  static const LandlockUnsupportedReason lsmDisabled =
      LandlockUnsupportedReason._('lsm_disabled');

  /// An outer container `seccomp` policy blocked a Landlock or `prctl` control syscall (`EPERM` / `EACCES` / `ENOSYS`).
  static const LandlockUnsupportedReason blockedBySeccomp =
      LandlockUnsupportedReason._('blocked_by_seccomp');

  /// The kernel supports Landlock ABI v1..v7, below the ABI v8 (`TSYNC`, Linux 7.0+) multithreaded floor.
  static const LandlockUnsupportedReason abiVersionTooOld =
      LandlockUnsupportedReason._('abi_version_too_old');

  @override
  String toString() => code;
}
