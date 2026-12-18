import 'package:meta/meta.dart';

import 'bitmasks.dart';

/// Target Landlock ABI version pinned by `Landlock.abiV8()`.
const int targetLandlockAbiV8 = 8;

/// Exact byte width of `struct landlock_ruleset_attr` for Landlock ABI v6..v8 (`3 x uint64`).
const int landlockRulesetAttrSizeV8 = 24;

/// Kernel `LANDLOCK_ACCESS_NET_BIND_TCP` bit (`1 << 0`).
const int landlockNetBindTcpBit = 0x1;

/// Kernel `LANDLOCK_ACCESS_NET_CONNECT_TCP` bit (`1 << 1`).
const int landlockNetConnectTcpBit = 0x2;

/// Expected filesystem inode category for a compiled path rule.
enum PathKindExpectation {
  /// Target must resolve to a directory (`S_IFDIR`), otherwise failing with `ENOTDIR`.
  directoryOnly,

  /// Target must resolve to a non-directory (`!S_IFDIR`), otherwise failing with `EISDIR`.
  nonDirectoryOnly,

  /// Target may resolve to any inode type; non-directories strip directory-only bits.
  any,
}

/// Terminal execution mode requested on a compiled Landlock plan.
enum PlanExecutionMode {
  /// Fail-closed strict enforcement (`enforce()`).
  enforceStrict,

  /// Progressive best-effort enforcement (`tryEnforce()`).
  tryEnforceBestEffort,

  /// Non-mutating kernel ruleset verification (`validate()`).
  validateOnly,
}

/// Immutable internal representation of a validated filesystem rule request.
@immutable
final class CompiledPathRule {
  /// Creates a compiled filesystem path rule entry.
  const CompiledPathRule({
    required this.inputPath,
    required this.requestedAccess,
    required this.expectation,
    required this.followSymlinks,
    required this.ifExists,
  });

  /// Original path string validated for non-emptiness and absence of NUL characters.
  final String inputPath;

  /// Requested filesystem access rights prior to non-directory masking.
  final FsAccess requestedAccess;

  /// Required inode category checked after `SYS_statx`.
  final PathKindExpectation expectation;

  /// Whether symbolic links may be traversed during `SYS_openat2` (`false` sets `RESOLVE_NO_SYMLINKS`).
  final bool followSymlinks;

  /// Whether missing paths (`errno == ENOENT`) are skipped instead of throwing.
  final bool ifExists;
}

/// Immutable internal representation of a deduplicated per-direction TCP port rule.
@immutable
final class CompiledNetPortRule {
  /// Creates a compiled TCP port rule entry.
  const CompiledNetPortRule({
    required this.port,
    required this.isBind,
  });

  /// TCP port number (`0..65535` for bind, `1..65535` for connect).
  final int port;

  /// Whether this rule grants `BIND_TCP` (`true`) or `CONNECT_TCP` (`false`).
  final bool isBind;
}

/// Immutable execution plan compiled from a `LandlockBuilder` snapshot.
@immutable
final class CompiledLandlockPlan {
  /// Creates an immutable compiled Landlock plan.
  CompiledLandlockPlan({
    required this.targetAbiVersion,
    required this.handledAccessFs,
    required this.handledAccessNetMask,
    required this.scopedIpc,
    required this.auditPolicy,
    required List<CompiledPathRule> pathRules,
    required List<CompiledNetPortRule> netPortRules,
  })  : pathRules = List<CompiledPathRule>.unmodifiable(pathRules),
        netPortRules = List<CompiledNetPortRule>.unmodifiable(netPortRules);

  /// Target Landlock ABI floor (`8`).
  final int targetAbiVersion;

  /// Handled filesystem access mask (`FsAccess.allAbiV8` or `FsAccess.none`).
  final FsAccess handledAccessFs;

  /// Handled TCP network mask (`0x0`..`0x3`).
  final int handledAccessNetMask;

  /// Scoped IPC isolation mask.
  final IpcScope scopedIpc;

  /// Kernel audit flag configuration for `landlock_restrict_self`.
  final AuditPolicy auditPolicy;

  /// Ordered unmodifiable list of filesystem rules to open, verify, and attach.
  final List<CompiledPathRule> pathRules;

  /// Ordered unmodifiable list of deduplicated per-direction TCP port rules.
  final List<CompiledNetPortRule> netPortRules;
}
