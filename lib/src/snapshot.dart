import 'package:meta/meta.dart';

import 'bitmasks.dart';

/// Diagnostic record of a single filesystem `PATH_BENEATH` rule registered in a Landlock ruleset.
///
/// Captures the device-qualified inode (`devMajor:devMinor` + `inode`) opened via
/// `O_PATH` at sandbox setup time so operators can detect when atomic file
/// rotation (`rename(2)` or Kubernetes `ConfigMap`/`Secret` symlink swaps) has
/// replaced an allowed file with a new inode.
@immutable
final class AppliedPathRule {
  /// Creates an immutable diagnostic record for an applied filesystem rule.
  const AppliedPathRule({
    required this.inputPath,
    required this.isDirectory,
    required this.devMajor,
    required this.devMinor,
    required this.inode,
    required this.requestedAccess,
    required this.effectiveAccess,
  });

  /// Original path string supplied to the policy builder.
  final String inputPath;

  /// Whether `SYS_statx` identified the opened inode as a directory (`S_IFDIR`).
  final bool isDirectory;

  /// Major device ID (`stx_dev_major`) of the filesystem containing [inode].
  final int devMajor;

  /// Minor device ID (`stx_dev_minor`) of the filesystem containing [inode].
  final int devMinor;

  /// Inode number (`stx_ino`) pinned by the kernel `PATH_BENEATH` rule.
  final int inode;

  /// Access mask originally requested on the builder before non-directory masking.
  final FsAccess requestedAccess;

  /// Effective access mask passed to `landlock_add_rule`.
  final FsAccess effectiveAccess;

  /// Converts this rule record into a JSON-encodable map.
  Map<String, Object> toMap() => <String, Object>{
        'input_path': inputPath,
        'is_directory': isDirectory,
        'dev_major': devMajor,
        'dev_minor': devMinor,
        'inode': inode,
        'requested_access': requestedAccess.rawValue,
        'requested_access_formatted': requestedAccess.format(),
        'effective_access': effectiveAccess.rawValue,
        'effective_access_formatted': effectiveAccess.format(),
      };

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is AppliedPathRule &&
          other.inputPath == inputPath &&
          other.isDirectory == isDirectory &&
          other.devMajor == devMajor &&
          other.devMinor == devMinor &&
          other.inode == inode &&
          other.requestedAccess == requestedAccess &&
          other.effectiveAccess == effectiveAccess);

  @override
  int get hashCode => Object.hash(
        inputPath,
        isDirectory,
        devMajor,
        devMinor,
        inode,
        requestedAccess,
        effectiveAccess,
      );

  @override
  String toString() =>
      'AppliedPathRule(path: "$inputPath", isDirectory: $isDirectory, '
      'dev: $devMajor:$devMinor, inode: $inode, '
      'effectiveAccess: ${effectiveAccess.format()})';
}

/// Immutable diagnostic snapshot of a validated or enforced Landlock ruleset.
///
/// Retains `Object` identity equality; compare structured contents via [toMap]
/// or typed fields in tests and telemetry pipelines.
@immutable
final class LandlockPolicySnapshot {
  /// Creates an immutable snapshot wrapping all rule lists in unmodifiable views.
  LandlockPolicySnapshot({
    required this.targetAbiVersion,
    required this.detectedAbiVersion,
    required this.errataBitmask,
    required this.handledAccessFs,
    required this.handledAccessNetMask,
    required this.scopedIpc,
    required this.auditPolicy,
    required List<AppliedPathRule> appliedPaths,
    required List<String> skippedOptionalPaths,
    required List<int> allowedBindTcpPorts,
    required List<int> allowedConnectTcpPorts,
  })  : appliedPaths = List<AppliedPathRule>.unmodifiable(appliedPaths),
        skippedOptionalPaths = List<String>.unmodifiable(skippedOptionalPaths),
        allowedBindTcpPorts = List<int>.unmodifiable(allowedBindTcpPorts),
        allowedConnectTcpPorts = List<int>.unmodifiable(allowedConnectTcpPorts);

  /// Target Landlock ABI version pinned by the policy builder (`8` for `Landlock.abiV8()`).
  final int targetAbiVersion;

  /// Landlock ABI version reported by the running Linux kernel (`>= 8`).
  final int detectedAbiVersion;

  /// Kernel `LANDLOCK_CREATE_RULESET_ERRATA` bitmask of backported behavioral fixes.
  final int errataBitmask;

  /// Handled (denied-by-default) filesystem access rights in this ruleset (`0` if untouched).
  final FsAccess handledAccessFs;

  /// Handled TCP network bitmask (`0x1` = `BIND_TCP`, `0x2` = `CONNECT_TCP`, `0` if untouched).
  final int handledAccessNetMask;

  /// Scoped IPC primitives isolated from processes outside this domain (`0` if untouched).
  final IpcScope scopedIpc;

  /// Audit logging flags configured for `landlock_restrict_self`.
  final AuditPolicy auditPolicy;

  /// Ordered, unmodifiable list of filesystem rules registered in the kernel ruleset.
  final List<AppliedPathRule> appliedPaths;

  /// Ordered, unmodifiable list of optional (`ifExists: true`) paths skipped due to `ENOENT`.
  final List<String> skippedOptionalPaths;

  /// Unmodifiable list of deduplicated inbound TCP `bind(2)` ports (`0` denotes ephemeral ports).
  final List<int> allowedBindTcpPorts;

  /// Unmodifiable list of deduplicated outbound TCP `connect(2)` destination ports.
  final List<int> allowedConnectTcpPorts;

  /// Converts this policy snapshot into a JSON-encodable map for structured startup logs.
  Map<String, Object> toMap() => <String, Object>{
        'target_abi': targetAbiVersion,
        'detected_abi': detectedAbiVersion,
        'errata_mask': errataBitmask,
        'handled_access_fs': handledAccessFs.rawValue,
        'handled_access_net': handledAccessNetMask,
        'scoped_ipc': scopedIpc.rawValue,
        'audit_flags': auditPolicy.rawRestrictSelfFlags,
        'applied_paths': List<Map<String, Object>>.unmodifiable(
          appliedPaths.map((AppliedPathRule r) => r.toMap()),
        ),
        'skipped_optional_paths': skippedOptionalPaths,
        'allowed_bind_tcp_ports': allowedBindTcpPorts,
        'allowed_connect_tcp_ports': allowedConnectTcpPorts,
      };

  @override
  String toString() => 'LandlockPolicySnapshot(targetAbi: v$targetAbiVersion, '
      'detectedAbi: v$detectedAbiVersion, '
      'appliedPaths: ${appliedPaths.length}, '
      'skippedOptionalPaths: ${skippedOptionalPaths.length}, '
      'bindPorts: ${allowedBindTcpPorts.length}, '
      'connectPorts: ${allowedConnectTcpPorts.length})';
}
