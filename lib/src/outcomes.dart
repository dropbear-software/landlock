import 'package:meta/meta.dart';

import 'constants.dart';
import 'snapshot.dart';

/// Result of calling `Landlock.probe()` to inspect kernel Landlock capabilities.
sealed class LandlockProbeResult {
  /// Base constructor for sealed probe results.
  const LandlockProbeResult();
}

/// Outcome returned by progressive best-effort `tryEnforce()`.
sealed class LandlockOutcome {
  /// Base constructor for sealed enforcement outcomes.
  const LandlockOutcome();
}

/// Outcome returned by non-mutating dry-run `validate()`.
sealed class LandlockValidationOutcome {
  /// Base constructor for sealed validation outcomes.
  const LandlockValidationOutcome();
}

/// Indicates that the running Linux kernel supports Landlock ABI [abiVersion] (`>= 1`).
///
/// Check [canEnforceTsync] (`abiVersion >= 8`, Linux 7.0+) before expecting
/// whole-process multithreaded enforcement to succeed.
@immutable
final class LandlockProbeSupported extends LandlockProbeResult {
  /// Creates a supported Landlock capability probe result.
  const LandlockProbeSupported({
    required this.abiVersion,
    required this.errataBitmask,
    required this.canEnforceTsync,
  });

  /// Detected Linux kernel Landlock ABI version (`>= 1`).
  final int abiVersion;

  /// Kernel `LANDLOCK_CREATE_RULESET_ERRATA` bitmask (`0` on ABI `< 7` or if unsupported).
  final int errataBitmask;

  /// Whether the running kernel supports `LANDLOCK_RESTRICT_SELF_TSYNC` (`abiVersion >= 8`).
  final bool canEnforceTsync;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is LandlockProbeSupported &&
          other.abiVersion == abiVersion &&
          other.errataBitmask == errataBitmask &&
          other.canEnforceTsync == canEnforceTsync);

  @override
  int get hashCode => Object.hash(abiVersion, errataBitmask, canEnforceTsync);

  @override
  String toString() => 'LandlockProbeSupported(abiVersion: $abiVersion, '
      'errataBitmask: 0x${errataBitmask.toRadixString(16)}, '
      'canEnforceTsync: $canEnforceTsync)';
}

/// Indicates that the full requested Landlock policy was enforced across all OS threads in the process.
@immutable
final class LandlockEnforced extends LandlockOutcome {
  /// Creates a full-enforcement outcome carrying [snapshot].
  const LandlockEnforced({required this.snapshot});

  /// Structured diagnostic snapshot of the enforced kernel ruleset.
  final LandlockPolicySnapshot snapshot;

  /// Optional (`ifExists: true`) paths that were skipped because they did not exist (`ENOENT`).
  List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths;

  @override
  String toString() => 'LandlockEnforced(snapshot: $snapshot)';
}

/// Indicates that a higher-ABI policy was downgraded onto an older ABI `>= 8` kernel under `tryEnforce()`.
///
/// Reserved in `v1.0.0` so future minor `v1.x` builders (`Landlock.abiV9()` and
/// above) can report forward-compatible ABI downgrades without a breaking
/// `sealed class` subtype addition.
@immutable
final class LandlockPartiallyEnforced extends LandlockOutcome {
  /// Creates a partial-enforcement outcome recording [requestedAbiVersion] vs. [effectiveAbiVersion].
  const LandlockPartiallyEnforced({
    required this.snapshot,
    required this.requestedAbiVersion,
    required this.effectiveAbiVersion,
  });

  /// Structured diagnostic snapshot of the downgraded kernel ruleset that was enforced.
  final LandlockPolicySnapshot snapshot;

  /// Target Landlock ABI version requested by the builder (for example `9`).
  final int requestedAbiVersion;

  /// Effective Landlock ABI version enforced on the running kernel (`>= 8`).
  final int effectiveAbiVersion;

  /// Optional (`ifExists: true`) paths that were skipped because they did not exist (`ENOENT`).
  List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths;

  @override
  String toString() =>
      'LandlockPartiallyEnforced(requestedAbi: v$requestedAbiVersion, '
      'effectiveAbi: v$effectiveAbiVersion, snapshot: $snapshot)';
}

/// Indicates that `validate()` verified the full ruleset in-kernel and closed all descriptors without mutating the process.
@immutable
final class LandlockValid extends LandlockValidationOutcome {
  /// Creates a full dry-run validation outcome carrying [snapshot].
  const LandlockValid({required this.snapshot});

  /// Structured diagnostic snapshot of the validated kernel ruleset.
  final LandlockPolicySnapshot snapshot;

  /// Optional (`ifExists: true`) paths that were skipped because they did not exist (`ENOENT`).
  List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths;

  @override
  String toString() => 'LandlockValid(snapshot: $snapshot)';
}

/// Indicates that `validate()` verified a downgraded ruleset for a higher-ABI builder on an ABI `>= 8` kernel without mutating the process.
///
/// Reserved in `v1.0.0` for SemVer-compatible `v1.x` `Landlock.abiV9()`+ builders.
@immutable
final class LandlockPartiallyValid extends LandlockValidationOutcome {
  /// Creates a partial dry-run validation outcome recording [requestedAbiVersion] vs. [effectiveAbiVersion].
  const LandlockPartiallyValid({
    required this.snapshot,
    required this.requestedAbiVersion,
    required this.effectiveAbiVersion,
  });

  /// Structured diagnostic snapshot of the downgraded kernel ruleset that was validated.
  final LandlockPolicySnapshot snapshot;

  /// Target Landlock ABI version requested by the builder (for example `9`).
  final int requestedAbiVersion;

  /// Effective Landlock ABI version validated on the running kernel (`>= 8`).
  final int effectiveAbiVersion;

  /// Optional (`ifExists: true`) paths that were skipped because they did not exist (`ENOENT`).
  List<String> get skippedOptionalPaths => snapshot.skippedOptionalPaths;

  @override
  String toString() =>
      'LandlockPartiallyValid(requestedAbi: v$requestedAbiVersion, '
      'effectiveAbi: v$effectiveAbiVersion, snapshot: $snapshot)';
}

/// Indicates that whole-process Landlock ABI v8+ (`TSYNC`) sandboxing is unavailable on the current host.
///
/// Returned without mutating any thread when running on non-Linux OSes, Web/Wasm,
/// unsupported CPU architectures, pre-7.0 Linux kernels (`ABI < 8`), gVisor, or
/// containers whose outer `seccomp` policy blocks Landlock control syscalls.
@immutable
final class LandlockUnsupported
    implements LandlockProbeResult, LandlockOutcome, LandlockValidationOutcome {
  /// Creates an unsupported-host diagnostic outcome.
  const LandlockUnsupported({
    required this.reason,
    required this.message,
    this.detectedAbiVersion,
    this.rawErrno,
  });

  /// Categorized reason explaining why Landlock enforcement cannot run.
  final LandlockUnsupportedReason reason;

  /// Human-readable explanation suitable for startup logs.
  final String message;

  /// Detected kernel Landlock ABI version (`1..7`), when Landlock is present but below ABI v8.
  final int? detectedAbiVersion;

  /// Positive Linux `errno` value returned by the kernel during probing or control syscalls, if any.
  final int? rawErrno;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is LandlockUnsupported &&
          other.reason == reason &&
          other.message == message &&
          other.detectedAbiVersion == detectedAbiVersion &&
          other.rawErrno == rawErrno);

  @override
  int get hashCode =>
      Object.hash(reason, message, detectedAbiVersion, rawErrno);

  @override
  String toString() {
    final List<String> details = <String>['reason: ${reason.code}'];
    if (detectedAbiVersion != null) {
      details.add('detectedAbiVersion: $detectedAbiVersion');
    }
    if (rawErrno != null) {
      details.add('rawErrno: $rawErrno');
    }
    return 'LandlockUnsupported(${details.join(', ')}, message: "$message")';
  }
}
