import 'package:meta/meta.dart';

import 'backend_stub.dart' if (dart.library.io) 'backend_ffi.dart';
import 'bitmasks.dart';
import 'constants.dart';
import 'exceptions.dart';
import 'outcomes.dart';
import 'plan.dart';
import 'snapshot.dart';

/// Raw return value and captured thread-local `errno` from a kernel system call.
@immutable
final class SyscallResult {
  /// Creates a system call return tuple.
  const SyscallResult(this.value, this.errno);

  /// Return value from `syscall(...)` (`>= 0` on success, `-1` on failure).
  final int value;

  /// Positive Linux `errno` captured immediately on `-1` failure (`0` on success).
  final int errno;
}

/// Parsed inode metadata returned by `SYS_statx` on an opened `O_PATH` file descriptor.
@immutable
final class StatxInfo {
  /// Creates a parsed `statx` metadata record.
  const StatxInfo({
    required this.hasType,
    required this.isDirectory,
    required this.devMajor,
    required this.devMinor,
    required this.inode,
  });

  /// Whether `STATX_TYPE` was populated in `stx_mask`.
  final bool hasType;

  /// Whether `(stx_mode & S_IFMT) == S_IFDIR`.
  final bool isDirectory;

  /// Major device ID (`stx_dev_major`).
  final int devMajor;

  /// Minor device ID (`stx_dev_minor`).
  final int devMinor;

  /// Inode number (`stx_ino`, or `0` if `STATX_INO` was unset).
  final int inode;
}

/// Narrow OS-primitive boundary between the pure-Dart pipeline executor and native FFI.
abstract interface class LandlockSyscallDriver {
  /// Verifies OS, CPU ABI, and required `libc` symbols before issuing system calls.
  ///
  /// Returns `null` when running on a supported 64-bit Linux host with resolved
  /// native symbols, or a [LandlockUnsupported] diagnostic otherwise.
  LandlockUnsupported? checkPlatformSupport();

  /// Queries `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
  SyscallResult probeAbiVersion();

  /// Queries `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_ERRATA)` (ABI v7+).
  SyscallResult probeErrata();

  /// Creates a Landlock ruleset descriptor with explicit byte size [attrSize].
  SyscallResult createRuleset({
    required int handledFs,
    required int handledNet,
    required int scopedIpc,
    required int attrSize,
  });

  /// Opens [path] via `SYS_openat2` with `O_PATH | O_CLOEXEC`.
  SyscallResult openPathOPath(
    String path, {
    required bool resolveNoSymlinks,
  });

  /// Queries `SYS_statx` (`AT_EMPTY_PATH | AT_STATX_DONT_SYNC`) on [fd].
  (StatxInfo?, int) statxPath(int fd);

  /// Attaches a `LANDLOCK_RULE_PATH_BENEATH` rule, returning `0` or positive `errno`.
  int addPathBeneathRule(
    int rulesetFd, {
    required int parentFd,
    required int allowedAccess,
  });

  /// Attaches a `LANDLOCK_RULE_NET_PORT` rule, returning `0` or positive `errno`.
  int addNetPortRule(
    int rulesetFd, {
    required int port,
    required bool isBind,
  });

  /// Queries `prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)`.
  SyscallResult getNoNewPrivs();

  /// Invokes `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, returning `0` or positive `errno`.
  int setNoNewPrivs();

  /// Invokes `landlock_restrict_self(rulesetFd, TSYNC | auditFlags)`, returning `0` or positive `errno`.
  int restrictSelfTsync(int rulesetFd, {required int auditFlags});

  /// Closes file descriptor [fd] once without `EINTR` retries.
  void closeFd(int fd);
}

/// Package-internal override allowing unit tests to inject a deterministic mock driver on any OS.
LandlockSyscallDriver? debugSyscallDriverOverride;

/// Resolves the active syscall driver, honoring [debugSyscallDriverOverride] when set.
LandlockSyscallDriver resolveActiveSyscallDriver() =>
    debugSyscallDriverOverride ?? createPlatformSyscallDriver();

const int _eperm = 1;
const int _enoent = 2;
const int _eacces = 13;
const int _enotdir = 20;
const int _eisdir = 21;
const int _einval = 22;
const int _enosys = 38;
const int _eopnotsupp = 95;

bool _isSeccompErrno(int errno) =>
    errno == _eperm || errno == _eacces || errno == _enosys;

/// Pure-Dart execution engine orchestrating capability probing, validation, and enforcement.
final class LandlockPipelineExecutor {
  /// Creates a pipeline executor bound to [_driver].
  const LandlockPipelineExecutor(this._driver);

  final LandlockSyscallDriver _driver;

  /// Probes kernel Landlock ABI support without caching results or throwing.
  LandlockProbeResult probe() {
    final platformUnsupported = _driver.checkPlatformSupport();
    if (platformUnsupported != null) {
      return platformUnsupported;
    }

    final abiRc = _driver.probeAbiVersion();
    if (abiRc.value < 1) {
      final err = abiRc.errno;
      if (err == _enosys) {
        return LandlockUnsupported(
          reason: LandlockUnsupportedReason.kernelUnsupported,
          message: 'Kernel does not implement Landlock system calls (ENOSYS).',
          rawErrno: err,
        );
      }
      if (err == _eopnotsupp) {
        return LandlockUnsupported(
          reason: LandlockUnsupportedReason.lsmDisabled,
          message: 'Landlock LSM is disabled at kernel boot (EOPNOTSUPP).',
          rawErrno: err,
        );
      }
      if (err == _eperm || err == _eacces) {
        return LandlockUnsupported(
          reason: LandlockUnsupportedReason.blockedBySeccomp,
          message:
              'Outer container seccomp policy blocked Landlock version probe.',
          rawErrno: err,
        );
      }
      return LandlockUnsupported(
        reason: LandlockUnsupportedReason.kernelUnsupported,
        message:
            'Kernel failed to report a valid Landlock ABI version (rc=${abiRc.value}).',
        rawErrno: err > 0 ? err : null,
      );
    }

    final abi = abiRc.value;
    var errata = 0;
    if (abi >= 7) {
      final errataRc = _driver.probeErrata();
      errata = errataRc.value >= 0 ? errataRc.value : 0;
    }

    return LandlockProbeSupported(
      abiVersion: abi,
      errataBitmask: errata,
      canEnforceTsync: abi >= targetLandlockAbiV8,
    );
  }

  /// Executes [plan] in strict fail-closed `enforce()` mode.
  LandlockEnforced enforce(CompiledLandlockPlan plan) {
    final result = _execute(plan, PlanExecutionMode.enforceStrict);
    return LandlockEnforced(snapshot: result.snapshot!);
  }

  /// Executes [plan] in progressive best-effort `tryEnforce()` mode.
  LandlockOutcome tryEnforce(CompiledLandlockPlan plan) {
    final result = _execute(plan, PlanExecutionMode.tryEnforceBestEffort);
    final unsupported = result.unsupported;
    if (unsupported != null) {
      return unsupported;
    }
    return LandlockEnforced(snapshot: result.snapshot!);
  }

  /// Executes [plan] in non-mutating kernel dry-run `validate()` mode.
  LandlockValidationOutcome validate(CompiledLandlockPlan plan) {
    final result = _execute(plan, PlanExecutionMode.validateOnly);
    final unsupported = result.unsupported;
    if (unsupported != null) {
      return unsupported;
    }
    return LandlockValid(snapshot: result.snapshot!);
  }

  ({LandlockPolicySnapshot? snapshot, LandlockUnsupported? unsupported})
      _handleUnsupported(
    LandlockUnsupported unsupported, {
    required LandlockStep step,
    required PlanExecutionMode mode,
  }) {
    if (mode == PlanExecutionMode.enforceStrict) {
      throw LandlockUnsupportedException(
        unsupported: unsupported,
        step: step,
      );
    }
    return (snapshot: null, unsupported: unsupported);
  }

  ({LandlockPolicySnapshot? snapshot, LandlockUnsupported? unsupported})
      _execute(
    CompiledLandlockPlan plan,
    PlanExecutionMode mode,
  ) {
    final LandlockProbeSupported supported;
    switch (probe()) {
      case final LandlockUnsupported unsupported:
        return _handleUnsupported(
          unsupported,
          step: LandlockStep.probeVersion,
          mode: mode,
        );
      case final LandlockProbeSupported probeSupported:
        supported = probeSupported;
    }

    if (!supported.canEnforceTsync) {
      return _handleUnsupported(
        LandlockUnsupported(
          reason: LandlockUnsupportedReason.abiVersionTooOld,
          message:
              'Running Linux kernel supports Landlock ABI v${supported.abiVersion}, '
              'below the required ABI v${plan.targetAbiVersion} (Linux 7.0+ TSYNC) floor.',
          detectedAbiVersion: supported.abiVersion,
        ),
        step: LandlockStep.probeVersion,
        mode: mode,
      );
    }

    final createRc = _driver.createRuleset(
      handledFs: plan.handledAccessFs.rawValue,
      handledNet: plan.handledAccessNetMask,
      scopedIpc: plan.scopedIpc.rawValue,
      attrSize: landlockRulesetAttrSizeV8,
    );
    if (createRc.value < 0) {
      final err = createRc.errno;
      if (err == _eopnotsupp) {
        return _handleUnsupported(
          LandlockUnsupported(
            reason: LandlockUnsupportedReason.lsmDisabled,
            message: 'Landlock LSM rejected ruleset creation (EOPNOTSUPP).',
            detectedAbiVersion: supported.abiVersion,
            rawErrno: err,
          ),
          step: LandlockStep.createRuleset,
          mode: mode,
        );
      }
      if (_isSeccompErrno(err)) {
        return _handleUnsupported(
          LandlockUnsupported(
            reason: LandlockUnsupportedReason.blockedBySeccomp,
            message:
                'Outer container seccomp policy blocked landlock_create_ruleset.',
            detectedAbiVersion: supported.abiVersion,
            rawErrno: err,
          ),
          step: LandlockStep.createRuleset,
          mode: mode,
        );
      }
      throw LandlockSyscallException(
        step: LandlockStep.createRuleset,
        message: 'landlock_create_ruleset failed.',
        errno: err,
      );
    }

    final rulesetFd = createRc.value;
    try {
      final appliedPaths = <AppliedPathRule>[];
      final skippedOptionalPaths = <String>[];

      for (final rule in plan.pathRules) {
        final openRc = _driver.openPathOPath(
          rule.inputPath,
          resolveNoSymlinks: !rule.followSymlinks,
        );
        if (openRc.value < 0) {
          if (rule.ifExists && openRc.errno == _enoent) {
            skippedOptionalPaths.add(rule.inputPath);
            continue;
          }
          throw LandlockPathException(
            path: rule.inputPath,
            requestedAccess: rule.requestedAccess,
            step: LandlockStep.openPath,
            message: 'Failed to open path via SYS_openat2(O_PATH | O_CLOEXEC).',
            errno: openRc.errno,
          );
        }

        final pathFd = openRc.value;
        try {
          final (statxInfo, statxErrno) = _driver.statxPath(pathFd);
          if (statxInfo == null) {
            throw LandlockPathException(
              path: rule.inputPath,
              requestedAccess: rule.requestedAccess,
              step: LandlockStep.statxPath,
              message: 'SYS_statx failed on opened O_PATH descriptor.',
              errno: statxErrno,
            );
          }
          if (!statxInfo.hasType) {
            throw LandlockPathException(
              path: rule.inputPath,
              requestedAccess: rule.requestedAccess,
              step: LandlockStep.statxPath,
              message: 'SYS_statx response omitted STATX_TYPE from stx_mask.',
              errno: _einval,
            );
          }

          final FsAccess effectiveAccess;
          switch (rule.expectation) {
            case PathKindExpectation.directoryOnly:
              if (!statxInfo.isDirectory) {
                throw LandlockPathException(
                  path: rule.inputPath,
                  requestedAccess: rule.requestedAccess,
                  step: LandlockStep.statxPath,
                  message:
                      'Expected a directory inode (S_IFDIR), but path resolved to a non-directory.',
                  errno: _enotdir,
                );
              }
              effectiveAccess = rule.requestedAccess;
            case PathKindExpectation.nonDirectoryOnly:
              if (statxInfo.isDirectory) {
                throw LandlockPathException(
                  path: rule.inputPath,
                  requestedAccess: rule.requestedAccess,
                  step: LandlockStep.statxPath,
                  message:
                      'Expected a non-directory inode (!S_IFDIR), but path resolved to a directory.',
                  errno: _eisdir,
                );
              }
              effectiveAccess = rule.requestedAccess;
            case PathKindExpectation.any:
              if (statxInfo.isDirectory) {
                effectiveAccess = rule.requestedAccess;
              } else {
                effectiveAccess =
                    rule.requestedAccess & FsAccess.nonDirectoryMaskAbiV8;
                if (effectiveAccess.isEmpty) {
                  throw LandlockPathException(
                    path: rule.inputPath,
                    requestedAccess: rule.requestedAccess,
                    step: LandlockStep.statxPath,
                    message:
                        'Requested FsAccess mask contains only directory-only bits for a non-directory target.',
                    errno: _einval,
                  );
                }
              }
          }

          final addPathErr = _driver.addPathBeneathRule(
            rulesetFd,
            parentFd: pathFd,
            allowedAccess: effectiveAccess.rawValue,
          );
          if (addPathErr != 0) {
            if (_isSeccompErrno(addPathErr)) {
              return _handleUnsupported(
                LandlockUnsupported(
                  reason: LandlockUnsupportedReason.blockedBySeccomp,
                  message:
                      'Outer container seccomp policy blocked landlock_add_rule(PATH_BENEATH).',
                  detectedAbiVersion: supported.abiVersion,
                  rawErrno: addPathErr,
                ),
                step: LandlockStep.addPathRule,
                mode: mode,
              );
            }
            throw LandlockPathException(
              path: rule.inputPath,
              requestedAccess: rule.requestedAccess,
              step: LandlockStep.addPathRule,
              message:
                  'landlock_add_rule(LANDLOCK_RULE_PATH_BENEATH) rejected path rule.',
              errno: addPathErr,
            );
          }

          appliedPaths.add(
            AppliedPathRule(
              inputPath: rule.inputPath,
              isDirectory: statxInfo.isDirectory,
              devMajor: statxInfo.devMajor,
              devMinor: statxInfo.devMinor,
              inode: statxInfo.inode,
              requestedAccess: rule.requestedAccess,
              effectiveAccess: effectiveAccess,
            ),
          );
        } finally {
          _driver.closeFd(pathFd);
        }
      }

      for (final netRule in plan.netPortRules) {
        final addNetErr = _driver.addNetPortRule(
          rulesetFd,
          port: netRule.port,
          isBind: netRule.isBind,
        );
        if (addNetErr != 0) {
          if (_isSeccompErrno(addNetErr)) {
            return _handleUnsupported(
              LandlockUnsupported(
                reason: LandlockUnsupportedReason.blockedBySeccomp,
                message:
                    'Outer container seccomp policy blocked landlock_add_rule(NET_PORT).',
                detectedAbiVersion: supported.abiVersion,
                rawErrno: addNetErr,
              ),
              step: LandlockStep.addNetPortRule,
              mode: mode,
            );
          }
          throw LandlockNetException(
            port: netRule.port,
            isBind: netRule.isBind,
            step: LandlockStep.addNetPortRule,
            message:
                'landlock_add_rule(LANDLOCK_RULE_NET_PORT) rejected TCP port rule.',
            errno: addNetErr,
          );
        }
      }

      final snapshot = LandlockPolicySnapshot(
        targetAbiVersion: plan.targetAbiVersion,
        detectedAbiVersion: supported.abiVersion,
        errataBitmask: supported.errataBitmask,
        handledAccessFs: plan.handledAccessFs,
        handledAccessNetMask: plan.handledAccessNetMask,
        scopedIpc: plan.scopedIpc,
        auditPolicy: plan.auditPolicy,
        appliedPaths: appliedPaths,
        skippedOptionalPaths: skippedOptionalPaths,
        allowedBindTcpPorts: <int>[
          for (final r in plan.netPortRules)
            if (r.isBind) r.port,
        ],
        allowedConnectTcpPorts: <int>[
          for (final r in plan.netPortRules)
            if (!r.isBind) r.port,
        ],
      );

      if (mode == PlanExecutionMode.validateOnly) {
        return (snapshot: snapshot, unsupported: null);
      }

      var didMutateNoNewPrivs = false;
      final nnpRc = _driver.getNoNewPrivs();
      if (nnpRc.value < 0) {
        final err = nnpRc.errno;
        if (_isSeccompErrno(err)) {
          return _handleUnsupported(
            LandlockUnsupported(
              reason: LandlockUnsupportedReason.blockedBySeccomp,
              message:
                  'Outer container seccomp policy blocked prctl(PR_GET_NO_NEW_PRIVS).',
              detectedAbiVersion: supported.abiVersion,
              rawErrno: err,
            ),
            step: LandlockStep.getNoNewPrivs,
            mode: mode,
          );
        }
        throw LandlockSyscallException(
          step: LandlockStep.getNoNewPrivs,
          message: 'prctl(PR_GET_NO_NEW_PRIVS) failed.',
          errno: err,
        );
      }

      if (nnpRc.value == 0) {
        final setNnpErr = _driver.setNoNewPrivs();
        if (setNnpErr != 0) {
          if (_isSeccompErrno(setNnpErr)) {
            return _handleUnsupported(
              LandlockUnsupported(
                reason: LandlockUnsupportedReason.blockedBySeccomp,
                message:
                    'Outer container seccomp policy blocked prctl(PR_SET_NO_NEW_PRIVS).',
                detectedAbiVersion: supported.abiVersion,
                rawErrno: setNnpErr,
              ),
              step: LandlockStep.setNoNewPrivs,
              mode: mode,
            );
          }
          throw LandlockSyscallException(
            step: LandlockStep.setNoNewPrivs,
            message: 'prctl(PR_SET_NO_NEW_PRIVS, 1) failed.',
            errno: setNnpErr,
          );
        }
        didMutateNoNewPrivs = true;
      }

      final restrictErr = _driver.restrictSelfTsync(
        rulesetFd,
        auditFlags: plan.auditPolicy.rawRestrictSelfFlags,
      );
      if (restrictErr != 0) {
        if (!didMutateNoNewPrivs && _isSeccompErrno(restrictErr)) {
          return _handleUnsupported(
            LandlockUnsupported(
              reason: LandlockUnsupportedReason.blockedBySeccomp,
              message:
                  'Outer container seccomp policy blocked landlock_restrict_self.',
              detectedAbiVersion: supported.abiVersion,
              rawErrno: restrictErr,
            ),
            step: LandlockStep.restrictSelfTsync,
            mode: mode,
          );
        }
        throw LandlockSyscallException(
          step: LandlockStep.restrictSelfTsync,
          message:
              'landlock_restrict_self(LANDLOCK_RESTRICT_SELF_TSYNC) failed.',
          errno: restrictErr,
          noNewPrivsMutated: didMutateNoNewPrivs,
        );
      }

      return (snapshot: snapshot, unsupported: null);
    } finally {
      _driver.closeFd(rulesetFd);
    }
  }
}
