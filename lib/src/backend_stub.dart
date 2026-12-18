import 'backend.dart';
import 'constants.dart';
import 'outcomes.dart';

/// Creates the Web/Wasm stub syscall driver when `dart.library.io` is unavailable.
LandlockSyscallDriver createPlatformSyscallDriver() =>
    const StubLandlockSyscallDriver();

/// Fallback syscall driver used on `dart2js` and `dart2wasm` targets.
final class StubLandlockSyscallDriver implements LandlockSyscallDriver {
  /// Creates a constant Web/Wasm stub driver.
  const StubLandlockSyscallDriver();

  @override
  LandlockUnsupported? checkPlatformSupport() => const LandlockUnsupported(
        reason: LandlockUnsupportedReason.unsupportedOs,
        message:
            'Landlock requires a 64-bit Linux kernel (Linux 7.0+ / ABI v8+).',
      );

  Never _unsupported() => throw UnsupportedError(
        'Landlock kernel system calls are unavailable on Web/Wasm targets.',
      );

  @override
  SyscallResult probeAbiVersion() => _unsupported();

  @override
  SyscallResult probeErrata() => _unsupported();

  @override
  SyscallResult createRuleset({
    required int handledFs,
    required int handledNet,
    required int scopedIpc,
    required int attrSize,
  }) =>
      _unsupported();

  @override
  SyscallResult openPathOPath(
    String path, {
    required bool resolveNoSymlinks,
  }) =>
      _unsupported();

  @override
  (StatxInfo?, int) statxPath(int fd) => _unsupported();

  @override
  int addPathBeneathRule(
    int rulesetFd, {
    required int parentFd,
    required int allowedAccess,
  }) =>
      _unsupported();

  @override
  int addNetPortRule(
    int rulesetFd, {
    required int port,
    required bool isBind,
  }) =>
      _unsupported();

  @override
  SyscallResult getNoNewPrivs() => _unsupported();

  @override
  int setNoNewPrivs() => _unsupported();

  @override
  int restrictSelfTsync(int rulesetFd, {required int auditFlags}) =>
      _unsupported();

  @override
  void closeFd(int fd) => _unsupported();
}
