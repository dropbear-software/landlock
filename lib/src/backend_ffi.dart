import 'dart:ffi';

import 'package:ffi/ffi.dart';

import 'backend.dart';
import 'constants.dart';
import 'outcomes.dart';
import 'uapi_ffi.dart';

typedef _NativeSyscall6 = Long Function(
  Long,
  VarArgs<(Long, Long, Long, Long, Long, Long)>,
);
typedef _DartSyscall6 = int Function(int, int, int, int, int, int, int);

typedef _NativeClose = Int Function(Int);
typedef _DartClose = int Function(int);

typedef _NativeErrnoLocation = Pointer<Int> Function();
typedef _DartErrnoLocation = Pointer<Int> Function();

const int _eintr = 4;
const int _einval = 22;
const int _maxEintrRetries = 16;

final class _ResolvedLibcBindings {
  const _ResolvedLibcBindings({
    required this.syscall6,
    required this.close,
    required this.errnoLocation,
  });

  final _DartSyscall6 syscall6;
  final _DartClose close;
  final _DartErrnoLocation errnoLocation;
}

/// Creates the native `dart:ffi` syscall driver when `dart.library.io` is active.
LandlockSyscallDriver createPlatformSyscallDriver() =>
    FfiLandlockSyscallDriver();

/// Native 64-bit Linux (`x86_64` and `arm64`) Landlock syscall driver over `DynamicLibrary.process()`.
///
/// Binds three standard `libc` symbols (`syscall`, `close`, `__errno_location`)
/// with `isLeaf: true` and uses a canonical 7-argument `_syscall6` signature for
/// stack safety across both `glibc` and `musl`.
final class FfiLandlockSyscallDriver implements LandlockSyscallDriver {
  /// Creates a native FFI driver inspecting [abi] (defaulting to [Abi.current]).
  FfiLandlockSyscallDriver({
    Abi? abi,
    DynamicLibrary Function()? libraryLoader,
  })  : _abi = abi ?? Abi.current(),
        _libraryLoader = libraryLoader ?? DynamicLibrary.process;

  final Abi _abi;
  final DynamicLibrary Function() _libraryLoader;

  static _ResolvedLibcBindings? _cachedProcessBindings;

  _ResolvedLibcBindings? _bindings;
  ArchSyscallConfig? _archConfig;

  @override
  LandlockUnsupported? checkPlatformSupport() {
    final arch = resolveLinux64ArchConfig(_abi);
    if (arch == null) {
      if (isUnsupportedLinuxAbi(_abi)) {
        return LandlockUnsupported(
          reason: LandlockUnsupportedReason.unsupportedArchitecture,
          message:
              'Landlock v1 supports 64-bit Linux x86_64 and arm64 (detected $_abi).',
        );
      }
      return LandlockUnsupported(
        reason: LandlockUnsupportedReason.unsupportedOs,
        message: 'Landlock requires a 64-bit Linux kernel (detected $_abi).',
      );
    }

    _archConfig = arch;
    if (_bindings != null) {
      return null;
    }

    final isDefaultLoader = identical(_libraryLoader, DynamicLibrary.process);
    if (isDefaultLoader && _cachedProcessBindings != null) {
      _bindings = _cachedProcessBindings;
      return null;
    }

    try {
      final lib = _libraryLoader();
      final syscall6 = lib.lookupFunction<_NativeSyscall6, _DartSyscall6>(
        'syscall',
        isLeaf: true,
      );
      final closeFn = lib.lookupFunction<_NativeClose, _DartClose>(
        'close',
        isLeaf: true,
      );
      final errnoLocation =
          lib.lookupFunction<_NativeErrnoLocation, _DartErrnoLocation>(
        '__errno_location',
        isLeaf: true,
      );
      final resolved = _ResolvedLibcBindings(
        syscall6: syscall6,
        close: closeFn,
        errnoLocation: errnoLocation,
      );
      _bindings = resolved;
      if (isDefaultLoader) {
        _cachedProcessBindings = resolved;
      }
      return null;
    } on ArgumentError catch (e) {
      return LandlockUnsupported(
        reason: LandlockUnsupportedReason.missingNativeSymbols,
        message:
            'Failed to resolve required libc symbols (syscall, close, __errno_location) '
            'from current process: $e',
      );
    }
  }

  (_ResolvedLibcBindings, ArchSyscallConfig) _requireActiveBindings() {
    final bindings = _bindings;
    final arch = _archConfig;
    if (bindings == null || arch == null) {
      final check = checkPlatformSupport();
      if (check != null) {
        throw UnsupportedError(check.message);
      }
      return (_bindings!, _archConfig!);
    }
    return (bindings, arch);
  }

  SyscallResult _syscall6(
    _ResolvedLibcBindings bindings,
    int nr,
    int a1,
    int a2,
    int a3,
    int a4,
    int a5,
    int a6,
  ) {
    // Thread-local errno pointer is looked up immediately per call and never
    // cached across Dart Isolate scheduling points.
    final errnoPtr = bindings.errnoLocation();
    errnoPtr.value = 0;
    final rc = bindings.syscall6(nr, a1, a2, a3, a4, a5, a6);
    if (rc < 0) {
      final captured = errnoPtr.value;
      return SyscallResult(-1, captured > 0 ? captured : _einval);
    }
    return SyscallResult(rc, 0);
  }

  @override
  SyscallResult probeAbiVersion() {
    final (bindings, _) = _requireActiveBindings();
    return _syscall6(
      bindings,
      sysLandlockCreateRuleset,
      0,
      0,
      landlockCreateRulesetVersion,
      0,
      0,
      0,
    );
  }

  @override
  SyscallResult probeErrata() {
    final (bindings, _) = _requireActiveBindings();
    return _syscall6(
      bindings,
      sysLandlockCreateRuleset,
      0,
      0,
      landlockCreateRulesetErrata,
      0,
      0,
      0,
    );
  }

  @override
  SyscallResult createRuleset({
    required int handledFs,
    required int handledNet,
    required int scopedIpc,
    required int attrSize,
  }) {
    final (bindings, _) = _requireActiveBindings();
    return using((Arena arena) {
      final attrPtr = arena<LandlockRulesetAttr>();
      attrPtr.ref
        ..handledAccessFs = handledFs
        ..handledAccessNet = handledNet
        ..scoped = scopedIpc;
      return _syscall6(
        bindings,
        sysLandlockCreateRuleset,
        attrPtr.address,
        attrSize,
        0,
        0,
        0,
        0,
      );
    });
  }

  @override
  SyscallResult openPathOPath(
    String path, {
    required bool resolveNoSymlinks,
  }) {
    final (bindings, _) = _requireActiveBindings();
    return using((Arena arena) {
      final pathPtr = path.toNativeUtf8(allocator: arena);
      final howPtr = arena<OpenHow>();
      howPtr.ref
        ..flags = oPath | oCloexec
        ..mode = 0
        ..resolve = resolveNoSymlinks ? 0x04 : 0;

      for (var attempt = 0;; attempt++) {
        final rc = _syscall6(
          bindings,
          sysOpenat2,
          atFdcwd,
          pathPtr.address,
          howPtr.address,
          openHowStructSize,
          0,
          0,
        );
        if (rc.value >= 0 ||
            rc.errno != _eintr ||
            attempt >= _maxEintrRetries) {
          return rc;
        }
      }
    });
  }

  @override
  (StatxInfo?, int) statxPath(int fd) {
    final (bindings, arch) = _requireActiveBindings();
    return using((Arena arena) {
      final emptyStrPtr = arena<Uint8>(1);
      emptyStrPtr.value = 0;
      final bufPtr = arena<Uint8>(statxStructSize);

      SyscallResult rc;
      for (var attempt = 0;; attempt++) {
        rc = _syscall6(
          bindings,
          arch.sysStatx,
          fd,
          emptyStrPtr.address,
          atEmptyPath | atStatxDontSync,
          statxType | statxIno,
          bufPtr.address,
          0,
        );
        if (rc.value >= 0 ||
            rc.errno != _eintr ||
            attempt >= _maxEintrRetries) {
          break;
        }
      }

      if (rc.value < 0) {
        return (null, rc.errno);
      }

      final baseAddr = bufPtr.address;
      final mask = Pointer<Uint32>.fromAddress(baseAddr + stxMaskOffset).value;
      final mode = Pointer<Uint16>.fromAddress(baseAddr + stxModeOffset).value;
      final hasType = (mask & statxType) != 0;
      final hasIno = (mask & statxIno) != 0;
      final ino = hasIno
          ? Pointer<Uint64>.fromAddress(baseAddr + stxInoOffset).value
          : 0;
      final devMajor =
          Pointer<Uint32>.fromAddress(baseAddr + stxDevMajorOffset).value;
      final devMinor =
          Pointer<Uint32>.fromAddress(baseAddr + stxDevMinorOffset).value;

      return (
        StatxInfo(
          hasType: hasType,
          isDirectory: (mode & sIfmt) == sIfdir,
          devMajor: devMajor,
          devMinor: devMinor,
          inode: ino,
        ),
        0,
      );
    });
  }

  @override
  int addPathBeneathRule(
    int rulesetFd, {
    required int parentFd,
    required int allowedAccess,
  }) {
    final (bindings, _) = _requireActiveBindings();
    return using((Arena arena) {
      final attrPtr = arena<LandlockPathBeneathAttr>();
      attrPtr.ref
        ..allowedAccess = allowedAccess
        ..parentFd = parentFd;
      // Note: SYS_landlock_add_rule takes 4 arguments (arg4 = flags = 0) and
      // NO struct size parameter.
      final rc = _syscall6(
        bindings,
        sysLandlockAddRule,
        rulesetFd,
        landlockRulePathBeneath,
        attrPtr.address,
        0,
        0,
        0,
      );
      return rc.value < 0 ? rc.errno : 0;
    });
  }

  @override
  int addNetPortRule(
    int rulesetFd, {
    required int port,
    required bool isBind,
  }) {
    final (bindings, _) = _requireActiveBindings();
    return using((Arena arena) {
      final attrPtr = arena<LandlockNetPortAttr>();
      attrPtr.ref
        ..allowedAccess =
            isBind ? landlockAccessNetBindTcp : landlockAccessNetConnectTcp
        ..port = port;
      final rc = _syscall6(
        bindings,
        sysLandlockAddRule,
        rulesetFd,
        landlockRuleNetPort,
        attrPtr.address,
        0,
        0,
        0,
      );
      return rc.value < 0 ? rc.errno : 0;
    });
  }

  @override
  SyscallResult getNoNewPrivs() {
    final (bindings, arch) = _requireActiveBindings();
    return _syscall6(
      bindings,
      arch.sysPrctl,
      prGetNoNewPrivs,
      0,
      0,
      0,
      0,
      0,
    );
  }

  @override
  int setNoNewPrivs() {
    final (bindings, arch) = _requireActiveBindings();
    final rc = _syscall6(
      bindings,
      arch.sysPrctl,
      prSetNoNewPrivs,
      1,
      0,
      0,
      0,
      0,
    );
    return rc.value < 0 ? rc.errno : 0;
  }

  @override
  int restrictSelfTsync(int rulesetFd, {required int auditFlags}) {
    final (bindings, _) = _requireActiveBindings();
    final rc = _syscall6(
      bindings,
      sysLandlockRestrictSelf,
      rulesetFd,
      landlockRestrictSelfTsync | auditFlags,
      0,
      0,
      0,
      0,
    );
    return rc.value < 0 ? rc.errno : 0;
  }

  @override
  void closeFd(int fd) {
    final (bindings, _) = _requireActiveBindings();
    // Never retry close(2) on EINTR: Linux deallocates the FD table entry
    // before returning -EINTR.
    bindings.close(fd);
  }
}
