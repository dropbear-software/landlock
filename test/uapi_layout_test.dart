@TestOn('vm')
library;

import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:landlock/landlock.dart';
import 'package:landlock/src/backend_ffi.dart';
import 'package:landlock/src/uapi_ffi.dart';
import 'package:test/test.dart';

void main() {
  group('Linux UAPI FFI struct binary layouts', () {
    test('matches exact <linux/landlock.h> and <linux/openat2.h> byte sizes',
        () {
      expect(sizeOf<LandlockRulesetAttr>(), landlockRulesetAttrSizeV6);
      expect(sizeOf<LandlockRulesetAttr>(), 24);

      expect(sizeOf<LandlockPathBeneathAttr>(), landlockPathBeneathAttrSize);
      expect(sizeOf<LandlockPathBeneathAttr>(), 12);

      expect(sizeOf<LandlockNetPortAttr>(), landlockNetPortAttrSize);
      expect(sizeOf<LandlockNetPortAttr>(), 16);

      expect(sizeOf<OpenHow>(), openHowStructSize);
      expect(sizeOf<OpenHow>(), 24);
    });

    test(
        'packs LandlockPathBeneathAttr parentFd at byte offset 8 without 4-byte tail padding',
        () {
      using((Arena arena) {
        final ptr = arena<LandlockPathBeneathAttr>();
        ptr.ref
          ..allowedAccess = 0x0102030405060708
          ..parentFd = 0x11223344;

        final allowedAt0 = Pointer<Uint64>.fromAddress(ptr.address).value;
        final fdAt8 = Pointer<Int32>.fromAddress(ptr.address + 8).value;
        expect(allowedAt0, 0x0102030405060708);
        expect(fdAt8, 0x11223344);
      });
    });

    test(
        'resolves 64-bit Linux x86_64/arm64 syscall tables and classifies other ABIs',
        () {
      expect(
        resolveLinux64ArchConfig(Abi.linuxX64),
        (sysStatx: 332, sysPrctl: 157),
      );
      expect(
        resolveLinux64ArchConfig(Abi.linuxArm64),
        (sysStatx: 291, sysPrctl: 167),
      );
      expect(resolveLinux64ArchConfig(Abi.macosArm64), isNull);
      expect(resolveLinux64ArchConfig(Abi.windowsX64), isNull);
      expect(resolveLinux64ArchConfig(Abi.linuxRiscv64), isNull);

      expect(isUnsupportedLinuxAbi(Abi.linuxArm), isTrue);
      expect(isUnsupportedLinuxAbi(Abi.linuxIA32), isTrue);
      expect(isUnsupportedLinuxAbi(Abi.linuxRiscv32), isTrue);
      expect(isUnsupportedLinuxAbi(Abi.linuxRiscv64), isTrue);
      expect(isUnsupportedLinuxAbi(Abi.linuxX64), isFalse);
      expect(isUnsupportedLinuxAbi(Abi.linuxArm64), isFalse);
      expect(isUnsupportedLinuxAbi(Abi.macosX64), isFalse);

      final nonLinuxDriver = FfiLandlockSyscallDriver(abi: Abi.macosArm64);
      expect(
        nonLinuxDriver.checkPlatformSupport()?.reason,
        LandlockUnsupportedReason.unsupportedOs,
      );
      expect(nonLinuxDriver.probeAbiVersion, throwsUnsupportedError);

      final riscvDriver = FfiLandlockSyscallDriver(abi: Abi.linuxRiscv64);
      expect(
        riscvDriver.checkPlatformSupport()?.reason,
        LandlockUnsupportedReason.unsupportedArchitecture,
      );

      final missingSymbolsDriver = FfiLandlockSyscallDriver(
        abi: Abi.linuxX64,
        libraryLoader: () => throw ArgumentError('missing symbol'),
      );
      expect(
        missingSymbolsDriver.checkPlatformSupport()?.reason,
        LandlockUnsupportedReason.missingNativeSymbols,
      );
    });
  });

  group('Live non-mutating FFI Landlock.probe() and validate()', () {
    test(
        'executes live probe() and validate() safely inside dart test without mutating the VM',
        () {
      final probe = Landlock.probe();
      expect(
        probe,
        anyOf(isA<LandlockProbeSupported>(), isA<LandlockUnsupported>()),
      );

      final tempPath = Directory.systemTemp.path;
      final validation = Landlock.abiV8()
          .allowReadDirs(<String>[tempPath])
          .allowReadDirs(<String>['/nonexistent_landlock_optional_dir'],
              ifExists: true)
          .allowBindTcp(<int>[8080])
          .allowConnectTcp(<int>[443])
          .isolateIpc()
          .validate();

      if (probe is LandlockProbeSupported && probe.canEnforceTsync) {
        expect(validation, isA<LandlockValid>());
        final valid = validation as LandlockValid;
        expect(valid.snapshot.detectedAbiVersion, greaterThanOrEqualTo(8));
        expect(valid.snapshot.appliedPaths, hasLength(1));
        expect(valid.snapshot.appliedPaths.single.isDirectory, isTrue);
        expect(valid.snapshot.appliedPaths.single.inode, greaterThan(0));
        expect(
          valid.skippedOptionalPaths,
          <String>['/nonexistent_landlock_optional_dir'],
        );
      } else {
        expect(validation, isA<LandlockUnsupported>());
      }
    });
  });
}
