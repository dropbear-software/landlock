import 'dart:convert';

import 'package:landlock/landlock.dart';
import 'package:test/test.dart';

void main() {
  group('FsAccess', () {
    test('encodes exact Linux <linux/landlock.h> bit positions 0..15', () {
      expect(FsAccess.none.rawValue, 0);
      expect(FsAccess.none.isEmpty, isTrue);
      expect(FsAccess.none.isNotEmpty, isFalse);

      expect(FsAccess.execute.rawValue, 1 << 0);
      expect(FsAccess.writeFile.rawValue, 1 << 1);
      expect(FsAccess.readFile.rawValue, 1 << 2);
      expect(FsAccess.readDir.rawValue, 1 << 3);
      expect(FsAccess.removeDir.rawValue, 1 << 4);
      expect(FsAccess.removeFile.rawValue, 1 << 5);
      expect(FsAccess.makeChar.rawValue, 1 << 6);
      expect(FsAccess.makeDir.rawValue, 1 << 7);
      expect(FsAccess.makeReg.rawValue, 1 << 8);
      expect(FsAccess.makeSock.rawValue, 1 << 9);
      expect(FsAccess.makeFifo.rawValue, 1 << 10);
      expect(FsAccess.makeBlock.rawValue, 1 << 11);
      expect(FsAccess.makeSym.rawValue, 1 << 12);
      expect(FsAccess.refer.rawValue, 1 << 13);
      expect(FsAccess.truncate.rawValue, 1 << 14);
      expect(FsAccess.ioctlDev.rawValue, 1 << 15);
    });

    test('composes narrow least-privilege presets accurately', () {
      expect(FsAccess.readFileOnly, FsAccess.readFile);
      expect(
        FsAccess.readWriteFile,
        FsAccess.readFile | FsAccess.writeFile | FsAccess.truncate,
      );
      expect(FsAccess.readWriteFile.contains(FsAccess.truncate), isTrue);
      expect(FsAccess.readWriteFile.contains(FsAccess.ioctlDev), isFalse);

      expect(FsAccess.executeFile, FsAccess.readFile | FsAccess.execute);
      expect(FsAccess.readDirOnly, FsAccess.readFile | FsAccess.readDir);
      expect(
        FsAccess.readExecuteDir,
        FsAccess.readFile | FsAccess.readDir | FsAccess.execute,
      );

      expect(
        FsAccess.readWriteDir,
        FsAccess.readFile |
            FsAccess.writeFile |
            FsAccess.truncate |
            FsAccess.readDir |
            FsAccess.removeDir |
            FsAccess.removeFile |
            FsAccess.makeDir |
            FsAccess.makeReg,
      );
      expect(FsAccess.readWriteDir.contains(FsAccess.refer), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.makeSym), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.makeChar), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.makeBlock), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.makeSock), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.makeFifo), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.ioctlDev), isFalse);
      expect(FsAccess.readWriteDir.contains(FsAccess.execute), isFalse);

      expect(
        FsAccess.nonDirectoryMaskAbiV8,
        FsAccess.execute |
            FsAccess.writeFile |
            FsAccess.readFile |
            FsAccess.truncate |
            FsAccess.ioctlDev,
      );

      final unionAll = FsAccess.execute |
          FsAccess.writeFile |
          FsAccess.readFile |
          FsAccess.readDir |
          FsAccess.removeDir |
          FsAccess.removeFile |
          FsAccess.makeChar |
          FsAccess.makeDir |
          FsAccess.makeReg |
          FsAccess.makeSock |
          FsAccess.makeFifo |
          FsAccess.makeBlock |
          FsAccess.makeSym |
          FsAccess.refer |
          FsAccess.truncate |
          FsAccess.ioctlDev;
      expect(FsAccess.allAbiV8, unionAll);
      expect(FsAccess.allAbiV8.rawValue, 0xffff);
    });

    test('supports Web-safe without(), intersection, contains(), and format()',
        () {
      final rw = FsAccess.readWriteFile;
      expect(rw.isNotEmpty, isTrue);
      expect(rw.isEmpty, isFalse);
      expect(rw & FsAccess.writeFile, FsAccess.writeFile);

      final ro = rw.without(FsAccess.writeFile | FsAccess.truncate);
      expect(ro, FsAccess.readFile);
      expect(ro.contains(FsAccess.writeFile), isFalse);
      expect(ro.contains(FsAccess.readFile), isTrue);

      expect(FsAccess.none.format(), 'FsAccess.none');
      expect(
        FsAccess.readWriteFile.format(),
        'FsAccess(writeFile | readFile | truncate)',
      );
      expect(FsAccess.allAbiV8.format(), contains('ioctlDev'));
    });
  });

  group('IpcScope', () {
    test('supports bitmask operations and format()', () {
      expect(IpcScope.none.rawValue, 0);
      expect(IpcScope.none.isEmpty, isTrue);
      expect(IpcScope.none.isNotEmpty, isFalse);
      expect(IpcScope.abstractUnixSocket.rawValue, 1 << 0);
      expect(IpcScope.signal.rawValue, 1 << 1);
      expect(
        IpcScope.allAbiV8,
        IpcScope.abstractUnixSocket | IpcScope.signal,
      );
      expect(IpcScope.allAbiV8.rawValue, 0x3);
      expect(IpcScope.allAbiV8.isNotEmpty, isTrue);
      expect(
        IpcScope.allAbiV8 & IpcScope.signal,
        IpcScope.signal,
      );
      expect(
        IpcScope.allAbiV8.without(IpcScope.abstractUnixSocket),
        IpcScope.signal,
      );
      expect(IpcScope.allAbiV8.contains(IpcScope.signal), isTrue);
      expect(IpcScope.signal.contains(IpcScope.abstractUnixSocket), isFalse);

      expect(IpcScope.none.format(), 'IpcScope.none');
      expect(IpcScope.signal.format(), 'IpcScope(signal)');
      expect(
        IpcScope.allAbiV8.format(),
        'IpcScope(abstractUnixSocket | signal)',
      );
    });
  });

  group('AuditPolicy', () {
    test(
        'encodes ABI v7 restrict_self flags in bits 0..2 without touching TSYNC bit 3',
        () {
      expect(AuditPolicy.kernelDefault.rawRestrictSelfFlags, 0);

      const quietSameExec = AuditPolicy(
        logSameExec: false,
        logNewExec: true,
        logSubdomains: true,
      );
      expect(quietSameExec.rawRestrictSelfFlags, (1 << 0) | (1 << 1));

      const allFlagsSet = AuditPolicy(
        logSameExec: false,
        logNewExec: true,
        logSubdomains: false,
      );
      expect(allFlagsSet.rawRestrictSelfFlags, 0x7);
      expect(allFlagsSet.rawRestrictSelfFlags & (1 << 3), 0);

      final nonConstCopy = AuditPolicy(
        logSameExec: int.parse('0') == 1,
        logNewExec: int.parse('1') == 1,
        logSubdomains: int.parse('0') == 1,
      );
      expect(allFlagsSet, equals(nonConstCopy));
      expect(allFlagsSet.hashCode, equals(nonConstCopy.hashCode));
      expect(allFlagsSet, isNot(equals(AuditPolicy.kernelDefault)));
      expect(allFlagsSet.toString(), contains('rawFlags: 0x7'));
    });
  });

  group('LandlockStep and LandlockUnsupportedReason', () {
    test('expose stable snake_case identifiers', () {
      final steps = <LandlockStep, String>{
        LandlockStep.probeVersion: 'probe_version',
        LandlockStep.createRuleset: 'create_ruleset',
        LandlockStep.openPath: 'open_path',
        LandlockStep.statxPath: 'statx_path',
        LandlockStep.addPathRule: 'add_path_rule',
        LandlockStep.addNetPortRule: 'add_net_port_rule',
        LandlockStep.getNoNewPrivs: 'get_no_new_privs',
        LandlockStep.setNoNewPrivs: 'set_no_new_privs',
        LandlockStep.restrictSelfTsync: 'restrict_self_tsync',
      };
      for (final entry in steps.entries) {
        expect(entry.key.name, entry.value);
        expect(entry.key.toString(), entry.value);
      }

      final reasons = <LandlockUnsupportedReason, String>{
        LandlockUnsupportedReason.unsupportedOs: 'unsupported_os',
        LandlockUnsupportedReason.unsupportedArchitecture:
            'unsupported_architecture',
        LandlockUnsupportedReason.missingNativeSymbols:
            'missing_native_symbols',
        LandlockUnsupportedReason.kernelUnsupported: 'kernel_unsupported',
        LandlockUnsupportedReason.lsmDisabled: 'lsm_disabled',
        LandlockUnsupportedReason.blockedBySeccomp: 'blocked_by_seccomp',
        LandlockUnsupportedReason.abiVersionTooOld: 'abi_version_too_old',
      };
      for (final entry in reasons.entries) {
        expect(entry.key.code, entry.value);
        expect(entry.key.toString(), entry.value);
      }
    });
  });

  group('LandlockException hierarchy', () {
    test('maps standard Linux errnos and preserves custom overrides', () {
      final expectedErrnos = <int, String>{
        1: 'EPERM',
        2: 'ENOENT',
        4: 'EINTR',
        7: 'E2BIG',
        9: 'EBADF',
        12: 'ENOMEM',
        13: 'EACCES',
        14: 'EFAULT',
        18: 'EXDEV',
        20: 'ENOTDIR',
        21: 'EISDIR',
        22: 'EINVAL',
        23: 'ENFILE',
        24: 'EMFILE',
        36: 'ENAMETOOLONG',
        38: 'ENOSYS',
        40: 'ELOOP',
        42: 'ENOMSG',
        77: 'EBADFD',
        95: 'EOPNOTSUPP',
        97: 'EAFNOSUPPORT',
      };
      for (final entry in expectedErrnos.entries) {
        final ex = LandlockSyscallException(
          step: LandlockStep.createRuleset,
          message: 'failed',
          errno: entry.key,
        );
        expect(ex.errnoName, entry.value);
      }

      final unknown = LandlockSyscallException(
        step: LandlockStep.createRuleset,
        message: 'unknown',
        errno: 999,
      );
      expect(unknown.errnoName, isNull);
      expect(unknown.toString(), contains('errno=999'));

      final overridden = LandlockPathException(
        path: '/srv/data',
        requestedAccess: FsAccess.readDirOnly,
        step: LandlockStep.openPath,
        message: 'custom',
        errno: 2,
        errnoName: 'CUSTOM_ENOENT',
        noNewPrivsMutated: true,
      );
      expect(overridden.errnoName, 'CUSTOM_ENOENT');
      expect(overridden.toString(), contains('CUSTOM_ENOENT'));
      expect(overridden.toString(), contains('noNewPrivsMutated=true'));
      expect(overridden.toString(), contains('path="/srv/data"'));
    });

    test(
        'formats LandlockUnsupportedException, LandlockNetException, and hints',
        () {
      const unsupOldAbi = LandlockUnsupported(
        reason: LandlockUnsupportedReason.abiVersionTooOld,
        message: 'Kernel supports ABI v4; ABI v8+ required.',
        detectedAbiVersion: 4,
      );
      final unsupEx = LandlockUnsupportedException(unsupported: unsupOldAbi);
      expect(unsupEx.reason, LandlockUnsupportedReason.abiVersionTooOld);
      expect(unsupEx.detectedAbiVersion, 4);
      expect(unsupEx.errno, isNull);
      expect(unsupEx.toString(), contains('detectedAbi=4'));

      const unsupSeccomp = LandlockUnsupported(
        reason: LandlockUnsupportedReason.blockedBySeccomp,
        message: 'seccomp denied',
        rawErrno: 1,
      );
      final unsupSeccompEx = LandlockUnsupportedException(
        unsupported: unsupSeccomp,
        step: LandlockStep.createRuleset,
      );
      expect(unsupSeccompEx.errno, 1);
      expect(unsupSeccompEx.errnoName, 'EPERM');
      expect(unsupSeccompEx.detectedAbiVersion, isNull);
      expect(unsupSeccompEx.toString(), contains('errno=1 (EPERM)'));

      final netBindEx = LandlockNetException(
        port: 8080,
        isBind: true,
        step: LandlockStep.addNetPortRule,
        message: 'inet disabled',
        errno: 97,
      );
      expect(netBindEx.errnoName, 'EAFNOSUPPORT');
      expect(netBindEx.toString(), contains('direction=BIND_TCP'));

      final netConnectEx = LandlockNetException(
        port: 443,
        isBind: false,
        step: LandlockStep.addNetPortRule,
        message: 'invalid port',
        errno: 22,
      );
      expect(netConnectEx.toString(), contains('direction=CONNECT_TCP'));

      final e2bigEx = LandlockSyscallException(
        step: LandlockStep.restrictSelfTsync,
        message: 'restrict_self failed',
        errno: 7,
        noNewPrivsMutated: true,
      );
      expect(e2bigEx.message, contains('16 layers'));
      expect(e2bigEx.noNewPrivsMutated, isTrue);

      final epermEx = LandlockSyscallException(
        step: LandlockStep.restrictSelfTsync,
        message: 'restrict_self blocked',
        errno: 1,
      );
      expect(epermEx.message, contains('seccomp'));

      final eaccesEx = LandlockSyscallException(
        step: LandlockStep.restrictSelfTsync,
        message: 'restrict_self blocked',
        errno: 13,
      );
      expect(eaccesEx.message, contains('seccomp'));
    });
  });

  group('AppliedPathRule, LandlockPolicySnapshot, and sealed outcomes', () {
    AppliedPathRule buildRule({String path = '/srv/public'}) => AppliedPathRule(
          inputPath: path,
          isDirectory: true,
          devMajor: 259,
          devMinor: 2,
          inode: 123456,
          requestedAccess: FsAccess.readDirOnly,
          effectiveAccess: FsAccess.readDirOnly,
        );

    LandlockPolicySnapshot buildSnapshot() => LandlockPolicySnapshot(
          targetAbiVersion: 8,
          detectedAbiVersion: 8,
          errataBitmask: 0x3,
          handledAccessFs: FsAccess.allAbiV8,
          handledAccessNetMask: 0x3,
          scopedIpc: IpcScope.allAbiV8,
          auditPolicy: AuditPolicy.kernelDefault,
          appliedPaths: <AppliedPathRule>[buildRule()],
          skippedOptionalPaths: <String>['/lib64'],
          allowedBindTcpPorts: <int>[8080],
          allowedConnectTcpPorts: <int>[443],
        );

    test('AppliedPathRule and LandlockPolicySnapshot serialize cleanly to JSON',
        () {
      final ruleA = buildRule();
      final ruleB = buildRule();
      final ruleC = buildRule(path: '/other');
      expect(ruleA, equals(ruleB));
      expect(ruleA.hashCode, equals(ruleB.hashCode));
      expect(ruleA, isNot(equals(ruleC)));
      expect(ruleA.toString(), contains('259:2'));

      final snapA = buildSnapshot();
      final snapB = buildSnapshot();
      // LandlockPolicySnapshot retains Object identity equality.
      expect(snapA, isNot(equals(snapB)));
      expect(snapA.toString(), contains('targetAbi: v8'));

      expect(() => snapA.appliedPaths.add(ruleC), throwsUnsupportedError);
      expect(
        () => snapA.skippedOptionalPaths.add('/x'),
        throwsUnsupportedError,
      );
      expect(() => snapA.allowedBindTcpPorts.add(80), throwsUnsupportedError);
      expect(
        () => snapA.allowedConnectTcpPorts.add(80),
        throwsUnsupportedError,
      );

      final encoded = jsonEncode(snapA.toMap());
      final decoded = jsonDecode(encoded) as Map<String, Object?>;
      expect(decoded['target_abi'], 8);
      expect(decoded['detected_abi'], 8);
      expect(decoded['errata_mask'], 3);
      expect(decoded['handled_access_fs'], 0xffff);
      expect(decoded['handled_access_net'], 3);
      expect(decoded['scoped_ipc'], 3);
      expect(decoded['audit_flags'], 0);
      expect(decoded['skipped_optional_paths'], <Object?>['/lib64']);
      expect(decoded['allowed_bind_tcp_ports'], <Object?>[8080]);
      expect(decoded['allowed_connect_tcp_ports'], <Object?>[443]);

      final paths = decoded['applied_paths']! as List<Object?>;
      final firstPath = paths.single! as Map<String, Object?>;
      expect(firstPath['input_path'], '/srv/public');
      expect(firstPath['is_directory'], isTrue);
      expect(firstPath['dev_major'], 259);
      expect(firstPath['dev_minor'], 2);
      expect(firstPath['inode'], 123456);
      expect(firstPath['effective_access_formatted'],
          'FsAccess(readFile | readDir)');
    });

    test(
        'sealed outcomes support exhaustive switches and value/identity equality',
        () {
      const probeA = LandlockProbeSupported(
        abiVersion: 8,
        errataBitmask: 2,
        canEnforceTsync: true,
      );
      final probeB = LandlockProbeSupported(
        abiVersion: int.parse('8'),
        errataBitmask: int.parse('2'),
        canEnforceTsync: int.parse('1') == 1,
      );
      final probeC = LandlockProbeSupported(
        abiVersion: int.parse('7'),
        errataBitmask: 0,
        canEnforceTsync: false,
      );
      expect(probeA, equals(probeB));
      expect(probeA, isNot(equals(probeC)));
      expect(probeA.hashCode, equals(probeB.hashCode));
      expect(probeA.toString(), contains('canEnforceTsync: true'));

      const unsupA = LandlockUnsupported(
        reason: LandlockUnsupportedReason.unsupportedOs,
        message: 'not linux',
      );
      final unsupB = LandlockUnsupported(
        reason: LandlockUnsupportedReason.unsupportedOs,
        message: 'not ${"linux"}',
      );
      const unsupWithErrno = LandlockUnsupported(
        reason: LandlockUnsupportedReason.abiVersionTooOld,
        message: 'abi 4',
        detectedAbiVersion: 4,
        rawErrno: 0,
      );
      expect(unsupA, equals(unsupB));
      expect(unsupA.hashCode, equals(unsupB.hashCode));
      expect(unsupA, isNot(equals(unsupWithErrno)));
      expect(unsupWithErrno.toString(), contains('detectedAbiVersion: 4'));
      expect(unsupWithErrno.toString(), contains('rawErrno: 0'));

      final snap = buildSnapshot();
      final enforced = LandlockEnforced(snapshot: snap);
      final partialEnforced = LandlockPartiallyEnforced(
        snapshot: snap,
        requestedAbiVersion: 9,
        effectiveAbiVersion: 8,
      );
      final valid = LandlockValid(snapshot: snap);
      final partialValid = LandlockPartiallyValid(
        snapshot: snap,
        requestedAbiVersion: 9,
        effectiveAbiVersion: 8,
      );

      expect(enforced.skippedOptionalPaths, <String>['/lib64']);
      expect(partialEnforced.skippedOptionalPaths, <String>['/lib64']);
      expect(valid.skippedOptionalPaths, <String>['/lib64']);
      expect(partialValid.skippedOptionalPaths, <String>['/lib64']);
      expect(enforced.toString(), contains('LandlockEnforced'));
      expect(partialEnforced.toString(), contains('effectiveAbi: v8'));
      expect(valid.toString(), contains('LandlockValid'));
      expect(partialValid.toString(), contains('requestedAbi: v9'));

      String describeProbe(LandlockProbeResult r) => switch (r) {
            LandlockProbeSupported(:final abiVersion) => 'abi=$abiVersion',
            LandlockUnsupported(:final reason) => 'unsup=${reason.code}',
          };
      expect(describeProbe(probeA), 'abi=8');
      expect(describeProbe(unsupA), 'unsup=unsupported_os');

      String describeOutcome(LandlockOutcome o) => switch (o) {
            LandlockEnforced() => 'enforced',
            LandlockPartiallyEnforced(:final effectiveAbiVersion) =>
              'partial=$effectiveAbiVersion',
            LandlockUnsupported(:final reason) => 'unsup=${reason.code}',
          };
      expect(describeOutcome(enforced), 'enforced');
      expect(describeOutcome(partialEnforced), 'partial=8');
      expect(describeOutcome(unsupA), 'unsup=unsupported_os');

      String describeValidation(LandlockValidationOutcome v) => switch (v) {
            LandlockValid() => 'valid',
            LandlockPartiallyValid(:final effectiveAbiVersion) =>
              'partial=$effectiveAbiVersion',
            LandlockUnsupported(:final reason) => 'unsup=${reason.code}',
          };
      expect(describeValidation(valid), 'valid');
      expect(describeValidation(partialValid), 'partial=8');
      expect(describeValidation(unsupA), 'unsup=unsupported_os');
    });
  });
}
