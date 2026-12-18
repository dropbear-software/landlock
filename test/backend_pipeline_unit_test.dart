import 'dart:math' as math;

import 'package:landlock/landlock.dart';
import 'package:landlock/src/backend.dart';
import 'package:landlock/src/backend_stub.dart';
import 'package:test/test.dart';

final class _FakePathConfig {
  const _FakePathConfig({
    this.openErrno = 0,
    this.statxErrno = 0,
    this.hasType = true,
    this.isDirectory = true,
    this.devMajor = 259,
    this.devMinor = 1,
    this.inode = 42,
    this.addRuleErrno = 0,
  });

  final int openErrno;
  final int statxErrno;
  final bool hasType;
  final bool isDirectory;
  final int devMajor;
  final int devMinor;
  final int inode;
  final int addRuleErrno;
}

final class _MockSyscallDriver implements LandlockSyscallDriver {
  LandlockUnsupported? platformUnsupported;
  SyscallResult abiVersionResult = const SyscallResult(8, 0);
  SyscallResult errataResult = const SyscallResult(0x2, 0);
  int probeErrataCalls = 0;

  int createRulesetErrno = 0;
  final Map<String, _FakePathConfig> pathConfigs = <String, _FakePathConfig>{};
  final Map<int, int> netPortAddErrnos = <int, int>{};

  SyscallResult getNoNewPrivsResult = const SyscallResult(0, 0);
  int setNoNewPrivsErrno = 0;
  int restrictSelfErrno = 0;

  int getNoNewPrivsCalls = 0;
  int setNoNewPrivsCalls = 0;
  int restrictSelfCalls = 0;
  final List<(String, bool)> openCalls = <(String, bool)>[];

  final Set<int> _openFds = <int>{};
  final Map<int, _FakePathConfig> _fdConfigs = <int, _FakePathConfig>{};
  int _nextFd = 100;
  int peakConcurrentOpenFds = 0;

  int get finalOpenFds => _openFds.length;

  int _allocateFd([_FakePathConfig? cfg]) {
    final fd = _nextFd++;
    _openFds.add(fd);
    if (cfg != null) {
      _fdConfigs[fd] = cfg;
    }
    peakConcurrentOpenFds = math.max(peakConcurrentOpenFds, _openFds.length);
    return fd;
  }

  @override
  LandlockUnsupported? checkPlatformSupport() => platformUnsupported;

  @override
  SyscallResult probeAbiVersion() => abiVersionResult;

  @override
  SyscallResult probeErrata() {
    probeErrataCalls++;
    return errataResult;
  }

  @override
  SyscallResult createRuleset({
    required int handledFs,
    required int handledNet,
    required int scopedIpc,
    required int attrSize,
  }) {
    expect(attrSize, 24);
    if (createRulesetErrno != 0) {
      return SyscallResult(-1, createRulesetErrno);
    }
    return SyscallResult(_allocateFd(), 0);
  }

  @override
  SyscallResult openPathOPath(
    String path, {
    required bool resolveNoSymlinks,
  }) {
    openCalls.add((path, resolveNoSymlinks));
    final cfg = pathConfigs[path] ?? const _FakePathConfig();
    if (cfg.openErrno != 0) {
      return SyscallResult(-1, cfg.openErrno);
    }
    return SyscallResult(_allocateFd(cfg), 0);
  }

  @override
  (StatxInfo?, int) statxPath(int fd) {
    expect(_openFds.contains(fd), isTrue);
    final cfg = _fdConfigs[fd]!;
    if (cfg.statxErrno != 0) {
      return (null, cfg.statxErrno);
    }
    return (
      StatxInfo(
        hasType: cfg.hasType,
        isDirectory: cfg.isDirectory,
        devMajor: cfg.devMajor,
        devMinor: cfg.devMinor,
        inode: cfg.inode,
      ),
      0,
    );
  }

  @override
  int addPathBeneathRule(
    int rulesetFd, {
    required int parentFd,
    required int allowedAccess,
  }) {
    expect(_openFds.contains(rulesetFd), isTrue);
    expect(_openFds.contains(parentFd), isTrue);
    return _fdConfigs[parentFd]!.addRuleErrno;
  }

  @override
  int addNetPortRule(
    int rulesetFd, {
    required int port,
    required bool isBind,
  }) {
    expect(_openFds.contains(rulesetFd), isTrue);
    return netPortAddErrnos[port] ?? 0;
  }

  @override
  SyscallResult getNoNewPrivs() {
    getNoNewPrivsCalls++;
    return getNoNewPrivsResult;
  }

  @override
  int setNoNewPrivs() {
    setNoNewPrivsCalls++;
    return setNoNewPrivsErrno;
  }

  @override
  int restrictSelfTsync(int rulesetFd, {required int auditFlags}) {
    expect(_openFds.contains(rulesetFd), isTrue);
    restrictSelfCalls++;
    return restrictSelfErrno;
  }

  @override
  void closeFd(int fd) {
    final removed = _openFds.remove(fd);
    expect(removed, isTrue, reason: 'Double-close or invalid close of fd=$fd');
    _fdConfigs.remove(fd);
  }
}

void main() {
  late _MockSyscallDriver driver;

  setUp(() {
    driver = _MockSyscallDriver();
    debugSyscallDriverOverride = driver;
  });

  tearDown(() {
    expect(driver.finalOpenFds, 0);
    expect(driver.peakConcurrentOpenFds, lessThanOrEqualTo(2));
    debugSyscallDriverOverride = null;
  });

  group('StubLandlockSyscallDriver', () {
    test('reports unsupportedOs and throws UnsupportedError on syscall methods',
        () {
      const stub = StubLandlockSyscallDriver();
      debugSyscallDriverOverride = stub;

      final probe = Landlock.probe();
      expect(
        probe,
        isA<LandlockUnsupported>().having(
          (LandlockUnsupported u) => u.reason,
          'reason',
          LandlockUnsupportedReason.unsupportedOs,
        ),
      );

      final policy = Landlock.abiV8().restrictFilesystem();
      expect(policy.tryEnforce(), isA<LandlockUnsupported>());
      expect(policy.validate(), isA<LandlockUnsupported>());
      expect(policy.enforce, throwsA(isA<LandlockUnsupportedException>()));

      expect(stub.probeAbiVersion, throwsUnsupportedError);
      expect(stub.probeErrata, throwsUnsupportedError);
      expect(
        () => stub.createRuleset(
          handledFs: 1,
          handledNet: 0,
          scopedIpc: 0,
          attrSize: 24,
        ),
        throwsUnsupportedError,
      );
      expect(
        () => stub.openPathOPath('/srv', resolveNoSymlinks: false),
        throwsUnsupportedError,
      );
      expect(() => stub.statxPath(3), throwsUnsupportedError);
      expect(
        () => stub.addPathBeneathRule(3, parentFd: 4, allowedAccess: 1),
        throwsUnsupportedError,
      );
      expect(
        () => stub.addNetPortRule(3, port: 80, isBind: true),
        throwsUnsupportedError,
      );
      expect(stub.getNoNewPrivs, throwsUnsupportedError);
      expect(stub.setNoNewPrivs, throwsUnsupportedError);
      expect(
        () => stub.restrictSelfTsync(3, auditFlags: 0),
        throwsUnsupportedError,
      );
      expect(() => stub.closeFd(3), throwsUnsupportedError);
    });
  });

  group('Landlock.probe() and ABI version classification', () {
    test(
        'skips probeErrata on ABI 1..6 and degrades negative errata on ABI >= 7',
        () {
      for (var abi = 1; abi <= 6; abi++) {
        driver.abiVersionResult = SyscallResult(abi, 0);
        final probe = Landlock.probe() as LandlockProbeSupported;
        expect(probe.abiVersion, abi);
        expect(probe.errataBitmask, 0);
        expect(probe.canEnforceTsync, isFalse);
      }
      expect(driver.probeErrataCalls, 0);

      driver.abiVersionResult = const SyscallResult(7, 0);
      driver.errataResult = const SyscallResult(-1, 22);
      final probeV7 = Landlock.probe() as LandlockProbeSupported;
      expect(probeV7.abiVersion, 7);
      expect(probeV7.errataBitmask, 0);
      expect(probeV7.canEnforceTsync, isFalse);
      expect(driver.probeErrataCalls, 1);

      driver.abiVersionResult = const SyscallResult(8, 0);
      driver.errataResult = const SyscallResult(-1, 1);
      final probeV8SeccompErrata = Landlock.probe() as LandlockProbeSupported;
      expect(probeV8SeccompErrata.abiVersion, 8);
      expect(probeV8SeccompErrata.errataBitmask, 0);
      expect(probeV8SeccompErrata.canEnforceTsync, isTrue);
    });

    test(
        'classifies ENOSYS, EOPNOTSUPP, EPERM, EACCES, <1, and ABI < 8 across terminal modes',
        () {
      final policy = Landlock.abiV8().restrictFilesystem();

      final cases = <(SyscallResult, LandlockUnsupportedReason, int?)>[
        (
          const SyscallResult(-1, 38),
          LandlockUnsupportedReason.kernelUnsupported,
          null,
        ),
        (
          const SyscallResult(-1, 95),
          LandlockUnsupportedReason.lsmDisabled,
          null,
        ),
        (
          const SyscallResult(-1, 1),
          LandlockUnsupportedReason.blockedBySeccomp,
          null,
        ),
        (
          const SyscallResult(-1, 13),
          LandlockUnsupportedReason.blockedBySeccomp,
          null,
        ),
        (
          const SyscallResult(0, 0),
          LandlockUnsupportedReason.kernelUnsupported,
          null,
        ),
        (
          const SyscallResult(4, 0),
          LandlockUnsupportedReason.abiVersionTooOld,
          4,
        ),
      ];

      for (final (rc, expectedReason, expectedAbi) in cases) {
        driver.abiVersionResult = rc;

        final tried = policy.tryEnforce() as LandlockUnsupported;
        expect(tried.reason, expectedReason);
        expect(tried.detectedAbiVersion, expectedAbi);

        final validated = policy.validate() as LandlockUnsupported;
        expect(validated.reason, expectedReason);

        expect(
          policy.enforce,
          throwsA(
            isA<LandlockUnsupportedException>()
                .having(
                  (LandlockUnsupportedException e) => e.reason,
                  'reason',
                  expectedReason,
                )
                .having(
                  (LandlockUnsupportedException e) => e.step,
                  'step',
                  LandlockStep.probeVersion,
                ),
          ),
        );
      }
    });

    test('classifies post-probe createRuleset EOPNOTSUPP, seccomp, and EMFILE',
        () {
      final policy = Landlock.abiV8().restrictFilesystem();

      driver.createRulesetErrno = 95;
      expect(
        (policy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.lsmDisabled,
      );
      expect(
        policy.enforce,
        throwsA(
          isA<LandlockUnsupportedException>().having(
            (LandlockUnsupportedException e) => e.step,
            'step',
            LandlockStep.createRuleset,
          ),
        ),
      );

      driver.createRulesetErrno = 1;
      expect(
        (policy.validate() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );

      driver.createRulesetErrno = 24; // EMFILE
      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockSyscallException>()
              .having(
                (LandlockSyscallException e) => e.step,
                'step',
                LandlockStep.createRuleset,
              )
              .having((LandlockSyscallException e) => e.errno, 'errno', 24)
              .having(
                (LandlockSyscallException e) => e.noNewPrivsMutated,
                'noNewPrivsMutated',
                isFalse,
              ),
        ),
      );
    });
  });

  group('Filesystem openat2, statx, and add_rule pipeline', () {
    test(
        'VFS openPathOPath EACCES throws LandlockPathException (never blockedBySeccomp)',
        () {
      driver.pathConfigs['/root/secret'] = const _FakePathConfig(openErrno: 13);
      final policy = Landlock.abiV8().allowReadDirs(<String>['/root/secret']);

      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockPathException>()
              .having(
                (LandlockPathException e) => e.step,
                'step',
                LandlockStep.openPath,
              )
              .having((LandlockPathException e) => e.errno, 'errno', 13),
        ),
      );
    });

    test('ifExists skips strictly ENOENT (2) and throws on ENOTDIR (20)', () {
      driver.pathConfigs['/present'] = const _FakePathConfig(inode: 99);
      driver.pathConfigs['/missing_lib64'] =
          const _FakePathConfig(openErrno: 2);
      driver.pathConfigs['/etc/hosts/sub'] =
          const _FakePathConfig(openErrno: 20);

      final okPolicy = Landlock.abiV8().allowReadDirs(
        <String>['/present', '/missing_lib64'],
        ifExists: true,
      );
      final enforced = okPolicy.tryEnforce() as LandlockEnforced;
      expect(enforced.skippedOptionalPaths, <String>['/missing_lib64']);
      expect(enforced.snapshot.appliedPaths, hasLength(1));
      expect(enforced.snapshot.appliedPaths.single.inode, 99);

      final enotdirPolicy = Landlock.abiV8().allowReadDirs(
        <String>['/etc/hosts/sub'],
        ifExists: true,
      );
      expect(
        enotdirPolicy.tryEnforce,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 20),
        ),
      );
    });

    test('followSymlinks: false sets resolveNoSymlinks and surfaces ELOOP (40)',
        () {
      driver.pathConfigs['/srv/link'] = const _FakePathConfig(openErrno: 40);
      final policy = Landlock.abiV8().allowReadDirs(
        <String>['/srv/link'],
        followSymlinks: false,
      );
      expect(
        policy.validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 40)
              .having(
                (LandlockPathException e) => e.step,
                'step',
                LandlockStep.openPath,
              ),
        ),
      );
      expect(driver.openCalls.single, ('/srv/link', true));
    });

    test(
        'validates statx failures, character devices, directory/file mismatches, and allowPath masking',
        () {
      driver.pathConfigs['/dev/null'] =
          const _FakePathConfig(isDirectory: false, devMajor: 1, devMinor: 3);
      final devNullOutcome =
          Landlock.abiV8().allowReadWriteFiles(<String>['/dev/null']).validate()
              as LandlockValid;
      expect(devNullOutcome.snapshot.appliedPaths.single.isDirectory, isFalse);

      driver.pathConfigs['/statx_err'] = const _FakePathConfig(statxErrno: 13);
      expect(
        Landlock.abiV8().allowReadDirs(<String>['/statx_err']).validate,
        throwsA(
          isA<LandlockPathException>()
              .having(
                (LandlockPathException e) => e.step,
                'step',
                LandlockStep.statxPath,
              )
              .having((LandlockPathException e) => e.errno, 'errno', 13),
        ),
      );

      driver.pathConfigs['/no_type'] = const _FakePathConfig(hasType: false);
      expect(
        Landlock.abiV8().allowReadDirs(<String>['/no_type']).validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 22),
        ),
      );

      driver.pathConfigs['/file_as_dir'] =
          const _FakePathConfig(isDirectory: false);
      expect(
        Landlock.abiV8().allowReadDirs(<String>['/file_as_dir']).validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 20),
        ),
      );

      driver.pathConfigs['/dir_as_file'] =
          const _FakePathConfig(isDirectory: true);
      expect(
        Landlock.abiV8().allowReadFiles(<String>['/dir_as_file']).validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 21),
        ),
      );

      driver.pathConfigs['/any_dir'] = const _FakePathConfig(isDirectory: true);
      driver.pathConfigs['/any_file'] =
          const _FakePathConfig(isDirectory: false);
      final anyOutcome = Landlock.abiV8()
          .allowPath('/any_dir', FsAccess.readWriteDir)
          .allowPath('/any_file', FsAccess.readWriteDir)
          .validate() as LandlockValid;
      expect(
        anyOutcome.snapshot.appliedPaths[0].effectiveAccess,
        FsAccess.readWriteDir,
      );
      expect(
        anyOutcome.snapshot.appliedPaths[1].effectiveAccess,
        FsAccess.readWriteFile,
      );

      expect(
        Landlock.abiV8()
            .allowPath('/any_file', FsAccess.readDir | FsAccess.makeDir)
            .validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 22),
        ),
      );
    });

    test(
        'classifies addPathBeneathRule and addNetPortRule seccomp vs domain errors at any index',
        () {
      driver.pathConfigs['/dir1'] = const _FakePathConfig();
      driver.pathConfigs['/dir2_seccomp'] =
          const _FakePathConfig(addRuleErrno: 1);
      final seccompPathPolicy =
          Landlock.abiV8().allowReadDirs(<String>['/dir1', '/dir2_seccomp']);
      expect(
        (seccompPathPolicy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );
      expect(
        seccompPathPolicy.enforce,
        throwsA(
          isA<LandlockUnsupportedException>().having(
            (LandlockUnsupportedException e) => e.step,
            'step',
            LandlockStep.addPathRule,
          ),
        ),
      );

      driver.pathConfigs['/dir_ebadfd'] =
          const _FakePathConfig(addRuleErrno: 77);
      expect(
        Landlock.abiV8().allowReadDirs(<String>['/dir_ebadfd']).tryEnforce,
        throwsA(
          isA<LandlockPathException>()
              .having(
                (LandlockPathException e) => e.step,
                'step',
                LandlockStep.addPathRule,
              )
              .having((LandlockPathException e) => e.errno, 'errno', 77),
        ),
      );

      driver.netPortAddErrnos[8080] = 0;
      driver.netPortAddErrnos[8443] = 13; // EACCES seccomp at index 1
      final seccompNetPolicy = Landlock.abiV8().allowBindTcp(<int>[8080, 8443]);
      expect(
        (seccompNetPolicy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );
      expect(
        seccompNetPolicy.enforce,
        throwsA(
          isA<LandlockUnsupportedException>().having(
            (LandlockUnsupportedException e) => e.step,
            'step',
            LandlockStep.addNetPortRule,
          ),
        ),
      );

      driver.netPortAddErrnos[8443] = 97; // EAFNOSUPPORT
      expect(
        seccompNetPolicy.tryEnforce,
        throwsA(
          isA<LandlockNetException>()
              .having(
                (LandlockNetException e) => e.step,
                'step',
                LandlockStep.addNetPortRule,
              )
              .having((LandlockNetException e) => e.errno, 'errno', 97),
        ),
      );
    });
  });

  group('validate() non-mutation and prctl / restrict_self failure atomicity',
      () {
    test(
        'validate() never invokes prctl or restrict_self and limits peak FDs to <= 2',
        () {
      for (var i = 0; i < 20; i++) {
        driver.pathConfigs['/dir_$i'] = _FakePathConfig(inode: i + 1);
      }
      final policy = Landlock.abiV8().allowReadDirs(
        <String>[for (var i = 0; i < 20; i++) '/dir_$i'],
      );

      final outcome = policy.validate();
      expect(outcome, isA<LandlockValid>());
      expect(driver.getNoNewPrivsCalls, 0);
      expect(driver.setNoNewPrivsCalls, 0);
      expect(driver.restrictSelfCalls, 0);
      expect(driver.peakConcurrentOpenFds, 2);
      expect(driver.finalOpenFds, 0);
    });

    test('handles getNoNewPrivs and setNoNewPrivs seccomp vs EINVAL failures',
        () {
      final policy = Landlock.abiV8().isolateIpc();

      driver.getNoNewPrivsResult = const SyscallResult(-1, 1);
      expect(
        (policy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );
      expect(
        policy.enforce,
        throwsA(
          isA<LandlockUnsupportedException>().having(
            (LandlockUnsupportedException e) => e.step,
            'step',
            LandlockStep.getNoNewPrivs,
          ),
        ),
      );

      driver.getNoNewPrivsResult = const SyscallResult(-1, 22);
      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockSyscallException>()
              .having(
                (LandlockSyscallException e) => e.step,
                'step',
                LandlockStep.getNoNewPrivs,
              )
              .having(
                (LandlockSyscallException e) => e.noNewPrivsMutated,
                'noNewPrivsMutated',
                isFalse,
              ),
        ),
      );

      driver.getNoNewPrivsResult = const SyscallResult(0, 0);
      driver.setNoNewPrivsErrno = 38; // ENOSYS seccomp
      expect(
        (policy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );

      driver.setNoNewPrivsErrno = 22;
      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockSyscallException>()
              .having(
                (LandlockSyscallException e) => e.step,
                'step',
                LandlockStep.setNoNewPrivs,
              )
              .having(
                (LandlockSyscallException e) => e.noNewPrivsMutated,
                'noNewPrivsMutated',
                isFalse,
              ),
        ),
      );
    });

    test(
        'distinguishes pre-set no_new_privs == 1 vs mutated 0 -> 1 on restrict_self failure',
        () {
      final policy = Landlock.abiV8().isolateIpc();

      // Case 1: container already had no_new_privs == 1 (setNoNewPrivs skipped).
      driver.getNoNewPrivsResult = const SyscallResult(1, 0);
      driver.restrictSelfErrno = 1; // EPERM from seccomp
      expect(
        (policy.tryEnforce() as LandlockUnsupported).reason,
        LandlockUnsupportedReason.blockedBySeccomp,
      );
      expect(driver.setNoNewPrivsCalls, 0);
      expect(
        policy.enforce,
        throwsA(
          isA<LandlockUnsupportedException>().having(
            (LandlockUnsupportedException e) => e.step,
            'step',
            LandlockStep.restrictSelfTsync,
          ),
        ),
      );

      driver.restrictSelfErrno = 7; // E2BIG (16 stacked domains)
      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockSyscallException>()
              .having((LandlockSyscallException e) => e.errno, 'errno', 7)
              .having(
                (LandlockSyscallException e) => e.noNewPrivsMutated,
                'noNewPrivsMutated',
                isFalse,
              ),
        ),
      );

      // Case 2: calling thread mutated 0 -> 1 before restrict_self failed.
      driver.getNoNewPrivsResult = const SyscallResult(0, 0);
      driver.setNoNewPrivsErrno = 0;
      driver.restrictSelfErrno = 1;
      expect(
        policy.tryEnforce,
        throwsA(
          isA<LandlockSyscallException>()
              .having(
                (LandlockSyscallException e) => e.step,
                'step',
                LandlockStep.restrictSelfTsync,
              )
              .having(
                (LandlockSyscallException e) => e.noNewPrivsMutated,
                'noNewPrivsMutated',
                isTrue,
              ),
        ),
      );
    });
  });
}
