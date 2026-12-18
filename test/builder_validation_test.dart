import 'package:landlock/landlock.dart';
import 'package:landlock/src/backend.dart';
import 'package:test/test.dart';

final class _RecordingSuccessDriver implements LandlockSyscallDriver {
  final Set<String> directoryPaths = <String>{'/srv', '/srv/', '/tmp', '/usr'};
  int lastHandledFs = -1;
  int lastHandledNet = -1;
  int lastScopedIpc = -1;
  int lastRestrictAuditFlags = -1;
  final List<(String, int, bool)> recordedPathRules = <(String, int, bool)>[];
  final List<(int, bool)> recordedNetRules = <(int, bool)>[];

  final Map<int, String> _fdPaths = <int, String>{};
  int _nextFd = 10;

  void resetRecordedCalls() {
    recordedPathRules.clear();
    recordedNetRules.clear();
  }

  @override
  LandlockUnsupported? checkPlatformSupport() => null;

  @override
  SyscallResult probeAbiVersion() => const SyscallResult(8, 0);

  @override
  SyscallResult probeErrata() => const SyscallResult(0x3, 0);

  @override
  SyscallResult createRuleset({
    required int handledFs,
    required int handledNet,
    required int scopedIpc,
    required int attrSize,
  }) {
    lastHandledFs = handledFs;
    lastHandledNet = handledNet;
    lastScopedIpc = scopedIpc;
    return SyscallResult(_nextFd++, 0);
  }

  @override
  SyscallResult openPathOPath(
    String path, {
    required bool resolveNoSymlinks,
  }) {
    final fd = _nextFd++;
    _fdPaths[fd] = '$path|$resolveNoSymlinks';
    return SyscallResult(fd, 0);
  }

  @override
  (StatxInfo?, int) statxPath(int fd) {
    final entry = _fdPaths[fd]!;
    final path = entry.split('|').first;
    final isDir = directoryPaths.contains(path);
    return (
      StatxInfo(
        hasType: true,
        isDirectory: isDir,
        devMajor: 8,
        devMinor: 1,
        inode: fd * 100,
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
    final entry = _fdPaths[parentFd]!;
    final parts = entry.split('|');
    recordedPathRules.add((parts[0], allowedAccess, parts[1] == 'true'));
    return 0;
  }

  @override
  int addNetPortRule(
    int rulesetFd, {
    required int port,
    required bool isBind,
  }) {
    recordedNetRules.add((port, isBind));
    return 0;
  }

  @override
  SyscallResult getNoNewPrivs() => const SyscallResult(1, 0);

  @override
  int setNoNewPrivs() => 0;

  @override
  int restrictSelfTsync(int rulesetFd, {required int auditFlags}) {
    lastRestrictAuditFlags = auditFlags;
    return 0;
  }

  @override
  void closeFd(int fd) {
    _fdPaths.remove(fd);
  }
}

void main() {
  late _RecordingSuccessDriver driver;

  setUp(() {
    driver = _RecordingSuccessDriver();
    debugSyscallDriverOverride = driver;
  });

  tearDown(() {
    debugSyscallDriverOverride = null;
  });

  group('LandlockBuilder eager pure-Dart validation', () {
    test('rejects empty policy with zero configured dimensions', () {
      final empty = Landlock.abiV8();
      expect(empty.validate, throwsStateError);
      expect(empty.tryEnforce, throwsStateError);
      expect(empty.enforce, throwsStateError);

      final auditOnly = Landlock.abiV8().withAuditPolicy(
        const AuditPolicy(logNewExec: true),
      );
      expect(auditOnly.validate, throwsStateError);
    });

    test(
        'rejects empty paths, interior NUL bytes, and trailing slashes on *Files',
        () {
      final builder = Landlock.abiV8();
      expect(() => builder.allowReadDirs(<String>['']), throwsArgumentError);
      expect(
        () => builder.allowReadWriteDirs(<String>['/tmp/bad\u0000path']),
        throwsArgumentError,
      );
      expect(
        () => builder.allowReadExecuteDirs(<String>['']),
        throwsArgumentError,
      );
      expect(() => builder.allowReadFiles(<String>['']), throwsArgumentError);
      expect(
        () => builder.allowReadFiles(<String>['/etc/hosts/']),
        throwsArgumentError,
      );
      expect(
        () => builder.allowReadWriteFiles(<String>['/dev/null/']),
        throwsArgumentError,
      );
      expect(
        () => builder.allowExecuteFiles(<String>['/usr/bin/git/']),
        throwsArgumentError,
      );
      expect(
        () => builder.allowPath('', FsAccess.readFileOnly),
        throwsArgumentError,
      );
      expect(
        () => builder.allowPath('/etc/\u0000passwd', FsAccess.readFileOnly),
        throwsArgumentError,
      );

      // Failed calls must not have activated any dimension on the builder.
      expect(builder.validate, throwsStateError);
    });

    test('rejects FsAccess.none on allowPath and IpcScope.none on isolateIpc',
        () {
      final builder = Landlock.abiV8();
      expect(
        () => builder.allowPath('/srv', FsAccess.none),
        throwsArgumentError,
      );
      expect(() => builder.isolateIpc(IpcScope.none), throwsArgumentError);
    });

    test('upgrades allowPath trailing slash expectation to directoryOnly', () {
      driver.directoryPaths.remove('/srv/');
      final trailingSlashBuilder =
          Landlock.abiV8().allowPath('/srv/', FsAccess.readDirOnly);
      expect(
        trailingSlashBuilder.validate,
        throwsA(
          isA<LandlockPathException>()
              .having((LandlockPathException e) => e.errno, 'errno', 20)
              .having(
                (LandlockPathException e) => e.step,
                'step',
                LandlockStep.statxPath,
              ),
        ),
      );
    });

    test('validates TCP port bounds (1..65535) and rejects port 0 on allow*Tcp',
        () {
      final builder = Landlock.abiV8();
      expect(() => builder.allowBindTcp(<int>[0]), throwsRangeError);
      expect(() => builder.allowBindTcp(<int>[-1]), throwsRangeError);
      expect(() => builder.allowBindTcp(<int>[65536]), throwsRangeError);
      expect(() => builder.allowConnectTcp(<int>[0]), throwsRangeError);
      expect(() => builder.allowConnectTcp(<int>[-5]), throwsRangeError);
      expect(() => builder.allowConnectTcp(<int>[70000]), throwsRangeError);

      expect(builder.validate, throwsStateError);
    });

    test(
        'enforces idempotent deny*Tcp() and order-independent allow/deny TCP conflicts',
        () {
      final idempotent = Landlock.abiV8()
          .denyBindTcp()
          .denyBindTcp()
          .denyConnectTcp()
          .denyConnectTcp()
          .denyAllTcp();
      final outcome = idempotent.validate();
      expect(outcome, isA<LandlockValid>());
      expect(driver.lastHandledNet, 0x3);
      expect(driver.recordedNetRules, isEmpty);

      expect(
        () => Landlock.abiV8().denyBindTcp().allowBindTcp(<int>[8080]),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().denyBindTcp().allowBindTcp(const <int>[]),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().allowBindTcp(<int>[8080]).denyBindTcp(),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().allowBindTcp(const <int>[]).denyBindTcp(),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().denyBindTcp().allowBindEphemeralTcp(),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().allowBindEphemeralTcp().denyBindTcp(),
        throwsStateError,
      );

      expect(
        () => Landlock.abiV8().denyConnectTcp().allowConnectTcp(<int>[443]),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().allowConnectTcp(const <int>[]).denyConnectTcp(),
        throwsStateError,
      );
      expect(
        () => Landlock.abiV8().allowBindTcp(<int>[8080]).denyAllTcp(),
        throwsStateError,
      );

      final connectAllowed = Landlock.abiV8().allowConnectTcp(<int>[443]);
      expect(connectAllowed.denyAllTcp, throwsStateError);
      // Verify failed denyAllTcp() did not mutate inbound bind state.
      connectAllowed.allowBindTcp(<int>[8080]);
      expect(connectAllowed.validate(), isA<LandlockValid>());
    });
  });

  group('LandlockBuilder fluent composition, empty-iterable opt-in, and reuse',
      () {
    test(
        'enables handled masks via empty iterables and standalone restrictFilesystem',
        () {
      final fsOnly = Landlock.abiV8().restrictFilesystem();
      expect(fsOnly.validate(), isA<LandlockValid>());
      expect(driver.lastHandledFs, FsAccess.allAbiV8.rawValue);
      expect(driver.lastHandledNet, 0);
      expect(driver.lastScopedIpc, 0);

      final emptyDirs = Landlock.abiV8().allowReadDirs(const <String>[]);
      expect(emptyDirs.validate(), isA<LandlockValid>());
      expect(driver.lastHandledFs, FsAccess.allAbiV8.rawValue);

      final emptyBind = Landlock.abiV8().allowBindTcp(const <int>[]);
      expect(emptyBind.validate(), isA<LandlockValid>());
      expect(driver.lastHandledFs, 0);
      expect(driver.lastHandledNet, 0x1);

      final emptyConnect = Landlock.abiV8().allowConnectTcp(const <int>[]);
      expect(emptyConnect.validate(), isA<LandlockValid>());
      expect(driver.lastHandledNet, 0x2);
    });

    test(
        'deduplicates bind and connect ports independently and supports non-destructive reuse',
        () {
      final builder = Landlock.abiV8()
        ..allowReadDirs(<String>['/srv'])
        ..allowReadWriteDirs(
          <String>['/tmp'],
          allowRefer: true,
          allowSymlinks: true,
          followSymlinks: false,
        )
        ..allowReadExecuteDirs(<String>['/usr'])
        ..allowReadFiles(<String>['/etc/hosts'])
        ..allowReadWriteFiles(<String>['/dev/tty'], allowIoctlDev: true)
        ..allowExecuteFiles(<String>['/usr/bin/git'])
        ..allowBindTcp(<int>[443, 8080, 443])
        ..allowBindEphemeralTcp()
        ..allowConnectTcp(<int>[443, 5432, 443])
        ..isolateIpc(IpcScope.abstractUnixSocket)
        ..isolateIpc(IpcScope.signal)
        ..withAuditPolicy(
          const AuditPolicy(
            logSameExec: false,
            logNewExec: true,
            logSubdomains: false,
          ),
        );

      final validated = builder.validate();
      expect(validated, isA<LandlockValid>());
      final validSnap = (validated as LandlockValid).snapshot;
      expect(validSnap.allowedBindTcpPorts, <int>[443, 8080, 0]);
      expect(validSnap.allowedConnectTcpPorts, <int>[443, 5432]);
      expect(validSnap.scopedIpc, IpcScope.allAbiV8);
      expect(driver.recordedPathRules[1].$2,
          (FsAccess.readWriteDir | FsAccess.refer | FsAccess.makeSym).rawValue);
      expect(driver.recordedPathRules[1].$3, isTrue);
      expect(
        driver.recordedPathRules[4].$2,
        (FsAccess.readWriteFile | FsAccess.ioctlDev).rawValue,
      );

      driver.resetRecordedCalls();
      final tried = builder.tryEnforce();
      expect(tried, isA<LandlockEnforced>());
      expect(driver.lastRestrictAuditFlags, 0x7);

      driver.resetRecordedCalls();
      final enforced = builder.enforce();
      expect(enforced.snapshot.appliedPaths, hasLength(6));
      expect(enforced.snapshot.allowedBindTcpPorts, <int>[443, 8080, 0]);
      expect(enforced.snapshot.allowedConnectTcpPorts, <int>[443, 5432]);
    });
  });
}
