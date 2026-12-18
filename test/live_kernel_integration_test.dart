@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:landlock/landlock.dart';
import 'package:test/test.dart';

typedef _NativeSocket = Int Function(Int, Int, Int);
typedef _DartSocket = int Function(int, int, int);

typedef _NativeBind = Int Function(Int, Pointer<Uint8>, Uint32);
typedef _DartBind = int Function(int, Pointer<Uint8>, int);

typedef _NativeListen = Int Function(Int, Int);
typedef _DartListen = int Function(int, int);

typedef _NativeClose = Int Function(Int);
typedef _DartClose = int Function(int);

typedef _NativeErrnoLocation = Pointer<Int> Function();
typedef _DartErrnoLocation = Pointer<Int> Function();

const int _afUnix = 1;
const int _sockStream = 1;
const int _sockCloexec = 0x80000;
const int _sockaddrUnSize = 110;

String _resolveDartCliExecutable() {
  final resolved = File(Platform.resolvedExecutable);
  final name = resolved.uri.pathSegments.last;
  if (name == 'dart' || name == 'dart.exe') {
    return resolved.path;
  }
  final sibling = File('${resolved.parent.path}/dart');
  if (sibling.existsSync()) {
    return sibling.path;
  }
  final pathEnv = Platform.environment['PATH'] ?? '';
  for (final dir in pathEnv.split(Platform.isWindows ? ';' : ':')) {
    if (dir.isEmpty) {
      continue;
    }
    final candidate = File('$dir/dart');
    if (candidate.existsSync()) {
      return candidate.path;
    }
  }
  return 'dart';
}

Future<int> _reserveUnusedLoopbackPort() async {
  final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = probe.port;
  await probe.close();
  return port;
}

int _bindParentAbstractUnixListener(String abstractName) {
  final libc = DynamicLibrary.process();
  final socketFn = libc.lookupFunction<_NativeSocket, _DartSocket>(
    'socket',
    isLeaf: true,
  );
  final bindFn = libc.lookupFunction<_NativeBind, _DartBind>(
    'bind',
    isLeaf: true,
  );
  final listenFn = libc.lookupFunction<_NativeListen, _DartListen>(
    'listen',
    isLeaf: true,
  );
  final closeFn = libc.lookupFunction<_NativeClose, _DartClose>(
    'close',
    isLeaf: true,
  );
  final errnoLocation =
      libc.lookupFunction<_NativeErrnoLocation, _DartErrnoLocation>(
    '__errno_location',
    isLeaf: true,
  );

  return using((Arena arena) {
    final fd = socketFn(_afUnix, _sockStream | _sockCloexec, 0);
    if (fd < 0) {
      throw StateError('Parent socket(AF_UNIX) failed.');
    }
    final nameBytes = utf8.encode(abstractName);
    final addr = arena<Uint8>(_sockaddrUnSize);
    for (var i = 0; i < _sockaddrUnSize; i++) {
      (addr + i).value = 0;
    }
    Pointer<Uint16>.fromAddress(addr.address).value = _afUnix;
    (addr + 2).value = 0;
    for (var i = 0; i < nameBytes.length; i++) {
      (addr + 3 + i).value = nameBytes[i];
    }

    final errPtr = errnoLocation();
    errPtr.value = 0;
    final bindRc = bindFn(fd, addr, 3 + nameBytes.length);
    if (bindRc != 0) {
      final err = errPtr.value;
      closeFn(fd);
      throw StateError('Parent abstract AF_UNIX bind failed (errno=$err).');
    }
    errPtr.value = 0;
    final listenRc = listenFn(fd, 8);
    if (listenRc != 0) {
      final err = errPtr.value;
      closeFn(fd);
      throw StateError('Parent abstract AF_UNIX listen failed (errno=$err).');
    }
    return fd;
  });
}

void _closeRawFd(int fd) {
  final closeFn =
      DynamicLibrary.process().lookupFunction<_NativeClose, _DartClose>(
    'close',
    isLeaf: true,
  );
  closeFn(fd);
}

void main() {
  late LandlockProbeResult hostProbe;
  late bool canRunLiveEnforcement;
  String? workerBinaryPath;
  ServerSocket? allowedConnectListener;
  ServerSocket? blockedConnectListener;
  int? parentAbstractUnixFd;
  late String parentAbstractUnixName;

  setUpAll(() async {
    hostProbe = Landlock.probe();
    canRunLiveEnforcement = hostProbe is LandlockProbeSupported &&
        (hostProbe as LandlockProbeSupported).canEnforceTsync;

    if (!canRunLiveEnforcement) {
      return;
    }

    final buildDir = Directory('.dart_tool/test_build');
    buildDir.createSync(recursive: true);
    final outputExe = '${buildDir.absolute.path}/sandbox_worker_$pid';
    final dartCli = _resolveDartCliExecutable();
    final compileResult = await Process.run(dartCli, <String>[
      'compile',
      'exe',
      'test/fixtures/sandbox_worker.dart',
      '-o',
      outputExe,
    ]);
    if (compileResult.exitCode != 0) {
      fail(
        'Failed to AOT-compile sandbox_worker.dart (exit=${compileResult.exitCode}):\n'
        'stdout: ${compileResult.stdout}\nstderr: ${compileResult.stderr}',
      );
    }
    workerBinaryPath = outputExe;

    allowedConnectListener =
        await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    allowedConnectListener!.listen((Socket client) => client.destroy());

    blockedConnectListener =
        await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    blockedConnectListener!.listen((Socket client) => client.destroy());

    parentAbstractUnixName =
        'landlock_test_parent_${pid}_${DateTime.now().microsecondsSinceEpoch}';
    parentAbstractUnixFd =
        _bindParentAbstractUnixListener(parentAbstractUnixName);
  });

  tearDownAll(() async {
    await allowedConnectListener?.close();
    await blockedConnectListener?.close();
    if (parentAbstractUnixFd != null) {
      _closeRawFd(parentAbstractUnixFd!);
    }
    if (workerBinaryPath != null) {
      final exeFile = File(workerBinaryPath!);
      if (exeFile.existsSync()) {
        exeFile.deleteSync();
      }
    }
  });

  Future<void> runWorkerScenario(
    String scenario,
    List<String> extraArgs,
  ) async {
    final result = await Process.run(
      workerBinaryPath!,
      <String>[scenario, ...extraArgs],
    );
    expect(
      result.exitCode,
      0,
      reason: 'Worker scenario "$scenario" failed (exit=${result.exitCode}):\n'
          'stdout: ${result.stdout}\nstderr: ${result.stderr}',
    );
    expect(result.stdout.toString(), contains('OK:$scenario'));
  }

  test(
      'reports safe LandlockUnsupported fallback when host lacks Linux 7.0+ ABI v8',
      () {
    if (canRunLiveEnforcement) {
      expect(
        hostProbe,
        isA<LandlockProbeSupported>().having(
          (LandlockProbeSupported p) => p.abiVersion,
          'abiVersion',
          greaterThanOrEqualTo(8),
        ),
      );
      return;
    }

    final outcome = Landlock.abiV8().restrictFilesystem().tryEnforce();
    expect(outcome, isA<LandlockUnsupported>());
  });

  group('Live Linux 7.0+ (ABI v8+ TSYNC) AOT kernel enforcement', () {
    late Directory tempRoot;

    setUp(() {
      tempRoot = Directory.systemTemp.createTempSync('landlock_live_test_');
    });

    tearDown(() {
      if (tempRoot.existsSync()) {
        tempRoot.deleteSync(recursive: true);
      }
    });

    test(
        '1. fs_read_isolation allows allowed subtree and blocks sibling files with EACCES',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final allowedDir = Directory('${tempRoot.path}/allowed')..createSync();
      final forbiddenDir = Directory('${tempRoot.path}/forbidden')
        ..createSync();
      File('${allowedDir.path}/ok.txt').writeAsStringSync('allowed-content');
      File('${forbiddenDir.path}/secret.txt').writeAsStringSync('top-secret');

      await runWorkerScenario(
        'fs_read_isolation',
        <String>[allowedDir.path, forbiddenDir.path],
      );
    });

    test(
        '2. fs_write_and_truncate blocks writes/truncate in read-only dir and allows in rw dir',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final roDir = Directory('${tempRoot.path}/ro')..createSync();
      final rwDir = Directory('${tempRoot.path}/rw')..createSync();
      File('${roDir.path}/existing.txt').writeAsStringSync('readonly-data');

      await runWorkerScenario(
        'fs_write_and_truncate',
        <String>[roDir.path, rwDir.path],
      );
    });

    test(
        '3. fs_refer_blocked_vs_allowed blocks cross-dir rename (EXDEV) by default and allows when opted in',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final blockedA = Directory('${tempRoot.path}/blocked_a')..createSync();
      final blockedB = Directory('${tempRoot.path}/blocked_b')..createSync();
      File('${blockedA.path}/item.txt').writeAsStringSync('refer-payload');

      await runWorkerScenario(
        'fs_refer_blocked_vs_allowed',
        <String>['--blocked', blockedA.path, blockedB.path],
      );

      final allowedA = Directory('${tempRoot.path}/allowed_a')..createSync();
      final allowedB = Directory('${tempRoot.path}/allowed_b')..createSync();
      File('${allowedA.path}/item.txt').writeAsStringSync('refer-payload');

      await runWorkerScenario(
        'fs_refer_blocked_vs_allowed',
        <String>['--allowed', allowedA.path, allowedB.path],
      );
    });

    test(
        '4. fs_nofollow_symlink rejects terminal and intermediate symlinks with ELOOP via SYS_openat2',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final realTarget = Directory('${tempRoot.path}/real_target')
        ..createSync();
      Directory('${realTarget.path}/sub').createSync();
      final untouchedSecret = File('${tempRoot.path}/untouched.txt')
        ..writeAsStringSync('still-unsandboxed');
      final symlinkDir = Link('${tempRoot.path}/sym_dir')
        ..createSync(realTarget.path);

      await runWorkerScenario(
        'fs_nofollow_symlink',
        <String>[
          symlinkDir.path,
          '${symlinkDir.path}/sub',
          untouchedSecret.path,
        ],
      );
    });

    test(
        '5. fs_async_io_threadpool_tsync propagates atomically across pre-warmed dart:io threads and Isolates',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final allowedDir = Directory('${tempRoot.path}/allowed_async')
        ..createSync();
      final forbiddenDir = Directory('${tempRoot.path}/forbidden_async')
        ..createSync();
      File('${allowedDir.path}/ok.txt').writeAsStringSync('allowed-content');
      File('${forbiddenDir.path}/secret.txt').writeAsStringSync('top-secret');

      await runWorkerScenario(
        'fs_async_io_threadpool_tsync',
        <String>[allowedDir.path, forbiddenDir.path],
      );
    });

    test(
        '6. fs_exec_blocked_vs_allowed blocks execve without FsAccess.execute and allows when granted',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      await runWorkerScenario(
        'fs_exec_blocked_vs_allowed',
        <String>['--blocked', workerBinaryPath!],
      );
      await runWorkerScenario(
        'fs_exec_blocked_vs_allowed',
        <String>['--allowed', workerBinaryPath!],
      );
    });

    test(
        '7. tcp_bind_and_connect_decoupled enforces independent BIND_TCP and CONNECT_TCP port rules',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final allowedBindPort = await _reserveUnusedLoopbackPort();
      final blockedBindPort = await _reserveUnusedLoopbackPort();

      await runWorkerScenario(
        'tcp_bind_and_connect_decoupled',
        <String>[
          '$allowedBindPort',
          '$blockedBindPort',
          '${allowedConnectListener!.port}',
          '${blockedConnectListener!.port}',
        ],
      );
    });

    test(
        '8. tcp_ephemeral_port_zero allows bind(0) while blocking explicit bind ports and outbound connect',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final explicitBindPort = await _reserveUnusedLoopbackPort();

      await runWorkerScenario(
        'tcp_ephemeral_port_zero',
        <String>[
          '$explicitBindPort',
          '${blockedConnectListener!.port}',
        ],
      );
    });

    test(
        '9. ipc_signal_isolation blocks signaling parent process (EPERM) while allowing self-signaling',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      await runWorkerScenario(
        'ipc_signal_isolation',
        <String>['$pid'],
      );
    });

    test(
        '10. ipc_abstract_unix_socket_isolation blocks external abstract AF_UNIX sockets while allowing in-domain sockets',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      await runWorkerScenario(
        'ipc_abstract_unix_socket_isolation',
        <String>[parentAbstractUnixName],
      );
    });

    test(
        '11. two_stage_stacked_revocation revokes paths granted in an earlier Landlock layer',
        () async {
      if (!canRunLiveEnforcement) {
        markTestSkipped('Host does not support Landlock ABI v8+ TSYNC.');
        return;
      }
      final dirA = Directory('${tempRoot.path}/stage_a')..createSync();
      final dirB = Directory('${tempRoot.path}/stage_b')..createSync();
      File('${dirA.path}/a.txt').writeAsStringSync('alpha');
      File('${dirB.path}/b.txt').writeAsStringSync('beta');

      await runWorkerScenario(
        'two_stage_stacked_revocation',
        <String>[dirA.path, dirB.path],
      );
    });
  });
}
