import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:landlock/landlock.dart';

typedef _NativeKill = Int Function(Int, Int);
typedef _DartKill = int Function(int, int);

typedef _NativeSocket = Int Function(Int, Int, Int);
typedef _DartSocket = int Function(int, int, int);

typedef _NativeBindOrConnect = Int Function(Int, Pointer<Uint8>, Uint32);
typedef _DartBindOrConnect = int Function(int, Pointer<Uint8>, int);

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

void _check(bool condition, String message) {
  if (!condition) {
    throw StateError('Assertion failed: $message');
  }
}

void _expectFsErrno(
  void Function() action, {
  required int expectedErrno,
  required String context,
  bool requirePathAccessException = false,
}) {
  try {
    action();
  } on FileSystemException catch (e) {
    if (requirePathAccessException && e is! PathAccessException) {
      throw StateError(
        '$context: expected PathAccessException, got ${e.runtimeType}: $e',
      );
    }
    final code = e.osError?.errorCode;
    if (code != expectedErrno) {
      throw StateError(
        '$context: expected errno $expectedErrno, got $code ($e)',
      );
    }
    return;
  }
  throw StateError(
    '$context: expected FileSystemException(errno=$expectedErrno), but call succeeded.',
  );
}

Future<void> _expectAsyncSocketEacces(
  Future<Object?> Function() action,
  String context,
) async {
  try {
    await action();
  } on SocketException catch (e) {
    final code = e.osError?.errorCode;
    if (code != 13) {
      throw StateError('$context: expected EACCES (13), got $code ($e)');
    }
    return;
  }
  throw StateError(
    '$context: expected SocketException(EACCES=13), but call succeeded.',
  );
}

(Pointer<Uint8>, int) _buildAbstractSockaddrUn(Arena arena, String name) {
  final nameBytes = utf8.encode(name);
  _check(
    3 + nameBytes.length <= _sockaddrUnSize,
    'Abstract UNIX socket name too long: $name',
  );
  final addr = arena<Uint8>(_sockaddrUnSize);
  for (var i = 0; i < _sockaddrUnSize; i++) {
    (addr + i).value = 0;
  }
  Pointer<Uint16>.fromAddress(addr.address).value = _afUnix;
  (addr + 2).value = 0;
  for (var i = 0; i < nameBytes.length; i++) {
    (addr + 3 + i).value = nameBytes[i];
  }
  return (addr, 3 + nameBytes.length);
}

Future<void> main(List<String> args) async {
  if (args.isEmpty) {
    stderr.writeln('Missing scenario argument.');
    exitCode = 2;
    return;
  }

  final scenario = args.first;
  if (scenario == '--noop') {
    return;
  }

  try {
    switch (scenario) {
      case 'fs_read_isolation':
        final allowedDir = args[1];
        final forbiddenDir = args[2];
        Landlock.abiV8().allowReadDirs(<String>[allowedDir]).enforce();

        _check(
          File('$allowedDir/ok.txt').readAsStringSync().trim() ==
              'allowed-content',
          'Reading allowed file failed.',
        );
        _expectFsErrno(
          () => File('$forbiddenDir/secret.txt').readAsStringSync(),
          expectedErrno: 13,
          context: 'Reading forbidden sibling file',
          requirePathAccessException: true,
        );

      case 'fs_write_and_truncate':
        final roDir = args[1];
        final rwDir = args[2];
        Landlock.abiV8().allowReadDirs(<String>[roDir]).allowReadWriteDirs(
            <String>[rwDir]).enforce();

        _check(
          File('$roDir/existing.txt').readAsStringSync() == 'readonly-data',
          'Reading roDir file failed.',
        );
        _expectFsErrno(
          () => File('$roDir/new.txt').writeAsStringSync('blocked'),
          expectedErrno: 13,
          context: 'Creating file in read-only directory',
        );
        _expectFsErrno(
          () => File('$roDir/existing.txt').writeAsStringSync('truncate-fail'),
          expectedErrno: 13,
          context: 'Truncating file in read-only directory',
        );

        final rwFile = File('$rwDir/created.txt');
        rwFile.writeAsStringSync('initial-longer-payload');
        _check(
          rwFile.readAsStringSync() == 'initial-longer-payload',
          'Initial rwDir write failed.',
        );
        // Overwriting exercises O_TRUNC (FsAccess.truncate).
        rwFile.writeAsStringSync('short');
        _check(
          rwFile.readAsStringSync() == 'short',
          'Truncating overwrite in rwDir failed.',
        );

      case 'fs_refer_blocked_vs_allowed':
        final mode = args[1];
        final dirA = args[2];
        final dirB = args[3];
        final allowRefer = mode == '--allowed';
        Landlock.abiV8().allowReadWriteDirs(
          <String>[dirA, dirB],
          allowRefer: allowRefer,
        ).enforce();

        if (!allowRefer) {
          _expectFsErrno(
            () => File('$dirA/item.txt').renameSync('$dirB/item.txt'),
            expectedErrno: 18, // EXDEV
            context: 'Cross-directory rename with allowRefer: false',
          );
          // Intra-directory rename within dirA must still succeed.
          File('$dirA/item.txt').renameSync('$dirA/renamed.txt');
          _check(
            File('$dirA/renamed.txt').existsSync(),
            'Intra-directory rename failed.',
          );
        } else {
          File('$dirA/item.txt').renameSync('$dirB/item.txt');
          _check(
            File('$dirB/item.txt').readAsStringSync() == 'refer-payload',
            'Cross-directory rename with allowRefer: true failed.',
          );
        }

      case 'fs_nofollow_symlink':
        final symlinkDir = args[1];
        final pathViaSymlink = args[2];
        final untouchedSecret = args[3];

        var caughtTerminal = false;
        try {
          Landlock.abiV8().allowReadDirs(<String>['$symlinkDir/'],
              followSymlinks: false).enforce();
        } on LandlockPathException catch (e) {
          _check(
            e.errno == 40 && e.step == LandlockStep.openPath,
            'Expected ELOOP (40) at openPath for terminal symlink, got $e',
          );
          caughtTerminal = true;
        }
        _check(
            caughtTerminal, 'Terminal trailing-slash symlink did not throw.');

        var caughtIntermediate = false;
        try {
          Landlock.abiV8().allowReadDirs(<String>[pathViaSymlink],
              followSymlinks: false).enforce();
        } on LandlockPathException catch (e) {
          _check(
            e.errno == 40 && e.step == LandlockStep.openPath,
            'Expected ELOOP (40) at openPath for intermediate symlink, got $e',
          );
          caughtIntermediate = true;
        }
        _check(
          caughtIntermediate,
          'Intermediate directory symlink did not throw.',
        );

        // Verify restrict_self never executed after openat2 rejected the symlinks.
        _check(
          File(untouchedSecret).readAsStringSync() == 'still-unsandboxed',
          'Process was unexpectedly restricted after openat2 ELOOP failure.',
        );

      case 'fs_async_io_threadpool_tsync':
        final allowedDir = args[1];
        final forbiddenDir = args[2];

        // Pre-warm Dart's lazy IOService pthread pool BEFORE enforce().
        final warmupReads = await Future.wait<String>(<Future<String>>[
          for (var i = 0; i < 8; i++) File('$allowedDir/ok.txt').readAsString(),
        ]);
        _check(
          warmupReads.every((String s) => s.trim() == 'allowed-content'),
          'Pre-sandbox async warmup failed.',
        );

        Landlock.abiV8().allowReadDirs(<String>[allowedDir]).enforce();

        _check(
          (await File('$allowedDir/ok.txt').readAsString()).trim() ==
              'allowed-content',
          'Post-sandbox async allowed read failed.',
        );
        _expectFsErrno(
          () => File('$forbiddenDir/secret.txt').readAsStringSync(),
          expectedErrno: 13,
          context: 'Post-sandbox sync forbidden read',
        );

        // Exercise pre-existing dart:io worker threads concurrently.
        for (var i = 0; i < 8; i++) {
          try {
            await File('$forbiddenDir/secret.txt').readAsString();
            throw StateError(
              'Async read #$i on dart:io worker thread bypassed Landlock!',
            );
          } on FileSystemException catch (e) {
            _check(
              e.osError?.errorCode == 13,
              'Expected EACCES (13) on async read #$i, got $e',
            );
          }
        }

        // Exercise a newly spawned sibling Dart Isolate as well.
        final isolateBlocked = await Isolate.run<bool>(() {
          try {
            File('$forbiddenDir/secret.txt').readAsStringSync();
            return false;
          } on FileSystemException catch (e) {
            return e.osError?.errorCode == 13;
          }
        });
        _check(isolateBlocked, 'Child Isolate bypassed Landlock TSYNC domain.');

      case 'fs_exec_blocked_vs_allowed':
        final mode = args[1];
        final workerExe = args[2];
        // Note: glibc pthread_getattr_np() inside a spawned Dart AOT runtime
        // reads /proc/self/maps during main-thread stack bounds initialization.
        final builder = Landlock.abiV8().allowReadExecuteDirs(
          <String>['/usr', '/bin', '/lib', '/lib64'],
          ifExists: true,
        ).allowReadDirs(
          <String>['/proc'],
          ifExists: true,
        ).allowReadFiles(
          <String>['/etc/ld.so.cache'],
          ifExists: true,
        ).allowReadWriteFiles(
          <String>['/dev/null', '/dev/urandom'],
          ifExists: true,
        );
        if (mode == '--blocked') {
          builder.allowReadFiles(<String>[workerExe]).enforce();
          try {
            await Process.run(workerExe, <String>['--noop']);
            throw StateError(
              'Process.run succeeded despite missing FsAccess.execute!',
            );
          } on ProcessException catch (e) {
            _check(
              e.errorCode == 13,
              'Expected ProcessException(EACCES=13), got ${e.errorCode}: $e',
            );
          }
        } else {
          builder.allowExecuteFiles(<String>[workerExe]).enforce();
          final result = await Process.run(workerExe, <String>['--noop']);
          _check(
            result.exitCode == 0,
            'Allowed child execution failed: exit=${result.exitCode}, stderr=${result.stderr}',
          );
        }

      case 'tcp_bind_and_connect_decoupled':
        final allowedBindPort = int.parse(args[1]);
        final blockedBindPort = int.parse(args[2]);
        final allowedConnectPort = int.parse(args[3]);
        final blockedConnectPort = int.parse(args[4]);

        Landlock.abiV8().allowBindTcp(<int>[allowedBindPort]).allowConnectTcp(
            <int>[allowedConnectPort]).enforce();

        final allowedServer = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          allowedBindPort,
        );
        await allowedServer.close();

        await _expectAsyncSocketEacces(
          () => ServerSocket.bind(
            InternetAddress.loopbackIPv4,
            blockedBindPort,
          ),
          'Binding unallowed TCP port $blockedBindPort',
        );

        final allowedClient = await Socket.connect(
          InternetAddress.loopbackIPv4,
          allowedConnectPort,
        );
        allowedClient.destroy();

        await _expectAsyncSocketEacces(
          () => Socket.connect(
            InternetAddress.loopbackIPv4,
            blockedConnectPort,
          ),
          'Connecting to unallowed TCP port $blockedConnectPort',
        );

      case 'tcp_ephemeral_port_zero':
        final explicitBindPort = int.parse(args[1]);
        final blockedConnectPort = int.parse(args[2]);

        Landlock.abiV8().allowBindEphemeralTcp().denyConnectTcp().enforce();

        final ephemeral = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        _check(ephemeral.port > 0, 'Ephemeral bind did not assign a port.');
        await ephemeral.close();

        await _expectAsyncSocketEacces(
          () => ServerSocket.bind(
            InternetAddress.loopbackIPv4,
            explicitBindPort,
          ),
          'Binding explicit non-zero port when only ephemeral port 0 is allowed',
        );

        await _expectAsyncSocketEacces(
          () => Socket.connect(
            InternetAddress.loopbackIPv4,
            blockedConnectPort,
          ),
          'Outbound TCP connect under denyConnectTcp()',
        );

      case 'ipc_signal_isolation':
        final parentPid = int.parse(args[1]);
        final libc = DynamicLibrary.process();
        final killFn =
            libc.lookupFunction<_NativeKill, _DartKill>('kill', isLeaf: true);
        final errnoLocation =
            libc.lookupFunction<_NativeErrnoLocation, _DartErrnoLocation>(
          '__errno_location',
          isLeaf: true,
        );

        (int, int) invokeKill(int targetPid, int sig) {
          final errPtr = errnoLocation();
          errPtr.value = 0;
          final rc = killFn(targetPid, sig);
          final err = rc < 0 ? errPtr.value : 0;
          return (rc, err);
        }

        final preCheck = invokeKill(parentPid, 0);
        _check(
          preCheck == (0, 0),
          'Pre-sandbox kill(parentPid=$parentPid, 0) failed: $preCheck',
        );

        Landlock.abiV8().isolateIpc(IpcScope.signal).enforce();

        final crossDomain = invokeKill(parentPid, 0);
        _check(
          crossDomain == (-1, 1),
          'Expected cross-domain kill(parentPid, 0) -> (-1, EPERM=1), got $crossDomain',
        );

        final selfSignal = invokeKill(pid, 0);
        _check(
          selfSignal == (0, 0),
          'Expected in-domain kill(self, 0) -> (0, 0), got $selfSignal',
        );

      case 'ipc_abstract_unix_socket_isolation':
        final parentAbstractName = args[1];
        final libc = DynamicLibrary.process();
        final socketFn = libc.lookupFunction<_NativeSocket, _DartSocket>(
          'socket',
          isLeaf: true,
        );
        final bindFn =
            libc.lookupFunction<_NativeBindOrConnect, _DartBindOrConnect>(
          'bind',
          isLeaf: true,
        );
        final listenFn = libc.lookupFunction<_NativeListen, _DartListen>(
          'listen',
          isLeaf: true,
        );
        final connectFn =
            libc.lookupFunction<_NativeBindOrConnect, _DartBindOrConnect>(
          'connect',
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

        (int, int) connectAbstract(String name) => using((Arena arena) {
              final fd = socketFn(_afUnix, _sockStream | _sockCloexec, 0);
              _check(fd >= 0, 'socket(AF_UNIX) failed');
              try {
                final (addr, len) = _buildAbstractSockaddrUn(arena, name);
                final errPtr = errnoLocation();
                errPtr.value = 0;
                final rc = connectFn(fd, addr, len);
                final err = rc < 0 ? errPtr.value : 0;
                return (rc, err);
              } finally {
                closeFn(fd);
              }
            });

        final preConnect = connectAbstract(parentAbstractName);
        _check(
          preConnect == (0, 0),
          'Pre-sandbox abstract AF_UNIX connect failed: $preConnect',
        );

        Landlock.abiV8().isolateIpc(IpcScope.abstractUnixSocket).enforce();

        final crossConnect = connectAbstract(parentAbstractName);
        _check(
          crossConnect == (-1, 1),
          'Expected cross-domain abstract AF_UNIX connect -> (-1, EPERM=1), got $crossConnect',
        );

        // Verify an abstract AF_UNIX socket created INSIDE this domain connects cleanly.
        final childAbstractName = '${parentAbstractName}_in_domain_$pid';
        using((Arena arena) {
          final serverFd = socketFn(_afUnix, _sockStream | _sockCloexec, 0);
          _check(serverFd >= 0, 'in-domain server socket(AF_UNIX) failed');
          try {
            final (addr, len) =
                _buildAbstractSockaddrUn(arena, childAbstractName);
            final errPtr = errnoLocation();
            errPtr.value = 0;
            final bindRc = bindFn(serverFd, addr, len);
            _check(
              bindRc == 0,
              'in-domain abstract bind failed: errno=${errPtr.value}',
            );
            final listenRc = listenFn(serverFd, 8);
            _check(listenRc == 0, 'in-domain abstract listen failed');

            final inDomainConnect = connectAbstract(childAbstractName);
            _check(
              inDomainConnect == (0, 0),
              'Expected in-domain abstract AF_UNIX connect -> (0, 0), got $inDomainConnect',
            );
          } finally {
            closeFn(serverFd);
          }
        });

      case 'two_stage_stacked_revocation':
        final dirA = args[1];
        final dirB = args[2];

        // Layer 1 allows both dirA and dirB.
        Landlock.abiV8().allowReadDirs(<String>[dirA, dirB]).enforce();
        _check(
          File('$dirA/a.txt').readAsStringSync() == 'alpha',
          'Stage 1 read of dirA failed.',
        );
        _check(
          File('$dirB/b.txt').readAsStringSync() == 'beta',
          'Stage 1 read of dirB failed.',
        );

        // Layer 2 narrows access strictly to dirA, revoking dirB.
        Landlock.abiV8().allowReadDirs(<String>[dirA]).enforce();
        _check(
          File('$dirA/a.txt').readAsStringSync() == 'alpha',
          'Stage 2 read of dirA failed.',
        );
        _expectFsErrno(
          () => File('$dirB/b.txt').readAsStringSync(),
          expectedErrno: 13,
          context: 'Stage 2 read of revoked dirB',
          requirePathAccessException: true,
        );

      default:
        throw ArgumentError('Unknown scenario: $scenario');
    }

    stdout.writeln('OK:$scenario');
  } on Object catch (e, st) {
    stderr.writeln('FAIL:$scenario: $e\n$st');
    exitCode = 1;
  }
}
