import 'dart:convert';
import 'dart:io';

import 'package:landlock/landlock.dart';

Future<void> main(List<String> args) async {
  if (args.length == 2 && args.first == '--worker') {
    await _runSandboxedServerWorker(args[1]);
    return;
  }

  final tempDir = Directory.systemTemp.createTempSync('landlock_http_example_');
  try {
    File('${tempDir.path}/boot_secret.txt')
        .writeAsStringSync('db-password=super-secret-token');
    final publicDir = Directory('${tempDir.path}/public')..createSync();
    File('${publicDir.path}/index.html')
        .writeAsStringSync('<h1>Hello from Landlock-sandboxed Dart!</h1>\n');

    final scriptPath = Platform.script.toFilePath();
    final isDartSource = scriptPath != Platform.resolvedExecutable &&
        scriptPath.endsWith('.dart');
    final workerArgs = <String>[
      if (isDartSource) scriptPath,
      '--worker',
      tempDir.path,
    ];

    final result = await Process.run(Platform.resolvedExecutable, workerArgs);
    stdout.write(result.stdout);
    stderr.write(result.stderr);
    exitCode = result.exitCode;
  } finally {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  }
}

Future<void> _runSandboxedServerWorker(String tempRootPath) async {
  // Phase 1 (Boot): Read startup secret and EXPLICITLY close its descriptor
  // before sandboxing (Landlock evaluates permissions at open(2) time).
  final secretRaf = File('$tempRootPath/boot_secret.txt').openSync();
  final String bootSecret;
  try {
    final bytes = secretRaf.readSync(secretRaf.lengthSync());
    bootSecret = utf8.decode(bytes);
  } finally {
    secretRaf.closeSync();
  }
  stdout.writeln(
      'Loaded startup secret (${bootSecret.length} chars) and closed FD.');

  // Bind listening socket on numeric loopback (127.0.0.1) before dropping bind privileges.
  final publicDirPath = '$tempRootPath/public';
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest request) async {
    if (request.uri.path == '/index.html') {
      final html = await File('$publicDirPath/index.html').readAsString();
      request.response.statusCode = HttpStatus.ok;
      request.response.headers.contentType = ContentType.html;
      request.response.write(html);
    } else {
      request.response.statusCode = HttpStatus.notFound;
    }
    await request.response.close();
  });

  // Phase 2 (Drop Privileges): Restrict filesystem to read-only static assets,
  // forbid any new TCP listening ports, and isolate external IPC scopes.
  final policy = Landlock.abiV8()
    ..allowReadDirs(<String>[publicDirPath])
    ..denyBindTcp()
    ..isolateIpc();

  final outcome = policy.tryEnforce();
  switch (outcome) {
    case LandlockEnforced(:final snapshot):
      stdout
          .writeln('Enforced Landlock policy: ${jsonEncode(snapshot.toMap())}');

      // Verify startup secret can no longer be reopened.
      var secretBlocked = false;
      try {
        File('$tempRootPath/boot_secret.txt').readAsStringSync();
      } on PathAccessException catch (e) {
        secretBlocked = e.osError?.errorCode == 13;
      }
      if (!secretBlocked) {
        throw StateError('Expected EACCES when reopening boot_secret.txt.');
      }

      // Verify binding a second listening TCP socket is denied with EACCES.
      var bindBlocked = false;
      try {
        final extra = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        await extra.close();
      } on SocketException catch (e) {
        bindBlocked = e.osError?.errorCode == 13;
      }
      if (!bindBlocked) {
        throw StateError('Expected EACCES when binding a second TCP listener.');
      }
      stdout.writeln(
          'Verified secret file reopen and extra TCP bind fail with EACCES.');

    case LandlockPartiallyEnforced(
        :final snapshot,
        :final requestedAbiVersion,
        :final effectiveAbiVersion,
      ):
      stdout.writeln(
        'Partially enforced Landlock policy '
        '(v$requestedAbiVersion -> v$effectiveAbiVersion): '
        '${jsonEncode(snapshot.toMap())}',
      );

    case LandlockUnsupported(
        :final reason,
        :final message,
        :final detectedAbiVersion,
      ):
      stdout.writeln(
        'Running without Landlock (${reason.code}, '
        'detectedAbi=${detectedAbiVersion ?? "none"}): $message',
      );
  }

  // Phase 3 (Serve): Fetch static asset directly over numeric loopback (127.0.0.1).
  final client = HttpClient()..findProxy = null;
  try {
    final req = await client.getUrl(
      Uri.parse('http://127.0.0.1:${server.port}/index.html'),
    );
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    if (resp.statusCode != HttpStatus.ok || !body.contains('Landlock')) {
      throw StateError('Unexpected HTTP response: ${resp.statusCode} $body');
    }
    stdout
        .writeln('HTTP GET /index.html -> ${resp.statusCode}: ${body.trim()}');
  } finally {
    client.close(force: true);
    await server.close(force: true);
  }
}
