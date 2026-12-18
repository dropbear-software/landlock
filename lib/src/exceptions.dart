import 'bitmasks.dart';
import 'constants.dart';
import 'outcomes.dart';

String? _lookupLinuxErrnoName(int? errno) => switch (errno) {
      1 => 'EPERM',
      2 => 'ENOENT',
      4 => 'EINTR',
      7 => 'E2BIG',
      9 => 'EBADF',
      12 => 'ENOMEM',
      13 => 'EACCES',
      14 => 'EFAULT',
      18 => 'EXDEV',
      20 => 'ENOTDIR',
      21 => 'EISDIR',
      22 => 'EINVAL',
      23 => 'ENFILE',
      24 => 'EMFILE',
      36 => 'ENAMETOOLONG',
      38 => 'ENOSYS',
      40 => 'ELOOP',
      42 => 'ENOMSG',
      77 => 'EBADFD',
      95 => 'EOPNOTSUPP',
      97 => 'EAFNOSUPPORT',
      _ => null,
    };

String _appendSyscallHint(String message, int? errno) {
  if (errno == 7) {
    return '$message (Hint: Linux limits stacked Landlock domains to 16 layers '
        '[LANDLOCK_MAX_NUM_LAYERS] per process, or rejects oversized ruleset attributes.)';
  }
  if (errno == 1 || errno == 13) {
    return '$message (Hint: Check whether an outer container seccomp profile '
        'or runtime security policy blocks Landlock or prctl syscalls.)';
  }
  return message;
}

/// Base exception thrown when Landlock validation or strict enforcement fails.
///
/// Intentionally declared `abstract base` rather than `sealed` so future minor
/// `v1.x` releases can add specialized subclasses without breaking SemVer.
abstract base class LandlockException implements Exception {
  /// Creates a Landlock failure record for [step].
  LandlockException({
    required this.step,
    required this.message,
    this.errno,
    String? errnoName,
    this.noNewPrivsMutated = false,
  }) : errnoName = errnoName ?? _lookupLinuxErrnoName(errno);

  /// The execution pipeline stage that failed.
  final LandlockStep step;

  /// Human-readable description of the failure.
  final String message;

  /// Positive Linux `errno` integer captured from thread-local `errno`, if applicable.
  final int? errno;

  /// Symbolic Linux `errno` name (such as `'ENOENT'` or `'EACCES'`), when recognized.
  final String? errnoName;

  /// Whether `prctl(PR_SET_NO_NEW_PRIVS, 1)` mutated the calling OS worker thread from `0` to `1` before the failure.
  ///
  /// When `true`, the calling thread has `no_new_privs` set while sibling VM
  /// threads may not; production servers should terminate rather than continue
  /// with asymmetric thread privilege state.
  final bool noNewPrivsMutated;

  String _formatDetails({String? extra}) {
    final List<String> parts = <String>['step=${step.name}'];
    if (extra != null) {
      parts.add(extra);
    }
    if (errno != null) {
      parts.add(
        errnoName != null ? 'errno=$errno ($errnoName)' : 'errno=$errno',
      );
    }
    if (noNewPrivsMutated) {
      parts.add('noNewPrivsMutated=true');
    }
    return parts.join(', ');
  }

  @override
  String toString() => '$runtimeType(${_formatDetails()}): $message';
}

/// Thrown by strict `enforce()` when the current host cannot enforce Landlock ABI v8+ (`TSYNC`).
final class LandlockUnsupportedException extends LandlockException {
  /// Creates an unsupported-platform exception wrapping [unsupported].
  LandlockUnsupportedException({
    required this.unsupported,
    super.step = LandlockStep.probeVersion,
    super.noNewPrivsMutated = false,
  }) : super(
          message: unsupported.message,
          errno: unsupported.rawErrno,
        );

  /// Structured diagnostic details describing why Landlock is unsupported.
  final LandlockUnsupported unsupported;

  /// The categorized reason code explaining why enforcement is unavailable.
  LandlockUnsupportedReason get reason => unsupported.reason;

  /// Detected kernel Landlock ABI version (`1..7`), when Landlock is present but older than ABI v8.
  int? get detectedAbiVersion => unsupported.detectedAbiVersion;

  @override
  String toString() {
    final extra = detectedAbiVersion != null
        ? 'reason=${reason.code}, detectedAbi=$detectedAbiVersion'
        : 'reason=${reason.code}';
    return 'LandlockUnsupportedException(${_formatDetails(extra: extra)}): $message';
  }
}

/// Thrown when opening, `statx`-validating, or registering a filesystem path rule fails.
final class LandlockPathException extends LandlockException {
  /// Creates a filesystem path rule exception for [path].
  LandlockPathException({
    required this.path,
    required this.requestedAccess,
    required super.step,
    required super.message,
    super.errno,
    super.errnoName,
    super.noNewPrivsMutated = false,
  });

  /// The input filesystem path that failed validation or rule registration.
  final String path;

  /// The filesystem access rights requested for [path].
  final FsAccess requestedAccess;

  @override
  String toString() =>
      'LandlockPathException(${_formatDetails(extra: 'path="$path", access=${requestedAccess.format()}')}): $message';
}

/// Thrown when registering a `LANDLOCK_RULE_NET_PORT` TCP port rule fails.
final class LandlockNetException extends LandlockException {
  /// Creates a network TCP port rule exception for [port].
  LandlockNetException({
    required this.port,
    required this.isBind,
    required super.step,
    required super.message,
    super.errno,
    super.errnoName,
    super.noNewPrivsMutated = false,
  });

  /// The TCP port number (`0..65535`) whose rule registration failed.
  final int port;

  /// Whether the failing rule governed inbound `BIND_TCP` (`true`) or outbound `CONNECT_TCP` (`false`).
  final bool isBind;

  @override
  String toString() {
    final direction = isBind ? 'BIND_TCP' : 'CONNECT_TCP';
    return 'LandlockNetException(${_formatDetails(extra: 'port=$port, direction=$direction')}): $message';
  }
}

/// Thrown when a Landlock or `prctl` control system call fails with a resource, limit, or kernel error.
final class LandlockSyscallException extends LandlockException {
  /// Creates a system call failure exception with automatic `E2BIG` and `seccomp` hints.
  LandlockSyscallException({
    required super.step,
    required String message,
    super.errno,
    super.errnoName,
    super.noNewPrivsMutated = false,
  }) : super(
          message: _appendSyscallHint(message, errno),
        );
}
