import 'package:meta/meta.dart';

/// Encapsulated Landlock filesystem access-right bitmask through ABI v8.
///
/// Wraps `<linux/landlock.h>` `LANDLOCK_ACCESS_FS_*` flags without implementing
/// [int], preventing callers from forging out-of-ABI bit positions.
extension type const FsAccess._(int _bits) {
  /// Empty filesystem access mask (`0`).
  static const FsAccess none = FsAccess._(0);

  /// Permission to execute a file via `execve(2)` (`1 << 0`, file-eligible).
  ///
  /// Does not govern POSIX directory path traversal.
  static const FsAccess execute = FsAccess._(1 << 0);

  /// Permission to open a file with write intent (`1 << 1`, file-eligible).
  static const FsAccess writeFile = FsAccess._(1 << 1);

  /// Permission to open a file with read intent (`1 << 2`, file-eligible).
  static const FsAccess readFile = FsAccess._(1 << 2);

  /// Permission to open a directory and list its entries (`1 << 3`, directory-only).
  static const FsAccess readDir = FsAccess._(1 << 3);

  /// Permission to remove subdirectories beneath a directory (`1 << 4`, directory-only).
  static const FsAccess removeDir = FsAccess._(1 << 4);

  /// Permission to unlink non-directory entries beneath a directory (`1 << 5`, directory-only).
  static const FsAccess removeFile = FsAccess._(1 << 5);

  /// Permission to create character device nodes (`1 << 6`, directory-only).
  static const FsAccess makeChar = FsAccess._(1 << 6);

  /// Permission to create subdirectories (`1 << 7`, directory-only).
  static const FsAccess makeDir = FsAccess._(1 << 7);

  /// Permission to create regular files (`1 << 8`, directory-only).
  static const FsAccess makeReg = FsAccess._(1 << 8);

  /// Permission to create pathname UNIX domain sockets via `bind(2)` (`1 << 9`, directory-only).
  static const FsAccess makeSock = FsAccess._(1 << 9);

  /// Permission to create named pipes / FIFOs (`1 << 10`, directory-only).
  static const FsAccess makeFifo = FsAccess._(1 << 10);

  /// Permission to create block device nodes (`1 << 11`, directory-only).
  static const FsAccess makeBlock = FsAccess._(1 << 11);

  /// Permission to create symbolic links (`1 << 12`, directory-only).
  static const FsAccess makeSym = FsAccess._(1 << 12);

  /// Permission to link or rename files across directories (`1 << 13`, ABI v2+, directory-only).
  static const FsAccess refer = FsAccess._(1 << 13);

  /// Permission to truncate regular files (`1 << 14`, ABI v3+, file-eligible).
  static const FsAccess truncate = FsAccess._(1 << 14);

  /// Permission to invoke `ioctl(2)` on character or block devices opened after sandboxing (`1 << 15`, ABI v5+, file-eligible).
  static const FsAccess ioctlDev = FsAccess._(1 << 15);

  /// Read-only preset for non-directory files ([readFile]).
  static const FsAccess readFileOnly = FsAccess._(0x0004);

  /// Read-write preset for non-directory files ([readFile], [writeFile], and [truncate]).
  static const FsAccess readWriteFile = FsAccess._(0x4006);

  /// Read-and-execute preset for non-directory files ([readFile] and [execute]).
  static const FsAccess executeFile = FsAccess._(0x0005);

  /// Read-only preset for directory hierarchies ([readFile] and [readDir]).
  static const FsAccess readDirOnly = FsAccess._(0x000c);

  /// Read-and-execute preset for directory hierarchies ([readFile], [readDir], and [execute]).
  static const FsAccess readExecuteDir = FsAccess._(0x000d);

  /// Narrow read-write preset for directory hierarchies.
  ///
  /// Includes [readFile], [writeFile], [truncate], [readDir], [removeDir],
  /// [removeFile], [makeDir], and [makeReg], while excluding [refer],
  /// [makeSym], [makeChar], [makeBlock], [makeSock], [makeFifo], [ioctlDev],
  /// and [execute].
  static const FsAccess readWriteDir = FsAccess._(0x41be);

  /// Exact mask of file-eligible rights accepted by the kernel on non-directory (`!S_IFDIR`) inodes.
  ///
  /// Includes [execute], [writeFile], [readFile], [truncate], and [ioctlDev].
  static const FsAccess nonDirectoryMaskAbiV8 = FsAccess._(0xc007);

  /// Full filesystem `handled_access_fs` mask through Landlock ABI v8 (bits `0..15`).
  static const FsAccess allAbiV8 = FsAccess._(0xffff);

  /// The raw integer bitmask encoded for Linux kernel UAPI structs.
  int get rawValue => _bits;

  /// Whether zero access bits are set.
  bool get isEmpty => _bits == 0;

  /// Whether at least one access bit is set.
  bool get isNotEmpty => _bits != 0;

  /// Returns the bitwise union of this mask and [other].
  FsAccess operator |(FsAccess other) => FsAccess._(_bits | other._bits);

  /// Returns the bitwise intersection of this mask and [other].
  FsAccess operator &(FsAccess other) => FsAccess._(_bits & other._bits);

  /// Returns a copy of this mask with every bit present in [mask] cleared.
  ///
  /// Uses bounded XOR against [allAbiV8] rather than unary `~` so behavior is
  /// identical across 64-bit native targets and 32-bit `dart2js` bitwise math.
  FsAccess without(FsAccess mask) => FsAccess._(_bits & (0xffff ^ mask._bits));

  /// Returns whether every bit in [other] is present in this mask.
  bool contains(FsAccess other) => (_bits & other._bits) == other._bits;

  /// Formats the set flags in ascending bit order for logs and diagnostics.
  String format() {
    if (_bits == 0) {
      return 'FsAccess.none';
    }
    const List<(int, String)> names = <(int, String)>[
      (1 << 0, 'execute'),
      (1 << 1, 'writeFile'),
      (1 << 2, 'readFile'),
      (1 << 3, 'readDir'),
      (1 << 4, 'removeDir'),
      (1 << 5, 'removeFile'),
      (1 << 6, 'makeChar'),
      (1 << 7, 'makeDir'),
      (1 << 8, 'makeReg'),
      (1 << 9, 'makeSock'),
      (1 << 10, 'makeFifo'),
      (1 << 11, 'makeBlock'),
      (1 << 12, 'makeSym'),
      (1 << 13, 'refer'),
      (1 << 14, 'truncate'),
      (1 << 15, 'ioctlDev'),
    ];
    final List<String> active = <String>[
      for (final (int bit, String label) in names)
        if ((_bits & bit) != 0) label,
    ];
    return 'FsAccess(${active.join(' | ')})';
  }
}

/// Encapsulated Landlock IPC scoping bitmask (Landlock ABI v6+ through v8).
///
/// Wraps `<linux/landlock.h>` `LANDLOCK_SCOPE_*` flags without implementing
/// [int], preventing out-of-ABI integer forgery.
extension type const IpcScope._(int _bits) {
  /// Empty IPC scope mask (`0`).
  static const IpcScope none = IpcScope._(0);

  /// Restricts connecting to abstract `AF_UNIX` sockets created outside the Landlock domain (`1 << 0`).
  static const IpcScope abstractUnixSocket = IpcScope._(1 << 0);

  /// Restricts sending POSIX signals to processes outside the Landlock domain (`1 << 1`).
  static const IpcScope signal = IpcScope._(1 << 1);

  /// Full IPC scoping mask through Landlock ABI v8 ([abstractUnixSocket] and [signal]).
  static const IpcScope allAbiV8 = IpcScope._(0x3);

  /// The raw integer bitmask encoded for Linux kernel UAPI structs.
  int get rawValue => _bits;

  /// Whether zero IPC scope bits are set.
  bool get isEmpty => _bits == 0;

  /// Whether at least one IPC scope bit is set.
  bool get isNotEmpty => _bits != 0;

  /// Returns the bitwise union of this scope mask and [other].
  IpcScope operator |(IpcScope other) => IpcScope._(_bits | other._bits);

  /// Returns the bitwise intersection of this scope mask and [other].
  IpcScope operator &(IpcScope other) => IpcScope._(_bits & other._bits);

  /// Returns a copy of this scope mask with every bit present in [mask] cleared.
  IpcScope without(IpcScope mask) => IpcScope._(_bits & (0x3 ^ mask._bits));

  /// Returns whether every bit in [other] is present in this scope mask.
  bool contains(IpcScope other) => (_bits & other._bits) == other._bits;

  /// Formats the active IPC scope flags in ascending bit order.
  String format() {
    if (_bits == 0) {
      return 'IpcScope.none';
    }
    final List<String> active = <String>[
      if ((_bits & 0x1) != 0) 'abstractUnixSocket',
      if ((_bits & 0x2) != 0) 'signal',
    ];
    return 'IpcScope(${active.join(' | ')})';
  }
}

/// Kernel `AUDIT_LANDLOCK_ACCESS` audit-logging configuration for `landlock_restrict_self`.
///
/// Maps high-level boolean switches onto the three Landlock ABI v7+ logging
/// flags (`LANDLOCK_RESTRICT_SELF_LOG_*`, bits `0..2`), leaving bit `3`
/// reserved for `LANDLOCK_RESTRICT_SELF_TSYNC`.
@immutable
final class AuditPolicy {
  /// Creates an audit logging policy for a Landlock domain.
  ///
  /// Warning: setting [logSameExec] to `false` suppresses kernel denial audit
  /// logs emitted by the current executable, and setting [logSubdomains] to
  /// `false` permanently mutes kernel audit logs for all future nested child
  /// Landlock domains created by the process.
  const AuditPolicy({
    this.logSameExec = true,
    this.logNewExec = false,
    this.logSubdomains = true,
  });

  /// Standard Linux kernel audit behavior (`0` raw `LOG_*` flags).
  ///
  /// Logs denials triggered by the current executable and nested subdomains,
  /// while muting denials after `execve(2)` into another executable.
  static const AuditPolicy kernelDefault = AuditPolicy();

  /// Whether denials triggered by the current executable are logged (`false` sets `LOG_SAME_EXEC_OFF`).
  final bool logSameExec;

  /// Whether denials triggered after `execve(2)` into new executables are logged (`true` sets `LOG_NEW_EXEC_ON`).
  final bool logNewExec;

  /// Whether denials triggered inside future nested Landlock domains are logged (`false` sets `LOG_SUBDOMAINS_OFF`).
  final bool logSubdomains;

  /// The raw `LANDLOCK_RESTRICT_SELF_LOG_*` bitmask (bits `0..2`).
  int get rawRestrictSelfFlags {
    var flags = 0;
    if (!logSameExec) {
      flags |= 1 << 0;
    }
    if (logNewExec) {
      flags |= 1 << 1;
    }
    if (!logSubdomains) {
      flags |= 1 << 2;
    }
    return flags;
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is AuditPolicy &&
          other.logSameExec == logSameExec &&
          other.logNewExec == logNewExec &&
          other.logSubdomains == logSubdomains);

  @override
  int get hashCode => Object.hash(logSameExec, logNewExec, logSubdomains);

  @override
  String toString() =>
      'AuditPolicy(logSameExec: $logSameExec, logNewExec: $logNewExec, '
      'logSubdomains: $logSubdomains, rawFlags: 0x${rawRestrictSelfFlags.toRadixString(16)})';
}
