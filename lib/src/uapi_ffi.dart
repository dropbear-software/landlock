import 'dart:ffi';

/// Kernel `struct landlock_ruleset_attr` through Landlock ABI v6..v8 (`24` bytes).
///
/// Always pass [landlockRulesetAttrSizeV6] (`24`) explicitly to
/// `landlock_create_ruleset` rather than `sizeOf<LandlockRulesetAttr>()` so
/// future struct growth cannot silently change older ABI calls.
final class LandlockRulesetAttr extends Struct {
  /// Bitmask of handled filesystem actions (`LANDLOCK_ACCESS_FS_*`).
  @Uint64()
  external int handledAccessFs;

  /// Bitmask of handled TCP network actions (`LANDLOCK_ACCESS_NET_*`, ABI v4+).
  @Uint64()
  external int handledAccessNet;

  /// Bitmask of isolated IPC scopes (`LANDLOCK_SCOPE_*`, ABI v6+).
  @Uint64()
  external int scoped;
}

/// Exact byte width of `struct landlock_ruleset_attr` for Landlock ABI v6..v8.
const int landlockRulesetAttrSizeV6 = 24;

/// Kernel `struct landlock_path_beneath_attr` (`12` bytes, `__attribute__((packed))`).
@Packed(1)
final class LandlockPathBeneathAttr extends Struct {
  /// Bitmask of allowed `LANDLOCK_ACCESS_FS_*` actions beneath [parentFd].
  @Uint64()
  external int allowedAccess;

  /// Open `O_PATH` file descriptor identifying the file or parent directory hierarchy.
  @Int32()
  external int parentFd;
}

/// Exact packed byte width of `struct landlock_path_beneath_attr`.
const int landlockPathBeneathAttrSize = 12;

/// Kernel `struct landlock_net_port_attr` (`16` bytes, unpacked).
final class LandlockNetPortAttr extends Struct {
  /// Bitmask of allowed `LANDLOCK_ACCESS_NET_*` actions for [port].
  @Uint64()
  external int allowedAccess;

  /// TCP port number in **host endianness** stored as `__u64` (`0` = ephemeral bind).
  @Uint64()
  external int port;
}

/// Exact byte width of `struct landlock_net_port_attr`.
const int landlockNetPortAttrSize = 16;

/// Kernel `struct open_how` for `SYS_openat2` (`24` bytes, `<linux/openat2.h>`).
final class OpenHow extends Struct {
  /// File creation and status flags (`O_PATH | O_CLOEXEC`).
  @Uint64()
  external int flags;

  /// File creation mode (`0` when opening with `O_PATH`).
  @Uint64()
  external int mode;

  /// Path resolution constraint flags (such as [resolveNoSymlinks]).
  @Uint64()
  external int resolve;
}

/// Exact byte width of `struct open_how`.
const int openHowStructSize = 24;

/// `RESOLVE_NO_SYMLINKS` flag for `struct open_how.resolve` (`<linux/openat2.h>`).
const int resolveNoSymlinks = 0x04;

/// Unified asm-generic `SYS_openat2` syscall number on `x86_64` and `arm64`.
const int sysOpenat2 = 437;

/// Unified asm-generic `SYS_landlock_create_ruleset` syscall number on `x86_64` and `arm64`.
const int sysLandlockCreateRuleset = 444;

/// Unified asm-generic `SYS_landlock_add_rule` syscall number on `x86_64` and `arm64`.
const int sysLandlockAddRule = 445;

/// Unified asm-generic `SYS_landlock_restrict_self` syscall number on `x86_64` and `arm64`.
const int sysLandlockRestrictSelf = 446;

/// `LANDLOCK_CREATE_RULESET_VERSION` flag (`1 << 0`).
const int landlockCreateRulesetVersion = 1 << 0;

/// `LANDLOCK_CREATE_RULESET_ERRATA` flag (`1 << 1`, ABI v7+).
const int landlockCreateRulesetErrata = 1 << 1;

/// `LANDLOCK_RULE_PATH_BENEATH` rule type (`1`).
const int landlockRulePathBeneath = 1;

/// `LANDLOCK_RULE_NET_PORT` rule type (`2`, ABI v4+).
const int landlockRuleNetPort = 2;

/// `LANDLOCK_ACCESS_NET_BIND_TCP` bit (`1 << 0`).
const int landlockAccessNetBindTcp = 1 << 0;

/// `LANDLOCK_ACCESS_NET_CONNECT_TCP` bit (`1 << 1`).
const int landlockAccessNetConnectTcp = 1 << 1;

/// `LANDLOCK_RESTRICT_SELF_TSYNC` bit (`1 << 3`, ABI v8+ / Linux 7.0+).
const int landlockRestrictSelfTsync = 1 << 3;

/// `PR_SET_NO_NEW_PRIVS` `prctl(2)` option (`38`).
const int prSetNoNewPrivs = 38;

/// `PR_GET_NO_NEW_PRIVS` `prctl(2)` option (`39`).
const int prGetNoNewPrivs = 39;

/// `AT_FDCWD` directory descriptor constant (`-100`).
const int atFdcwd = -100;

/// `AT_EMPTY_PATH` flag for `SYS_statx` (`0x1000`).
const int atEmptyPath = 0x1000;

/// `AT_STATX_DONT_SYNC` flag for `SYS_statx` (`0x4000`).
const int atStatxDontSync = 0x4000;

/// `O_PATH` open flag on `x86_64` and `arm64` Linux (`0x200000`).
const int oPath = 0x200000;

/// `O_CLOEXEC` open flag on `x86_64` and `arm64` Linux (`0x80000`).
const int oCloexec = 0x80000;

/// `STATX_TYPE` mask bit (`0x0001`).
const int statxType = 0x0001;

/// `STATX_INO` mask bit (`0x0100`).
const int statxIno = 0x0100;

/// `S_IFMT` file-type bitmask in `stx_mode` (`0xf000`).
const int sIfmt = 0xf000;

/// `S_IFDIR` directory bit pattern in `stx_mode` (`0x4000`).
const int sIfdir = 0x4000;

/// Byte offset of `__u32 stx_mask` inside `struct statx` (`0`).
const int stxMaskOffset = 0;

/// Byte offset of `__u16 stx_mode` inside `struct statx` (`28`, followed by 2 bytes padding).
const int stxModeOffset = 28;

/// Byte offset of `__u64 stx_ino` inside `struct statx` (`32`).
const int stxInoOffset = 32;

/// Byte offset of `__u32 stx_dev_major` inside `struct statx` (`136`).
const int stxDevMajorOffset = 136;

/// Byte offset of `__u32 stx_dev_minor` inside `struct statx` (`140`).
const int stxDevMinorOffset = 140;

/// Total byte size of `struct statx` (`256` bytes).
const int statxStructSize = 256;

/// Architecture-dependent syscall numbers for 64-bit Linux targets.
typedef ArchSyscallConfig = ({int sysStatx, int sysPrctl});

/// Resolves architecture-specific syscall numbers for supported 64-bit Linux ABIs.
///
/// Returns `null` for non-Linux targets and unsupported Linux architectures.
ArchSyscallConfig? resolveLinux64ArchConfig(Abi abi) => switch (abi) {
      Abi.linuxX64 => (sysStatx: 332, sysPrctl: 157),
      Abi.linuxArm64 => (sysStatx: 291, sysPrctl: 167),
      _ => null,
    };

/// Returns whether [abi] is a Linux CPU architecture outside v1's 64-bit `x86_64`/`arm64` support.
bool isUnsupportedLinuxAbi(Abi abi) =>
    abi == Abi.linuxArm ||
    abi == Abi.linuxIA32 ||
    abi == Abi.linuxRiscv32 ||
    abi == Abi.linuxRiscv64;
