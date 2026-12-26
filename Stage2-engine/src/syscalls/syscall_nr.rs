
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    ArmEabi,
    ArmebEabi,
    Mips32Be,
    Mips32El,
    I386,
    X86_64,
    Ppc32,
    Aarch64,
}

impl Arch {
    pub fn from_manifest(arch: &str, endianness: &str) -> Option<Arch> {
        match (arch, endianness) {
            ("armeb", _) | ("arm", "big") => Some(Arch::ArmebEabi),
            ("arm", _) => Some(Arch::ArmEabi),
            ("mips", "big") => Some(Arch::Mips32Be),
            ("mips", "little") | ("mipsel", _) => Some(Arch::Mips32El),
            ("i386", _) | ("x86", _) => Some(Arch::I386),
            ("x86_64", _) | ("amd64", _) => Some(Arch::X86_64),
            ("powerpc", _) | ("ppc", _) => Some(Arch::Ppc32),
            ("aarch64", _) | ("arm64", _) => Some(Arch::Aarch64),
            _ => None,
        }
    }

    #[inline]
    pub fn is_little_endian(self) -> bool {
        !matches!(self, Arch::ArmebEabi | Arch::Mips32Be | Arch::Ppc32)
    }

    #[inline]
    pub fn is_64bit(self) -> bool {
        matches!(self, Arch::X86_64 | Arch::Aarch64)
    }
}

#[inline]
pub const fn compiled_arch() -> Arch {
    #[cfg(feature = "armeb")]
    { Arch::ArmebEabi }
    #[cfg(all(feature = "arm", not(feature = "armeb")))]
    { Arch::ArmEabi }
    #[cfg(feature = "mips")]
    { Arch::Mips32Be }
    #[cfg(feature = "mipsel")]
    { Arch::Mips32El }
    #[cfg(feature = "i386")]
    { Arch::I386 }
    #[cfg(feature = "ppc")]
    { Arch::Ppc32 }
    #[cfg(feature = "x86_64")]
    { Arch::X86_64 }
    #[cfg(feature = "aarch64")]
    { Arch::Aarch64 }
    #[cfg(not(any(
        feature = "arm",
        feature = "armeb",
        feature = "mips",
        feature = "mipsel",
        feature = "i386",
        feature = "ppc",
        feature = "x86_64",
        feature = "aarch64"
    )))]
    { Arch::ArmEabi }
}

pub const fn arch_token(arch: Arch) -> &'static str {
    match arch {
        Arch::ArmEabi => "arm",
        Arch::ArmebEabi => "armeb",
        Arch::Mips32Be => "mips",
        Arch::Mips32El => "mipsel",
        Arch::I386 => "i386",
        Arch::Ppc32 => "ppc",
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

pub const NA: i32 = -1;

#[derive(Clone, Copy, Debug)]
pub struct SyscallAbi {
    pub arch: Arch,
    pub exit: i32,
    pub exit_group: i32,
    pub fork: i32,
    pub vfork: i32,
    pub clone: i32,
    pub setsid: i32,
    pub getpgrp: i32,
    pub getpgid: i32,
    pub setpgid: i32,
    pub chroot: i32,
    pub chdir: i32,
    pub setuid: i32,
    pub setuid32: i32,
    pub setgid: i32,
    pub setgid32: i32,
    pub setgroups: i32,
    pub setgroups32: i32,
    pub brk: i32,
    pub mmap2: i32,
    pub munmap: i32,
    pub open: i32,
    pub openat: i32,
    pub mkdir: i32,
    pub mkdirat: i32,
    pub unlink: i32,
    pub unlinkat: i32,
    pub truncate: i32,
    pub truncate64: i32,
    pub readlink: i32,
    pub readlinkat: i32,
    pub access: i32,
    pub faccessat: i32,
    pub stat: i32,
    pub stat64: i32,
    pub lstat: i32,
    pub lstat64: i32,
    pub fstatat64: i32,
    pub read: i32,
    pub write: i32,
    pub close: i32,
    pub ioctl: i32,
    pub fcntl: i32,
    pub fcntl64: i32,
    pub socketcall: i32,
    pub socket: i32,
    pub bind: i32,
    pub connect: i32,
    pub listen: i32,
    pub accept: i32,
    pub accept4: i32,
    pub getsockname: i32,
    pub getpeername: i32,
    pub send: i32,
    pub sendto: i32,
    pub recv: i32,
    pub recvfrom: i32,
    pub sendmsg: i32,
    pub recvmsg: i32,
    pub shutdown: i32,
    pub setsockopt: i32,
    pub getsockopt: i32,
    pub select: i32,
    pub poll: i32,
    pub epoll_wait: i32,
    pub getrlimit: i32,
    pub ugetrlimit: i32,
    pub getuid: i32,
    pub getuid32: i32,
    pub geteuid: i32,
    pub geteuid32: i32,
    pub getgid: i32,
    pub getgid32: i32,
    pub getegid: i32,
    pub getegid32: i32,
    pub dup2: i32,
    pub fstat: i32,
    pub fstat64: i32,
    pub signal: i32,
    pub sigaction: i32,
    pub rt_sigaction: i32,
    pub sigprocmask: i32,
    pub rt_sigprocmask: i32,
    pub alarm: i32,
    pub setitimer: i32,
    pub getitimer: i32,
    pub timer_create: i32,
    pub timer_settime: i32,
    pub time: i32,
    pub gettimeofday: i32,
    pub clock_gettime: i32,
    pub times: i32,
}

impl SyscallAbi {
    pub const fn for_arch(arch: Arch) -> SyscallAbi {
        match arch {
            Arch::ArmEabi | Arch::ArmebEabi => SyscallAbi {
                arch,
                exit: 1, exit_group: 248,
                fork: 2, vfork: 190, clone: 120,
                setsid: 66, getpgrp: 65, getpgid: 132, setpgid: 57, chroot: 61, chdir: 12,
                setuid: 23, setuid32: 213,
                setgid: 46, setgid32: 214,
                setgroups: 81, setgroups32: 206,
                brk: 45, mmap2: 192, munmap: 91,
                open: 5, openat: 322,
                mkdir: 39, mkdirat: 323,
                unlink: 10, unlinkat: 328,
                truncate: 92, truncate64: 193,
                readlink: 85, readlinkat: 332,
                access: 33, faccessat: 334,
                stat: 106, stat64: 195, lstat: 107, lstat64: 196, fstatat64: 327,
                read: 3, write: 4, close: 6, ioctl: 54,
                fcntl: 55, fcntl64: 221,
                socketcall: NA,
                socket: 281, bind: 282, connect: 283, listen: 284,
                accept: 285, getsockname: 286, getpeername: 287,
                send: 289, sendto: 290, recv: 291, recvfrom: 292,
                sendmsg: 296, recvmsg: 297,
                shutdown: 293, setsockopt: 294, getsockopt: 295, accept4: 366,
                select: 142, poll: 168, epoll_wait: 252,
                getuid: 24, getuid32: 199, geteuid: 49, geteuid32: 201, getgid: 47, getgid32: 200, getegid: 50, getegid32: 202, dup2: 63, fstat: 108, fstat64: 197,
                getrlimit: 76, ugetrlimit: 191,
                signal: NA, sigaction: 67, rt_sigaction: 174, sigprocmask: 126, rt_sigprocmask: 175,
                alarm: NA, setitimer: 104, getitimer: 105, timer_create: 257, timer_settime: 258,
                time: 13, gettimeofday: 78, clock_gettime: 263, times: 43,
            },
            Arch::Mips32Be | Arch::Mips32El => SyscallAbi {
                arch,
                exit: 4001, exit_group: 4246,
                fork: 4002, vfork: NA, clone: 4120,
                setsid: 4066, getpgrp: 4065, getpgid: 4132, setpgid: 4057, chroot: 4061, chdir: 4012,
                setuid: 4023, setuid32: NA,
                setgid: 4046, setgid32: NA,
                setgroups: 4081, setgroups32: NA,
                brk: 4045, mmap2: 4210, munmap: 4091,
                open: 4005, openat: 4288,
                mkdir: 4039, mkdirat: 4289,
                unlink: 4010, unlinkat: 4294,
                truncate: 4092, truncate64: 4211,
                readlink: 4085, readlinkat: 4298,
                access: 4033, faccessat: 4300,
                stat: 4106, stat64: 4213, lstat: 4107, lstat64: 4214, fstatat64: 4293,
                read: 4003, write: 4004, close: 4006, ioctl: 4054,
                fcntl: 4055, fcntl64: 4220,
                socketcall: NA,
                accept: 4168, bind: 4169, connect: 4170, getpeername: 4171,
                getsockname: 4172, getsockopt: 4173, listen: 4174,
                recv: 4175, recvfrom: 4176, send: 4178, sendto: 4180,
                recvmsg: 4177, sendmsg: 4179,
                setsockopt: 4181, shutdown: 4182, socket: 4183, accept4: 4334,
                select: 4142, poll: 4188, epoll_wait: 4250,
                getuid: 4024, getuid32: NA, geteuid: 4049, geteuid32: NA, getgid: 4047, getgid32: NA, getegid: 4050, getegid32: NA, dup2: 4063, fstat: 4108, fstat64: 4215,
                getrlimit: 4076, ugetrlimit: NA,
                signal: NA, sigaction: 4067, rt_sigaction: 4194, sigprocmask: 4126, rt_sigprocmask: 4195,
                alarm: 4027, setitimer: 4104, getitimer: 4105, timer_create: 4257, timer_settime: 4258,
                time: 4013, gettimeofday: 4078, clock_gettime: 4263, times: 4043,
            },
            Arch::I386 => SyscallAbi {
                arch,
                exit: 1, exit_group: 252,
                fork: 2, vfork: 190, clone: 120,
                setsid: 66, getpgrp: 65, getpgid: 132, setpgid: 57, chroot: 61, chdir: 12,
                setuid: 23, setuid32: 213,
                setgid: 46, setgid32: 214,
                setgroups: 81, setgroups32: 206,
                brk: 45, mmap2: 192, munmap: 91,
                open: 5, openat: 295,
                mkdir: 39, mkdirat: 296,
                unlink: 10, unlinkat: 301,
                truncate: 92, truncate64: 193,
                readlink: 85, readlinkat: 305,
                access: 33, faccessat: 307,
                stat: 106, stat64: 195, lstat: 107, lstat64: 196, fstatat64: 300,
                read: 3, write: 4, close: 6, ioctl: 54,
                fcntl: 55, fcntl64: 221,
                socketcall: 102,
                socket: 359, bind: 361, connect: 362, listen: 363,
                accept: NA, accept4: 364, getsockopt: 365, setsockopt: 366,
                getsockname: 367, getpeername: 368, send: NA, sendto: 369,
                recv: NA, recvfrom: 371, shutdown: 373,
                sendmsg: NA, recvmsg: NA,
                select: 142, poll: 168, epoll_wait: 256,
                getuid: 24, getuid32: 199, geteuid: 49, geteuid32: 201, getgid: 47, getgid32: 200, getegid: 50, getegid32: 202, dup2: 63, fstat: 108, fstat64: 197,
                getrlimit: 76, ugetrlimit: 191,
                signal: 48, sigaction: 67, rt_sigaction: 174, sigprocmask: 126, rt_sigprocmask: 175,
                alarm: 27, setitimer: 104, getitimer: 105, timer_create: 259, timer_settime: 260,
                time: 13, gettimeofday: 78, clock_gettime: 265, times: 43,
            },
            Arch::Ppc32 => SyscallAbi {
                arch,
                exit: 1, exit_group: 234,
                fork: 2, vfork: 189, clone: 120,
                setsid: 66, getpgrp: 65, getpgid: 132, setpgid: 57, chroot: 61, chdir: 12,
                setuid: 23, setuid32: NA,
                setgid: 46, setgid32: NA,
                setgroups: 81, setgroups32: NA,
                brk: 45, mmap2: 192, munmap: 91,
                open: 5, openat: 286,
                mkdir: 39, mkdirat: 287,
                unlink: 10, unlinkat: 292,
                truncate: 92, truncate64: 193,
                readlink: 85, readlinkat: 296,
                access: 33, faccessat: 298,
                stat: 106, stat64: 195, lstat: 107, lstat64: 196, fstatat64: 291,
                read: 3, write: 4, close: 6, ioctl: 54,
                fcntl: 55, fcntl64: 204,
                socketcall: 102,
                socket: 326, bind: 327, connect: 328, listen: 329,
                accept: 330, getsockname: 331, getpeername: 332,
                send: 334, sendto: 335, recv: 336, recvfrom: 337,
                sendmsg: 341, recvmsg: 342,
                shutdown: 338, setsockopt: 339, getsockopt: 340, accept4: 344,
                select: 142, poll: 167, epoll_wait: 237,
                getuid: 24, getuid32: NA, geteuid: 49, geteuid32: NA, getgid: 47, getgid32: NA, getegid: 50, getegid32: NA, dup2: 63, fstat: 108, fstat64: 197,
                getrlimit: 76, ugetrlimit: 190,
                signal: 48, sigaction: 67, rt_sigaction: 173, sigprocmask: 126, rt_sigprocmask: 174,
                alarm: 27, setitimer: 104, getitimer: 105, timer_create: 240, timer_settime: 241,
                time: 13, gettimeofday: 78, clock_gettime: 246, times: 43,
            },
            Arch::X86_64 => SyscallAbi {
                arch,
                exit: 60, exit_group: 231,
                fork: 57, vfork: 58, clone: 56,
                setsid: 112, getpgrp: 111, getpgid: 121, setpgid: 109, chroot: 161, chdir: 80,
                setuid: 105, setuid32: NA,
                setgid: 106, setgid32: NA,
                setgroups: 116, setgroups32: NA,
                brk: 12, mmap2: 9, munmap: 11,
                open: 2, openat: 257,
                mkdir: 83, mkdirat: 258,
                unlink: 87, unlinkat: 263,
                truncate: 76, truncate64: NA,
                readlink: 89, readlinkat: 267,
                access: 21, faccessat: 269,
                stat: 4, stat64: NA, lstat: 6, lstat64: NA, fstatat64: 262,
                read: 0, write: 1, close: 3, ioctl: 16,
                fcntl: 72, fcntl64: NA,
                socketcall: NA,
                socket: 41, connect: 42, accept: 43, sendto: 44, recvfrom: 45,
                shutdown: 48, bind: 49, listen: 50, getsockname: 51,
                getpeername: 52, setsockopt: 54, getsockopt: 55,
                sendmsg: 46, recvmsg: 47,
                send: NA, recv: NA, accept4: 288,
                select: 23, poll: 7, epoll_wait: 232,
                getuid: 102, getuid32: NA, geteuid: 107, geteuid32: NA, getgid: 104, getgid32: NA, getegid: 108, getegid32: NA, dup2: 33, fstat: 5, fstat64: NA,
                getrlimit: 97, ugetrlimit: NA,
                signal: NA, sigaction: NA, rt_sigaction: 13, sigprocmask: NA, rt_sigprocmask: 14,
                alarm: 37, setitimer: 38, getitimer: 36, timer_create: 222, timer_settime: 223,
                time: 201, gettimeofday: 96, clock_gettime: 228, times: 100,
            },
            Arch::Aarch64 => SyscallAbi {
                arch,
                exit: 93, exit_group: 94,
                fork: NA, vfork: NA, clone: 220,
                setsid: 157, getpgrp: NA, getpgid: 155, setpgid: 154, chroot: 51, chdir: 49,
                setuid: 146, setuid32: NA,
                setgid: 144, setgid32: NA,
                setgroups: 159, setgroups32: NA,
                brk: 214, mmap2: 222, munmap: 215,
                open: NA, openat: 56,
                mkdir: NA, mkdirat: 34,
                unlink: NA, unlinkat: 35,
                truncate: 45, truncate64: NA,
                readlink: NA, readlinkat: 78,
                access: NA, faccessat: 48,
                stat: NA, stat64: NA, lstat: NA, lstat64: NA, fstatat64: 79,
                read: 63, write: 64, close: 57, ioctl: 29,
                fcntl: 25, fcntl64: NA,
                socketcall: NA,
                socket: 198, bind: 200, connect: 203, listen: 201,
                accept: 202, getsockname: 204, getpeername: 205,
                send: NA, sendto: 206, recv: NA, recvfrom: 207,
                sendmsg: 211, recvmsg: 212,
                shutdown: 210, setsockopt: 208, getsockopt: 209, accept4: 242,
                select: NA, poll: NA, epoll_wait: NA,
                getuid: 174, getuid32: NA, geteuid: 175, geteuid32: NA, getgid: 176, getgid32: NA, getegid: 177, getegid32: NA, dup2: NA, fstat: 80, fstat64: NA,
                getrlimit: NA, ugetrlimit: NA,
                signal: NA, sigaction: NA, rt_sigaction: 134, sigprocmask: NA, rt_sigprocmask: 135,
                alarm: NA, setitimer: 103, getitimer: 102, timer_create: 107, timer_settime: 110,
                time: NA, gettimeofday: 169, clock_gettime: 113, times: 153,
            },
        }
    }
}

#[allow(dead_code)]
pub mod socketcall_op {
    pub const SOCKET: u32 = 1;
    pub const BIND: u32 = 2;
    pub const CONNECT: u32 = 3;
    pub const LISTEN: u32 = 4;
    pub const ACCEPT: u32 = 5;
    pub const GETSOCKNAME: u32 = 6;
    pub const GETPEERNAME: u32 = 7;
    pub const SOCKETPAIR: u32 = 8;
    pub const SEND: u32 = 9;
    pub const RECV: u32 = 10;
    pub const SENDTO: u32 = 11;
    pub const RECVFROM: u32 = 12;
    pub const SHUTDOWN: u32 = 13;
    pub const SETSOCKOPT: u32 = 14;
    pub const GETSOCKOPT: u32 = 15;
    pub const SENDMSG: u32 = 16;
    pub const RECVMSG: u32 = 17;
    pub const ACCEPT4: u32 = 18;
}

#[allow(dead_code)]
pub mod nr {
    use super::{compiled_arch, SyscallAbi};
    const ABI: SyscallAbi = SyscallAbi::for_arch(compiled_arch());

    pub const EXIT: i32 = ABI.exit;
    pub const EXIT_GROUP: i32 = ABI.exit_group;
    pub const FORK: i32 = ABI.fork;
    pub const VFORK: i32 = ABI.vfork;
    pub const CLONE: i32 = ABI.clone;
    pub const SETSID: i32 = ABI.setsid;
    pub const SETPGID: i32 = ABI.setpgid;
    pub const CHROOT: i32 = ABI.chroot;
    pub const CHDIR: i32 = ABI.chdir;
    pub const SETUID: i32 = ABI.setuid;
    pub const SETUID32: i32 = ABI.setuid32;
    pub const SETGID: i32 = ABI.setgid;
    pub const SETGID32: i32 = ABI.setgid32;
    pub const SETGROUPS: i32 = ABI.setgroups;
    pub const SETGROUPS32: i32 = ABI.setgroups32;
    pub const BRK: i32 = ABI.brk;
    pub const MMAP2: i32 = ABI.mmap2;
    pub const MUNMAP: i32 = ABI.munmap;
    pub const OPEN: i32 = ABI.open;
    pub const OPENAT: i32 = ABI.openat;
    pub const MKDIR: i32 = ABI.mkdir;
    pub const MKDIRAT: i32 = ABI.mkdirat;
    pub const UNLINK: i32 = ABI.unlink;
    pub const UNLINKAT: i32 = ABI.unlinkat;
    pub const TRUNCATE: i32 = ABI.truncate;
    pub const TRUNCATE64: i32 = ABI.truncate64;
    pub const READLINK: i32 = ABI.readlink;
    pub const READLINKAT: i32 = ABI.readlinkat;
    pub const ACCESS: i32 = ABI.access;
    pub const FACCESSAT: i32 = ABI.faccessat;
    pub const STAT: i32 = ABI.stat;
    pub const STAT64: i32 = ABI.stat64;
    pub const LSTAT: i32 = ABI.lstat;
    pub const LSTAT64: i32 = ABI.lstat64;
    pub const FSTATAT64: i32 = ABI.fstatat64;
    pub const READ: i32 = ABI.read;
    pub const WRITE: i32 = ABI.write;
    pub const CLOSE: i32 = ABI.close;
    pub const IOCTL: i32 = ABI.ioctl;
    pub const FCNTL: i32 = ABI.fcntl;
    pub const FCNTL64: i32 = ABI.fcntl64;
    pub const SOCKETCALL: i32 = ABI.socketcall;
    pub const SOCKET: i32 = ABI.socket;
    pub const BIND: i32 = ABI.bind;
    pub const CONNECT: i32 = ABI.connect;
    pub const LISTEN: i32 = ABI.listen;
    pub const ACCEPT: i32 = ABI.accept;
    pub const ACCEPT4: i32 = ABI.accept4;
    pub const GETSOCKNAME: i32 = ABI.getsockname;
    pub const GETPEERNAME: i32 = ABI.getpeername;
    pub const SEND: i32 = ABI.send;
    pub const SENDTO: i32 = ABI.sendto;
    pub const RECV: i32 = ABI.recv;
    pub const RECVFROM: i32 = ABI.recvfrom;
    pub const SENDMSG: i32 = ABI.sendmsg;
    pub const RECVMSG: i32 = ABI.recvmsg;
    pub const SHUTDOWN: i32 = ABI.shutdown;
    pub const SETSOCKOPT: i32 = ABI.setsockopt;
    pub const GETSOCKOPT: i32 = ABI.getsockopt;
    pub const SELECT: i32 = ABI.select;
    pub const POLL: i32 = ABI.poll;
    pub const EPOLL_WAIT: i32 = ABI.epoll_wait;
    pub const GETRLIMIT: i32 = ABI.getrlimit;
    pub const UGETRLIMIT: i32 = ABI.ugetrlimit;
    pub const SIGNAL: i32 = ABI.signal;
    pub const SIGACTION: i32 = ABI.sigaction;
    pub const RT_SIGACTION: i32 = ABI.rt_sigaction;
    pub const SIGPROCMASK: i32 = ABI.sigprocmask;
    pub const RT_SIGPROCMASK: i32 = ABI.rt_sigprocmask;
}

#[cfg(test)]
mod arch_token_tests {
    use super::*;

    const ALL: [Arch; 8] = [
        Arch::ArmEabi,
        Arch::ArmebEabi,
        Arch::Mips32Be,
        Arch::Mips32El,
        Arch::I386,
        Arch::Ppc32,
        Arch::X86_64,
        Arch::Aarch64,
    ];

    #[test]
    fn arch_token_is_total_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for a in ALL {
            let t = arch_token(a);
            assert!(!t.is_empty(), "empty token for {a:?}");
            assert!(seen.insert(t), "duplicate token {t} for {a:?}");
        }
        assert_eq!(seen.len(), ALL.len());
    }

    #[test]
    fn from_manifest_roundtrips_through_token() {
        let pairs = [
            ("arm", "little", Arch::ArmEabi),
            ("arm", "big", Arch::ArmebEabi),
            ("armeb", "little", Arch::ArmebEabi),
            ("mips", "big", Arch::Mips32Be),
            ("mips", "little", Arch::Mips32El),
            ("mipsel", "little", Arch::Mips32El),
            ("i386", "little", Arch::I386),
            ("x86", "little", Arch::I386),
            ("x86_64", "little", Arch::X86_64),
            ("amd64", "little", Arch::X86_64),
            ("ppc", "big", Arch::Ppc32),
            ("powerpc", "big", Arch::Ppc32),
            ("aarch64", "little", Arch::Aarch64),
            ("arm64", "little", Arch::Aarch64),
        ];
        for (a, e, want) in pairs {
            assert_eq!(Arch::from_manifest(a, e), Some(want), "from_manifest({a},{e})");
        }
        for bad in ["mips64", "mips64el", "ppc64", "riscv", ""] {
            assert_eq!(Arch::from_manifest(bad, "little"), None, "{bad} should be None");
        }
    }

    #[test]
    fn compiled_arch_has_a_token() {
        assert!(!arch_token(compiled_arch()).is_empty());
    }
}
