
use super::guest::{GuestMem, GuestMemExt};
use super::syscall_nr::{Arch, SyscallAbi};
use super::SyscallAction;
use crate::oracles::{OracleSuite, SnapshotResettable};
use std::collections::HashSet;
use std::fs;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_THREAD: u64 = 0x0001_0000;
const FAKE_CHILD_PID: i64 = 1000;
const NOFILE_CAP: u64 = 1024;

pub struct DaemonVirt {
    last_brk: u64,
    snap_brk: u64,
    next_fake_pid: i64,
    snap_next_fake_pid: i64,
    has_accepted: bool,
    snap_has_accepted: bool,
    virt_time_ns: u64,
    snap_virt_time_ns: u64,
    snap_cwd: Option<std::path::PathBuf>,
    pub fork_returns_child_before_accept: bool,
    pub protected_host_fds: HashSet<i64>,
    uvf_root: Option<std::path::PathBuf>,
}

fn collect_open_host_fds() -> HashSet<i64> {
    let mut fds: HashSet<i64> = [0, 1, 2].into_iter().collect();
    let mut candidates = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            if let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i64>().ok()) {
                if fd > 2 {
                    candidates.push(fd);
                }
            }
        }
    }
    for fd in candidates {
        if let Ok(c_fd) = i32::try_from(fd) {
            if unsafe { libc::fcntl(c_fd, libc::F_GETFD) } != -1 {
                fds.insert(fd);
            }
        }
    }
    fds
}

#[inline]
fn is_fatal_crash_signal(arch: Arch, sig: i32) -> bool {
    let bus = if matches!(arch, Arch::Mips32Be | Arch::Mips32El) {
        10
    } else {
        7
    };
    sig == 4 || sig == 6 || sig == 8 || sig == 11 || sig == bus
}

impl DaemonVirt {
    pub fn new() -> Self {
        Self::with_uvf_root(None)
    }

    pub fn with_uvf_root(uvf_root: Option<std::path::PathBuf>) -> Self {
        Self {
            last_brk: 0,
            snap_brk: 0,
            next_fake_pid: FAKE_CHILD_PID,
            snap_next_fake_pid: FAKE_CHILD_PID,
            has_accepted: false,
            snap_has_accepted: false,
            virt_time_ns: 1_700_000_000_000_000_000,
            snap_virt_time_ns: 1_700_000_000_000_000_000,
            snap_cwd: None,
            fork_returns_child_before_accept: false,
            protected_host_fds: collect_open_host_fds(),
            uvf_root,
        }
    }

    pub fn snapshot_protected_host_fds(&mut self) {
        self.protected_host_fds = collect_open_host_fds();
    }

    pub fn seed_brk_if_unset(&mut self, brk: u64) {
        if self.last_brk == 0 && brk != 0 {
            self.last_brk = brk;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_handle(
        &mut self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        pc: u64,
        sys_num: i32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        payload_delivered: bool,
    ) -> Option<SyscallAction> {
        if sys_num == abi.exit || sys_num == abi.exit_group {
            return Some(SyscallAction::GuestExit(a0 as i32));
        }

        if (abi.sigaction >= 0 && sys_num == abi.sigaction)
            || (abi.rt_sigaction >= 0 && sys_num == abi.rt_sigaction)
        {
            let sig = a0 as i32;
            let newact = a1;
            let oldact = a2;
            if is_fatal_crash_signal(abi.arch, sig) && newact != 0 {
                if oldact != 0 {
                    let le = abi.arch.is_little_endian();
                    if abi.arch.is_64bit() {
                        let _ = mem.write_guest(oldact, &[0u8; 8]);
                    } else {
                        let _ = mem.write_u32_e(oldact, 0, le);
                    }
                }
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }
        if abi.signal >= 0 && sys_num == abi.signal {
            let sig = a0 as i32;
            let handler = a1;
            if is_fatal_crash_signal(abi.arch, sig) && handler != 0 {
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if payload_delivered
            && ((abi.sigprocmask >= 0 && sys_num == abi.sigprocmask)
                || (abi.rt_sigprocmask >= 0 && sys_num == abi.rt_sigprocmask))
        {
            let how = a0 as i32;
            let set = a1;
            let oldset = a2;
            let sig_unblock = if matches!(abi.arch, Arch::Mips32Be | Arch::Mips32El) {
                2
            } else {
                1
            };
            if set != 0 && how != sig_unblock {
                if oldset != 0 {
                    let sz = if sys_num == abi.rt_sigprocmask {
                        (a3 as usize).min(16)
                    } else if abi.arch.is_64bit() {
                        8
                    } else {
                        4
                    };
                    if sz > 0 {
                        let zeros = [0u8; 16];
                        let _ = mem.write_guest(oldset, &zeros[..sz]);
                    }
                }
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if (abi.getrlimit >= 0 && sys_num == abi.getrlimit)
            || (abi.ugetrlimit >= 0 && sys_num == abi.ugetrlimit)
        {
            let nofile = if matches!(abi.arch, Arch::Mips32Be | Arch::Mips32El) {
                5
            } else {
                7
            };
            if a0 == nofile && a1 != 0 {
                let le = abi.arch.is_little_endian();
                if abi.arch.is_64bit() {
                    let _ = mem.write_guest(a1, &if le { NOFILE_CAP.to_le_bytes() } else { NOFILE_CAP.to_be_bytes() });
                    let _ = mem.write_guest(a1 + 8, &if le { NOFILE_CAP.to_le_bytes() } else { NOFILE_CAP.to_be_bytes() });
                } else {
                    let _ = mem.write_u32_e(a1, NOFILE_CAP as u32, le);
                    let _ = mem.write_u32_e(a1 + 4, NOFILE_CAP as u32, le);
                }
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if (abi.accept >= 0 && sys_num == abi.accept)
            || (abi.accept4 >= 0 && sys_num == abi.accept4)
        {
            self.has_accepted = true;
            return None;
        }

        if abi.vfork >= 0 && sys_num == abi.vfork {
            let pid = self.next_fake_pid;
            self.next_fake_pid = self.next_fake_pid.saturating_add(1);
            return Some(SyscallAction::Skip(pid));
        }

        if sys_num == abi.fork {
            if self.has_accepted || self.fork_returns_child_before_accept {
                return Some(SyscallAction::Skip(0));
            }
            let pid = self.next_fake_pid;
            self.next_fake_pid = self.next_fake_pid.saturating_add(1);
            return Some(SyscallAction::Skip(pid));
        }
        if sys_num == abi.clone && (a0 & CLONE_THREAD) == 0 {
            if (a0 & CLONE_VFORK) == 0
                && (self.has_accepted || self.fork_returns_child_before_accept)
            {
                return Some(SyscallAction::Skip(0));
            }
            let pid = self.next_fake_pid;
            self.next_fake_pid = self.next_fake_pid.saturating_add(1);
            return Some(SyscallAction::Skip(pid));
        }

        if sys_num == abi.setsid {
            return Some(SyscallAction::Skip(std::process::id() as i64));
        }
        if (abi.getpgrp >= 0 && sys_num == abi.getpgrp)
            || (abi.getpgid >= 0 && sys_num == abi.getpgid)
        {
            return Some(SyscallAction::Skip(std::process::id() as i64));
        }

        if abi.close >= 0 && sys_num == abi.close {
            let fd = a0 as i64;
            if (0..=2).contains(&fd) || self.protected_host_fds.contains(&fd) {
                return Some(SyscallAction::Skip(0));
            }
        }
        if abi.dup2 >= 0 && sys_num == abi.dup2 {
            let newfd = a1 as i64;
            if (0..=2).contains(&newfd) || self.protected_host_fds.contains(&newfd) {
                return Some(SyscallAction::Skip(newfd));
            }
        }

        if sys_num == abi.chroot || (abi.chdir >= 0 && sys_num == abi.chdir) {
            let debug = std::env::var_os("FIRMFUZZ_DEBUG_DUMP_OUTBOUND").is_some();
            if let Some(root) = self.uvf_root.as_deref() {
                if let Some(bytes) = mem.read_cstr_bytes(a0, 512) {
                    let guest_path = String::from_utf8_lossy(&bytes).to_string();
                    match crate::harness::rootfs::resolve_uvf_confined(root, &guest_path) {
                        Ok(resolved) => {
                            let r = std::env::set_current_dir(&resolved);
                            if debug {
                                eprintln!(
                                    "[firmfuzz-debug] {}({guest_path:?}) -> chdir({resolved:?}) = {r:?}",
                                    if sys_num == abi.chroot { "chroot" } else { "chdir" }
                                );
                            }
                        }
                        Err(e) => {
                            if debug {
                                eprintln!(
                                    "[firmfuzz-debug] {}({guest_path:?}) resolve failed: {e}",
                                    if sys_num == abi.chroot { "chroot" } else { "chdir" }
                                );
                            }
                        }
                    }
                } else if debug {
                    eprintln!("[firmfuzz-debug] chroot/chdir: could not read guest path at {a0:#x}");
                }
            } else if debug {
                eprintln!("[firmfuzz-debug] chroot/chdir called but uvf_root is None");
            }
            return Some(SyscallAction::Skip(0));
        }

        if sys_num == abi.setpgid
            || sys_num == abi.setuid
            || sys_num == abi.setuid32
            || sys_num == abi.setgid
            || sys_num == abi.setgid32
            || sys_num == abi.setgroups
            || sys_num == abi.setgroups32
        {
            return Some(SyscallAction::Skip(0));
        }

        if (abi.getuid >= 0 && sys_num == abi.getuid)
            || (abi.getuid32 >= 0 && sys_num == abi.getuid32)
            || (abi.geteuid >= 0 && sys_num == abi.geteuid)
            || (abi.geteuid32 >= 0 && sys_num == abi.geteuid32)
            || (abi.getgid >= 0 && sys_num == abi.getgid)
            || (abi.getgid32 >= 0 && sys_num == abi.getgid32)
            || (abi.getegid >= 0 && sys_num == abi.getegid)
            || (abi.getegid32 >= 0 && sys_num == abi.getegid32)
        {
            return Some(SyscallAction::Skip(0));
        }

        if abi.alarm >= 0 && sys_num == abi.alarm {
            return Some(SyscallAction::Skip(0));
        }
        if (abi.setitimer >= 0 && sys_num == abi.setitimer)
            || (abi.getitimer >= 0 && sys_num == abi.getitimer)
        {
            let out_ptr = if sys_num == abi.setitimer { a2 } else { a1 };
            if out_ptr != 0 {
                let sz = if abi.arch.is_64bit() { 32 } else { 16 };
                let _ = mem.write_guest(out_ptr, &vec![0u8; sz]);
            }
            return Some(SyscallAction::Skip(0));
        }
        if abi.timer_create >= 0 && sys_num == abi.timer_create {
            if a2 != 0 {
                let _ = mem.write_u32_e(a2, 1, abi.arch.is_little_endian());
            }
            return Some(SyscallAction::Skip(0));
        }
        if abi.timer_settime >= 0 && sys_num == abi.timer_settime {
            if a3 != 0 {
                let sz = if abi.arch.is_64bit() { 32 } else { 16 };
                let _ = mem.write_guest(a3, &vec![0u8; sz]);
            }
            return Some(SyscallAction::Skip(0));
        }

        let le = abi.arch.is_little_endian();
        let is_64 = abi.arch.is_64bit();
        if abi.time >= 0 && sys_num == abi.time {
            self.virt_time_ns = self.virt_time_ns.saturating_add(1_000_000);
            let secs = self.virt_time_ns / 1_000_000_000;
            if a0 != 0 {
                if is_64 {
                    let _ = mem.write_guest(a0, &if le { secs.to_le_bytes() } else { secs.to_be_bytes() });
                } else {
                    let _ = mem.write_u32_e(a0, secs as u32, le);
                }
            }
            return Some(SyscallAction::Skip(secs as i64));
        }
        if abi.gettimeofday >= 0 && sys_num == abi.gettimeofday {
            self.virt_time_ns = self.virt_time_ns.saturating_add(1_000_000);
            let secs = self.virt_time_ns / 1_000_000_000;
            let usecs = (self.virt_time_ns % 1_000_000_000) / 1_000;
            if a0 != 0 {
                if is_64 {
                    let _ = mem.write_guest(a0, &if le { secs.to_le_bytes() } else { secs.to_be_bytes() });
                    let _ = mem.write_guest(a0 + 8, &if le { usecs.to_le_bytes() } else { usecs.to_be_bytes() });
                } else {
                    let _ = mem.write_u32_e(a0, secs as u32, le);
                    let _ = mem.write_u32_e(a0 + 4, usecs as u32, le);
                }
            }
            return Some(SyscallAction::Skip(0));
        }
        if abi.clock_gettime >= 0 && sys_num == abi.clock_gettime {
            self.virt_time_ns = self.virt_time_ns.saturating_add(1_000_000);
            let secs = self.virt_time_ns / 1_000_000_000;
            let nsecs = self.virt_time_ns % 1_000_000_000;
            if a1 != 0 {
                if is_64 {
                    let _ = mem.write_guest(a1, &if le { secs.to_le_bytes() } else { secs.to_be_bytes() });
                    let _ = mem.write_guest(a1 + 8, &if le { nsecs.to_le_bytes() } else { nsecs.to_be_bytes() });
                } else {
                    let _ = mem.write_u32_e(a1, secs as u32, le);
                    let _ = mem.write_u32_e(a1 + 4, nsecs as u32, le);
                }
            }
            return Some(SyscallAction::Skip(0));
        }
        if abi.times >= 0 && sys_num == abi.times {
            self.virt_time_ns = self.virt_time_ns.saturating_add(1_000_000);
            if a0 != 0 {
                let sz = if is_64 { 32 } else { 16 };
                let _ = mem.write_guest(a0, &vec![0u8; sz]);
            }
            let ticks = (self.virt_time_ns / 10_000_000) as i64;
            return Some(SyscallAction::Skip(ticks));
        }

        if sys_num == abi.brk {
            if a0 != 0 {
                if self.last_brk != 0 {
                    if a0 > self.last_brk {
                        let v = oracles.oom_watch.on_vm_alloc(a0 - self.last_brk, pc);
                        oracles.latch(v);
                    } else if a0 < self.last_brk {
                        oracles.oom_watch.on_vm_free(self.last_brk - a0);
                    }
                }
                self.last_brk = a0;
            }
            return Some(SyscallAction::Run);
        }

        if sys_num == abi.mmap2 && a1 > 0 {
            let v = oracles.oom_watch.on_vm_alloc(a1, pc);
            oracles.latch(v);
            return Some(SyscallAction::Run);
        }

        if sys_num == abi.munmap && a1 > 0 {
            oracles.oom_watch.on_vm_free(a1);
            return Some(SyscallAction::Run);
        }

        None
    }
}

impl SnapshotResettable for DaemonVirt {
    fn checkpoint_snapshot(&mut self) {
        self.snap_brk = self.last_brk;
        self.snap_next_fake_pid = self.next_fake_pid;
        self.snap_has_accepted = self.has_accepted;
        self.snap_virt_time_ns = self.virt_time_ns;
        self.snap_cwd = std::env::current_dir().ok();
    }

    fn restore_snapshot(&mut self) {
        self.last_brk = self.snap_brk;
        self.next_fake_pid = self.snap_next_fake_pid;
        self.has_accepted = self.snap_has_accepted;
        self.virt_time_ns = self.snap_virt_time_ns;
        if let Some(ref cwd) = self.snap_cwd {
            let _ = std::env::set_current_dir(cwd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::guest::mock::MockGuest;

    #[test]
    fn protects_host_fds_and_neutralizes_chdir() {
        let mut daemon = DaemonVirt::new();
        daemon.snapshot_protected_host_fds();
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(true);

        for arch in [Arch::ArmEabi, Arch::Mips32Be, Arch::I386, Arch::Ppc32, Arch::X86_64] {
            let abi = SyscallAbi::for_arch(arch);
            for fd in 0..=2u64 {
                assert_eq!(
                    daemon.try_handle(&abi, &g, &mut oracles, 0, abi.close, fd, 0, 0, 0, false),
                    Some(SyscallAction::Skip(0))
                );
            }
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.close, 9999, 0, 0, 0, false),
                None
            );
            g.poke_cstr(0x100, "/");
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.chdir, 0x100, 0, 0, 0, false),
                Some(SyscallAction::Skip(0))
            );
        }

        daemon.protected_host_fds.insert(42);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        assert_eq!(
            daemon.try_handle(&abi, &g, &mut oracles, 0, abi.close, 42, 0, 0, 0, false),
            Some(SyscallAction::Skip(0))
        );
    }

    #[test]
    fn neutralizes_fatal_signal_handlers_and_post_snapshot_sigprocmask() {
        let mut daemon = DaemonVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(true);

        for arch in [
            Arch::ArmEabi,
            Arch::Mips32Be,
            Arch::Mips32El,
            Arch::I386,
            Arch::Ppc32,
            Arch::X86_64,
        ] {
            let abi = SyscallAbi::for_arch(arch);
            let bus = if matches!(arch, Arch::Mips32Be | Arch::Mips32El) {
                10
            } else {
                7
            };
            for sig in [4u64, 6, 8, 11, bus] {
                assert_eq!(
                    daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigaction, sig, 0x1000, 0, 8, false),
                    Some(SyscallAction::Skip(0))
                );
                assert_eq!(
                    daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigaction, sig, 0x1000, 0, 8, true),
                    Some(SyscallAction::Skip(0))
                );
                assert_eq!(
                    daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigaction, sig, 0, 0x2000, 8, false),
                    None
                );
            }
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigaction, 15, 0x1000, 0, 8, false),
                None
            );

            let sig_block = if matches!(arch, Arch::Mips32Be | Arch::Mips32El) { 1 } else { 0 };
            let sig_unblock = if matches!(arch, Arch::Mips32Be | Arch::Mips32El) { 2 } else { 1 };
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigprocmask, sig_block, 0x1000, 0, 8, false),
                None
            );
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigprocmask, sig_block, 0x1000, 0, 8, true),
                Some(SyscallAction::Skip(0))
            );
            assert_eq!(
                daemon.try_handle(&abi, &g, &mut oracles, 0, abi.rt_sigprocmask, sig_unblock, 0x1000, 0, 8, true),
                None
            );
        }

        let i386_abi = SyscallAbi::for_arch(Arch::I386);
        assert_eq!(
            daemon.try_handle(&i386_abi, &g, &mut oracles, 0, i386_abi.sigaction, 11, 0x1000, 0, 0, false),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(
            daemon.try_handle(&i386_abi, &g, &mut oracles, 0, i386_abi.signal, 11, 0x1290c, 0, 0, false),
            Some(SyscallAction::Skip(0))
        );
    }

    #[test]
    fn vfork_and_clone_vfork_stay_in_parent_after_accept() {
        let mut daemon = DaemonVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(true);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);

        assert_eq!(
            daemon.try_handle(&abi, &g, &mut oracles, 0, abi.accept, 512, 0, 0, 0, false),
            None
        );

        assert_eq!(
            daemon.try_handle(&abi, &g, &mut oracles, 0, abi.fork, 0, 0, 0, 0, false),
            Some(SyscallAction::Skip(0))
        );
        match daemon.try_handle(&abi, &g, &mut oracles, 0, abi.vfork, 0, 0, 0, 0, false) {
            Some(SyscallAction::Skip(pid)) if pid > 0 => {}
            other => panic!("expected positive parent PID for vfork, got {other:?}"),
        }
        match daemon.try_handle(&abi, &g, &mut oracles, 0, abi.clone, CLONE_VFORK | CLONE_VM, 0, 0, 0, false) {
            Some(SyscallAction::Skip(pid)) if pid > 0 => {}
            other => panic!("expected positive parent PID for clone(CLONE_VFORK), got {other:?}"),
        }
    }
}
