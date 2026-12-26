pub mod cpu;
pub mod daemon;
pub mod fs;
pub mod guest;
pub mod network;
pub mod nvram_dev;
pub mod nvram_fn;
pub mod syscall_nr;

#[allow(unused_imports)]
pub use syscall_nr::nr;

use crate::oracles::{GuestMem, OracleSuite, SnapshotResettable};
use cpu::AbiCpu;
use nvram_fn::{ModeBConfig, NvramDispatchResult, NvramFn};
use std::collections::HashMap;
use std::path::PathBuf;
use syscall_nr::{compiled_arch, Arch, SyscallAbi};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAction {
    Run,
    Skip(i64),
    SnapshotAndInject { buf_addr: u64, max_len: usize },
    EndIteration,
    GuestExit(i32),
}

pub struct SyscallVirtualizer {
    pub abi: SyscallAbi,
    pub net: network::NetworkVirt,
    pub nvram: nvram_dev::NvramDevVirt,
    pub daemon: daemon::DaemonVirt,
    pub fs: fs::FsVirt,
    pub mode_b: Option<ModeBConfig>,
}

impl SyscallVirtualizer {
    pub fn new(
        nvram_defaults: HashMap<String, String>,
        effective_uvf_root: Option<PathBuf>,
    ) -> Self {
        Self::for_arch(compiled_arch(), nvram_defaults, effective_uvf_root)
    }

    pub fn for_arch(
        arch: Arch,
        nvram_defaults: HashMap<String, String>,
        effective_uvf_root: Option<PathBuf>,
    ) -> Self {
        Self {
            abi: SyscallAbi::for_arch(arch),
            net: network::NetworkVirt::new(),
            nvram: nvram_dev::NvramDevVirt::new(nvram_defaults),
            daemon: daemon::DaemonVirt::with_uvf_root(effective_uvf_root.clone()),
            fs: fs::FsVirt::new(effective_uvf_root),
            mode_b: None,
        }
    }

    pub fn enable_mode_b(&mut self, scratch_base: u64, scratch_size: usize) {
        self.mode_b = Some(ModeBConfig {
            scratch_base,
            scratch_size,
        });
    }

    pub fn handle_nvram_fn(
        &mut self,
        cpu: &mut AbiCpu,
        mem: &dyn GuestMem,
        which: NvramFn,
    ) -> NvramDispatchResult {
        nvram_fn::dispatch(&mut self.nvram, self.mode_b, cpu, mem, which)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_syscall(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        pc: u64,
        sys_num: i32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        a4: u64,
        a5: u64,
    ) -> SyscallAction {
        if sys_num < 0 {
            return SyscallAction::Run;
        }

        if sys_num == self.abi.write && (a0 == 1 || a0 == 2) && self.net.payload_delivered {
            return SyscallAction::Skip(a2 as i64);
        }

        if let Some(act) = self.daemon.try_handle(
            &self.abi,
            mem,
            oracles,
            pc,
            sys_num,
            a0,
            a1,
            a2,
            a3,
            self.net.payload_delivered,
        ) {
            return act;
        }

        let is_vsock = self.net.is_virtual_fd(a0 as i64);
        let has_net_input = self.net.has_pending_input();
        if let Some(act) = self.nvram.try_handle(
            &self.abi,
            mem,
            is_vsock,
            has_net_input,
            sys_num,
            a0,
            a1,
            a2,
        ) {
            return act;
        }

        if let Some(act) = self
            .net
            .try_handle(&self.abi, mem, oracles, pc, sys_num, a0, a1, a2, a3, a4, a5)
        {
            return act;
        }

        if let Some(act) = self.fs.try_handle(&self.abi, mem, sys_num, a0, a1, a2, a3) {
            return act;
        }

        SyscallAction::Run
    }
}

impl SnapshotResettable for SyscallVirtualizer {
    fn checkpoint_snapshot(&mut self) {
        self.net.checkpoint_snapshot();
        self.nvram.checkpoint_snapshot();
        self.daemon.checkpoint_snapshot();
    }

    fn restore_snapshot(&mut self) {
        self.net.restore_snapshot();
        self.nvram.restore_snapshot();
        self.daemon.restore_snapshot();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::cpu::mock::MockRegs;
    use crate::syscalls::cpu::{LReg, Regs};
    use crate::syscalls::guest::mock::MockGuest;
    use crate::syscalls::guest::GuestMemExt;

    #[test]
    fn ioctl_siocgifaddr_populates_ifreq_on_virtual_socket_big_endian() {
        let mut virt = SyscallVirtualizer::for_arch(Arch::Mips32Be, HashMap::new(), None);
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(false);
        let abi = virt.abi;

        let sock = match virt.handle_syscall(&g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            SyscallAction::Skip(fd) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        assert!(sock < 1024);

        let r = virt.handle_syscall(&g, &mut oracles, 0, abi.ioctl, sock, 0x8915, 0x1000, 0, 0, 0);
        assert_eq!(r, SyscallAction::Skip(0));
        assert_eq!(g.read_u16_e(0x1010, false).unwrap(), 2);
        assert_eq!(g.peek(0x1014, 4), vec![192, 168, 1, 1]);
    }

    #[test]
    fn ioctl_memgetinfo_sets_nonzero_erasesize_on_mtd() {
        let mut virt = SyscallVirtualizer::for_arch(Arch::ArmEabi, HashMap::new(), None);
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(true);
        let abi = virt.abi;

        g.poke_cstr(0x100, "/dev/mtd0");
        let fd = match virt.handle_syscall(&g, &mut oracles, 0, abi.open, 0x100, 0, 0, 0, 0, 0) {
            SyscallAction::Skip(fd) => fd as u64,
            other => panic!("expected mtd fd, got {other:?}"),
        };
        let r = virt.handle_syscall(
            &g,
            &mut oracles,
            0,
            abi.ioctl,
            fd,
            0x8020_4D01,
            0x2000,
            0,
            0,
            0,
        );
        assert_eq!(r, SyscallAction::Skip(0));
        assert_eq!(g.read_u32_e(0x200C, true).unwrap(), 0x0001_0000);
    }

    #[test]
    fn mode_b_nvram_get_and_snapshot_restore() {
        let mut virt = SyscallVirtualizer::for_arch(Arch::ArmEabi, HashMap::new(), None);
        virt.enable_mode_b(0x9000, 0x1000);
        virt.checkpoint_snapshot();

        let g = MockGuest::new(true);
        g.poke_cstr(0x100, "http_enable");
        let mut regs = MockRegs::new();
        regs.set(LReg::A0, 0x100);
        regs.set(LReg::Ra, 0x0800_4000);

        let res = {
            let mut cpu = AbiCpu::new(Arch::ArmEabi, &mut regs);
            virt.handle_nvram_fn(&mut cpu, &g, NvramFn::Get)
        };
        assert!(res.bypassed_body);
        assert_eq!(g.peek(regs.get(LReg::Ret), 2), b"1\0");
        assert_eq!(regs.get(LReg::Pc), 0x0800_4000);

        virt.restore_snapshot();
        assert_eq!(virt.nvram.scratch_pos, 0);
    }

    #[test]
    fn code_seam_mode_delivers_seed_and_preserves_payload_delivered_on_restore() {
        let mut virt = SyscallVirtualizer::for_arch(Arch::ArmEabi, HashMap::new(), None);
        virt.net.code_seam_mode = true;
        virt.net.set_bootstrap_seed(b"STACK:AAAA".to_vec());
        let mut oracles = OracleSuite::new(false, false);
        let g = MockGuest::new(true);
        let abi = virt.abi;

        let listen_fd = match virt.handle_syscall(&g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            SyscallAction::Skip(fd) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        let client_fd = match virt.handle_syscall(&g, &mut oracles, 0, abi.accept, listen_fd, 0, 0, 0, 0, 0) {
            SyscallAction::Skip(fd) => fd as u64,
            other => panic!("expected client fd, got {other:?}"),
        };

        let r = virt.handle_syscall(&g, &mut oracles, 0, abi.recv, client_fd, 0x3000, 64, 0, 0, 0);
        assert_eq!(r, SyscallAction::Skip(10));
        assert_eq!(g.peek(0x3000, 10), b"STACK:AAAA");
        assert!(virt.net.payload_delivered);

        virt.checkpoint_snapshot();
        virt.restore_snapshot();
        assert!(virt.net.payload_delivered);
    }
}
