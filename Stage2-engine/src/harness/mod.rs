pub mod elf_syms;
pub mod fuzz;
pub mod library_mode;
pub mod rootfs;
pub mod snapshot;
pub mod trace;

use crate::config::{Manifest, NvramHooks, SeamConfig, TargetConfig};
use crate::oracles::{GuestMem, OracleKind, OracleSuite, OracleVerdict};
use crate::syscalls::cpu::{AbiCpu, LReg, Regs as CpuRegs};
use crate::syscalls::nvram_fn::NvramFn;
use crate::syscalls::syscall_nr::Arch;
use crate::syscalls::{SyscallAction, SyscallVirtualizer};
use crate::tracer::{MemOp, MemTraceRing};
use capstone::arch::arm::{ArmCC, ArmInsn, ArmOperandType, ArmReg, ArmShift};
use capstone::arch::mips::MipsOperand;
use capstone::arch::ppc::PpcOperand;
use capstone::arch::x86::X86OperandType;
use capstone::arch::{ArchDetail, BuildsCapstone, BuildsCapstoneEndian, DetailsArchInsn};
use capstone::{Capstone, Endian, InsnGroupType, RegId};
use library_mode::{
    uses_cgi_mode,
    find_trampoline_binary, trampoline_lib_and_spec, uses_callsite_library_seam,
    uses_dlopen_trampoline, TrampolineMeta, FFTR_IOCTL_MAGIC,
};
use libafl_qemu::{
    get_exit_arch_regs, sync_exit::ExitArgs, sys::GuestUsize, ArchExtras, GuestAddr, MmapPerms,
    Qemu, QemuExitReason, Regs, SyscallHookResult, TargetSignalHandling,
};
use rootfs::{cleanup_overlay_dir, prepare_effective_uvf_root_with_override, CgiEnvPlan};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverMode {
    SingleShot,
    FuzzBootstrap,
    FuzzIter,
    TraceOut,
}

#[derive(Debug, Clone)]
pub enum SeamKind {
    SyscallIngress,
    CodeSeam {
        start_pc: u64,
        end_pc: Option<u64>,
        seam: SeamConfig,
    },
    TrampolineIoctl {
        meta: TrampolineMeta,
    },
    CgiEntry {
        entry_pc: u64,
    },
}

#[derive(Debug, Clone)]
pub struct CapturedSeam {
    pub kind: SeamKind,
    pub seam_pc: u64,
    pub buf_addr: u64,
    pub max_len: usize,
}

#[derive(Debug, Serialize)]
pub struct SingleShotVerdict {
    pub triggered: bool,
    pub oracle: Option<String>,
    pub execution_outcome: String,
    pub guest_exit_code: Option<i32>,
    pub fault_module: Option<String>,
    pub fault_rva: Option<String>,
    pub fault_addr: Option<String>,
    pub access_type: Option<String>,
    pub pc_tainted: bool,
    pub dos_amp_ratio: Option<f64>,
    pub oom_delta_bytes: u64,
    pub detail: Option<String>,
    pub entered_funcs: Vec<String>,
}

pub struct QemuGuestMem {
    pub qemu: Qemu,
    pub dirty_tracker: Option<*mut snapshot::CowDirtyTracker>,
}

impl QemuGuestMem {
    pub fn new(qemu: Qemu) -> Self {
        Self {
            qemu,
            dirty_tracker: None,
        }
    }

    pub fn with_tracker(qemu: Qemu, tracker: Option<*mut snapshot::CowDirtyTracker>) -> Self {
        Self {
            qemu,
            dirty_tracker: tracker,
        }
    }
}

impl GuestMem for QemuGuestMem {
    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.qemu.read_mem(addr as GuestAddr, buf).map_err(|_| ())
    }

    fn write_guest(&self, addr: u64, buf: &[u8]) -> Result<(), ()> {
        if let Some(ptr) = self.dirty_tracker {
            let tracker = unsafe { &mut *ptr };
            tracker.mark_range(addr, buf.len());
        }
        self.qemu.write_mem(addr as GuestAddr, buf).map_err(|_| ())
    }
}

pub struct QemuAbiRegs {
    pub qemu: Qemu,
}

impl CpuRegs for QemuAbiRegs {
    fn get(&self, r: LReg) -> u64 {
        match r {
            LReg::A0 => self.qemu.read_function_argument(0).unwrap_or(0) as u64,
            LReg::A1 => self.qemu.read_function_argument(1).unwrap_or(0) as u64,
            LReg::A2 => self.qemu.read_function_argument(2).unwrap_or(0) as u64,
            LReg::A3 => self.qemu.read_function_argument(3).unwrap_or(0) as u64,
            LReg::Ret => {
                let ret_reg = get_exit_arch_regs()[ExitArgs::Ret];
                self.qemu.read_reg(ret_reg).map(|v| v as u64).unwrap_or(0)
            }
            LReg::Sp => self.qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0),
            LReg::Pc => self.qemu.read_reg(Regs::Pc).map(|v| v as u64).unwrap_or(0),
            LReg::Ra => self.qemu.read_return_address().map(|v| v as u64).unwrap_or(0),
        }
    }

    fn set(&mut self, r: LReg, v: u64) {
        match r {
            LReg::A0 => {
                let _ = self.qemu.write_function_argument(0, v as libafl_qemu::GuestReg);
            }
            LReg::A1 => {
                let _ = self.qemu.write_function_argument(1, v as libafl_qemu::GuestReg);
            }
            LReg::A2 => {
                let _ = self.qemu.write_function_argument(2, v as libafl_qemu::GuestReg);
            }
            LReg::A3 => {
                let _ = self.qemu.write_function_argument(3, v as libafl_qemu::GuestReg);
            }
            LReg::Ret => {
                let ret_reg = get_exit_arch_regs()[ExitArgs::Ret];
                let _ = self.qemu.write_reg(ret_reg, v as libafl_qemu::GuestReg);
            }
            LReg::Sp => {
                let _ = self.qemu.write_reg(Regs::Sp, v as libafl_qemu::GuestReg);
            }
            LReg::Pc => {
                #[cfg(any(feature = "arm", feature = "armeb"))]
                {
                    if let Ok(cpsr) = self.qemu.read_reg(Regs::Cpsr) {
                        let cpsr = cpsr as u32;
                        let new = if (v & 1) != 0 {
                            cpsr | (1 << 5)
                        } else {
                            cpsr & !(1u32 << 5)
                        };
                        let _ = self
                            .qemu
                            .write_reg(Regs::Cpsr, new as libafl_qemu::GuestReg);
                    }
                    let _ = self
                        .qemu
                        .write_reg(Regs::Pc, (v & !1) as libafl_qemu::GuestReg);
                }
                #[cfg(not(any(feature = "arm", feature = "armeb")))]
                {
                    let _ = self.qemu.write_reg(Regs::Pc, v as libafl_qemu::GuestReg);
                }
            }
            LReg::Ra => {}
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TbMeta {
    pub pc: u64,
    pub icount: u32,
}

#[derive(Debug, Clone, Copy)]
pub enum CallTarget {
    Direct(u64),
    ArmReg(u8),
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub struct CallSiteInfo {
    pub call_len: u64,
    pub is_thumb: bool,
    pub arm_cc: Option<ArmCC>,
    pub target: CallTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetTargetKind {
    LinkReg,
    StackOffset(u64),
    RegMemOffset { reg_idx: u8, offset: i64 },
    KuserHelperTail { reg_idx: u8, add_imm: i64 },
}

#[derive(Debug, Clone, Copy)]
pub struct RetSiteInfo {
    pub kind: RetTargetKind,
    pub arm_cc: Option<ArmCC>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocFnKind {
    Malloc,
    Calloc,
    Realloc,
}

pub struct DisasmPair {
    pub primary: Capstone,
    pub thumb: Option<Capstone>,
}

pub struct HarnessDriver {
    pub mode: DriverMode,
    pub target: TargetConfig,
    pub arch: Arch,
    pub effective_uvf_root: Option<PathBuf>,
    pub owned_uvf_overlay: Option<PathBuf>,
    pub syscalls: SyscallVirtualizer,
    pub oracles: OracleSuite,

    pub input: Vec<u8>,
    pub input_injected: bool,
    pub end_iteration_hit: bool,
    pub iteration_done: bool,
    pub guest_exit_code: Option<i32>,
    pub last_pc: u64,
    pub done: Arc<AtomicBool>,
    pub verdict_emitted: Arc<AtomicBool>,
    pub iter_deadline: Option<Instant>,
    pub iter_timed_out: bool,
    pub tb_tick: u32,
    pub synthetic_divert: bool,

    pub disasm: DisasmPair,
    pub tb_metas: Vec<TbMeta>,
    pub pending_tb_by_pc: HashMap<u64, usize>,
    pub call_sites: HashMap<u64, CallSiteInfo>,
    pub ret_sites: HashMap<u64, RetSiteInfo>,
    pub hooked_calls: HashSet<u64>,
    pub hooked_rets: HashSet<u64>,

    pub alloc_hooks_installed: bool,
    pub alloc_entries: HashMap<u64, AllocFnKind>,
    pub free_entries: HashSet<u64>,
    pub hooked_alloc_rets: HashSet<u64>,
    pub hooked_free_rets: HashSet<u64>,

    pub nvram_hooks_installed: bool,
    pub nvram_entries: HashMap<u64, NvramFn>,

    pub entered_funcs: Vec<String>,
    pub entered_seen: HashSet<u64>,

    pub pending_bootstrap_stop: bool,
    pub captured_seam: Option<CapturedSeam>,
    pub pending_code_seams: Vec<SeamConfig>,
    pub hooked_seam_configs: HashMap<u64, (SeamConfig, Option<u64>)>,
    pub hooked_seam_starts: HashSet<u64>,
    pub hooked_seam_ends: HashSet<u64>,
    pub active_seam_start_pc: Option<u64>,
    pub active_seam_end_pc: Option<u64>,
    pub active_seam_entry_sp: Option<u64>,
    pub active_seam_cfg: Option<SeamConfig>,

    pub cgi_plan: Option<CgiEnvPlan>,
    pub diff_priority_pcs: HashSet<u64>,
    pub diff_hit_count: u64,
    pub diff_rvas_seen: HashSet<u64>,
    pub diff_novel_hit: bool,

    pub trace_ring: Option<MemTraceRing>,
    pub trace_active: bool,
    pub cow_tracker: Option<*mut snapshot::CowDirtyTracker>,
}

impl HarnessDriver {
    pub fn new(
        mode: DriverMode,
        target: TargetConfig,
        effective_uvf_root: Option<PathBuf>,
        nvram_defaults: HashMap<String, String>,
        input: Vec<u8>,
        trace_enabled: bool,
    ) -> Result<Self, String> {
        let arch = Arch::from_manifest(&target.arch, &target.endianness)
            .ok_or_else(|| format!("Unsupported arch/endianness: {}/{}", target.arch, target.endianness))?;
        let engine_arch = crate::syscalls::syscall_nr::compiled_arch();
        if arch != engine_arch {
            return Err(format!(
                "arch mismatch (target={}, engine={})",
                crate::syscalls::syscall_nr::arch_token(arch),
                crate::syscalls::syscall_nr::arch_token(engine_arch),
            ));
        }
        let disasm = build_disasm(&target.arch, &target.endianness)?;
        let alloc_enabled = target
            .allocator_hooks
            .as_ref()
            .is_some_and(|h| h.is_usable());

        let mut syscalls =
            SyscallVirtualizer::for_arch(arch, nvram_defaults, effective_uvf_root.clone());
        let canonical_id = crate::known_target_overrides::resolve_daemon_id(
            effective_uvf_root.as_deref(),
            &target.id,
            &target.binary_path,
        );
        syscalls.daemon.fork_returns_child_before_accept =
            crate::known_target_overrides::fork_returns_child_before_accept(&canonical_id);
        let cgi_plan = if uses_cgi_mode(&target) {
            target.cgi_config.as_ref().map(CgiEnvPlan::from_config)
        } else {
            None
        };
        if let Some(ref plan) = cgi_plan {
            syscalls.net.stdin_ingress = plan.stdin_fuzzable;
        }

        let pending_code_seams: Vec<SeamConfig> = if !uses_dlopen_trampoline(&target) {
            target
                .candidate_seams
                .iter()
                .filter(|s| s.start_rva.is_some() || !s.symbol.is_empty())
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let want_code_seam = uses_callsite_library_seam(&target)
            || cgi_plan.is_some()
            || target
                .snapshot_trigger
                .as_deref()
                .is_some_and(|t| t != "first_recv_return");
        if want_code_seam && !pending_code_seams.is_empty() {
            syscalls.net.code_seam_mode = true;
            syscalls.net.set_bootstrap_seed(input.clone());
        }
        syscalls.net.set_ingress_payload(input.clone());
        syscalls.net.single_shot = matches!(mode, DriverMode::SingleShot);

        if let Some(fd) = target.inherited_listen_fd {
            syscalls.net.preregister_inherited_listen_fd(fd);
        }

        Ok(Self {
            mode,
            target,
            arch,
            effective_uvf_root,
            owned_uvf_overlay: None,
            syscalls,
            oracles: OracleSuite::new(alloc_enabled, true),
            input,
            input_injected: false,
            end_iteration_hit: false,
            iteration_done: false,
            guest_exit_code: None,
            last_pc: 0,
            done: Arc::new(AtomicBool::new(false)),
            verdict_emitted: Arc::new(AtomicBool::new(false)),
            iter_deadline: None,
            iter_timed_out: false,
            tb_tick: 0,
            synthetic_divert: false,
            disasm,
            tb_metas: Vec::with_capacity(2048),
            pending_tb_by_pc: HashMap::with_capacity(2048),
            call_sites: HashMap::with_capacity(1024),
            ret_sites: HashMap::with_capacity(512),
            hooked_calls: HashSet::with_capacity(1024),
            hooked_rets: HashSet::with_capacity(512),
            alloc_hooks_installed: false,
            alloc_entries: HashMap::new(),
            free_entries: HashSet::new(),
            hooked_alloc_rets: HashSet::new(),
            hooked_free_rets: HashSet::new(),
            nvram_hooks_installed: false,
            nvram_entries: HashMap::new(),
            entered_funcs: Vec::new(),
            entered_seen: HashSet::new(),
            pending_bootstrap_stop: false,
            captured_seam: None,
            pending_code_seams,
            hooked_seam_configs: HashMap::new(),
            hooked_seam_starts: HashSet::new(),
            hooked_seam_ends: HashSet::new(),
            active_seam_start_pc: None,
            active_seam_end_pc: None,
            active_seam_entry_sp: None,
            active_seam_cfg: None,
            cgi_plan,
            diff_priority_pcs: HashSet::new(),
            diff_hit_count: 0,
            diff_rvas_seen: HashSet::new(),
            diff_novel_hit: false,
            trace_ring: if trace_enabled {
                Some(MemTraceRing::new(1_000_000, true))
            } else {
                None
            },
            trace_active: false,
            cow_tracker: None,
        })
    }

    pub fn prepare_iteration(&mut self, input: Vec<u8>) {
        self.mode = DriverMode::FuzzIter;
        self.input = input;
        self.input_injected = true;
        self.end_iteration_hit = false;
        self.iteration_done = false;
        self.guest_exit_code = None;
        self.diff_hit_count = 0;
        self.diff_novel_hit = false;
        self.iter_deadline = None;
        self.iter_timed_out = false;
        self.tb_tick = 0;
        self.synthetic_divert = false;
    }
}

pub fn oracle_kind_str(kind: OracleKind) -> &'static str {
    match kind {
        OracleKind::ShadowCallStackMismatch => "shadow_call_stack_mismatch",
        OracleKind::HeapOobWrite => "heap_oob_write",
        OracleKind::HeapUaf => "heap_uaf",
        OracleKind::HeapDoubleFree => "heap_double_free",
        OracleKind::HeapInvalidFree => "heap_invalid_free",
        OracleKind::CpuLoopAmplification => "cpu_loop_amplification",
        OracleKind::MemoryExhaustionOom => "memory_exhaustion_oom",
        OracleKind::OutboundInfoLeak => "outbound_info_leak",
        OracleKind::OsSignalCrash => "os_signal_crash",
    }
}

pub fn outcome_for_oracle(kind: OracleKind) -> &'static str {
    match kind {
        OracleKind::CpuLoopAmplification => "hung",
        OracleKind::MemoryExhaustionOom => "oom_killed",
        OracleKind::OutboundInfoLeak => "abnormal",
        _ => "crashed",
    }
}

pub fn verdict_from_oracle(
    qemu: Qemu,
    fallback_module: &str,
    v: &OracleVerdict,
    entered_funcs: Vec<String>,
) -> SingleShotVerdict {
    let (fault_module, fault_rva) = resolve_pc_module(qemu, v.fault_pc, fallback_module);
    SingleShotVerdict {
        triggered: true,
        oracle: Some(oracle_kind_str(v.oracle).to_string()),
        execution_outcome: outcome_for_oracle(v.oracle).to_string(),
        guest_exit_code: None,
        fault_module,
        fault_rva,
        fault_addr: if v.fault_addr_known || v.fault_addr != 0 {
            Some(format!("0x{:x}", v.fault_addr))
        } else {
            None
        },
        access_type: v.access_type.map(str::to_string).or_else(|| {
            if v.arbitrary_write {
                Some("write".to_string())
            } else {
                None
            }
        }),
        pc_tainted: v.pc_tainted,
        dos_amp_ratio: v.dos_amp_ratio,
        oom_delta_bytes: v.oom_delta_bytes,
        detail: if v.detail.is_empty() {
            None
        } else {
            Some(v.detail.clone())
        },
        entered_funcs,
    }
}

fn read_crash_cs_reg(
    qemu: Qemu,
    cs: &Capstone,
    arch: &str,
    reg_id: RegId,
    raw_pc: u64,
    is_thumb: bool,
) -> Option<u64> {
    if reg_id.0 == 0 {
        return None;
    }
    if matches!(arch, "arm" | "armeb") {
        if let Some(idx) = capstone_arm_reg_to_idx(reg_id) {
            if idx == 15 {
                return Some(if is_thumb {
                    (raw_pc & !3).wrapping_add(4)
                } else {
                    raw_pc.wrapping_add(8)
                });
            }
            return read_arm_reg_by_idx(qemu, idx);
        }
    }
    let name = cs.reg_name(reg_id)?;
    match name.to_ascii_lowercase().as_str() {
        "rax" | "eax" if matches!(arch, "i386" | "x86" | "x86_64" | "amd64") => {
            Some(read_ret_reg_value(qemu))
        }
        "v0" if matches!(arch, "mips" | "mipsel") => Some(read_ret_reg_value(qemu)),
        other => read_named_reg(qemu, arch, other),
    }
}

fn mask_arch_addr(arch: &str, addr: u64) -> u64 {
    if matches!(arch, "x86_64" | "amd64" | "aarch64" | "mips64") {
        addr
    } else {
        addr as u32 as u64
    }
}

pub fn infer_crash_mem_access(
    qemu: Qemu,
    driver: &HarnessDriver,
    pc: u64,
) -> (Option<u64>, Option<&'static str>) {
    let arch = driver.target.arch.as_str();
    let is_arm_arch = matches!(arch, "arm" | "armeb");
    let raw_pc = if is_arm_arch { pc & !1 } else { pc };

    #[cfg(any(feature = "arm", feature = "armeb"))]
    let cpsr_thumb = is_arm_arch && (qemu.read_reg(Regs::Cpsr).unwrap_or(0) & 0x20) != 0;
    #[cfg(not(any(feature = "arm", feature = "armeb")))]
    let cpsr_thumb = false;

    let is_thumb = is_arm_arch && ((pc & 1) == 1 || cpsr_thumb);
    let mut buf = [0u8; 16];
    let avail = read_code_window(qemu, raw_pc, &mut buf);
    if avail == 0 {
        return (Some(mask_arch_addr(arch, pc)), None);
    }

    let cs = if is_thumb {
        driver.disasm.thumb.as_ref().unwrap_or(&driver.disasm.primary)
    } else {
        &driver.disasm.primary
    };
    let Ok(insns) = cs.disasm_count(&buf[..avail], raw_pc, 1) else {
        return (None, None);
    };
    let Some(insn) = insns.first() else {
        return (None, None);
    };
    let Ok(detail) = cs.insn_detail(insn) else {
        return (None, None);
    };
    let mn = insn.mnemonic().unwrap_or("").to_ascii_lowercase();

    match detail.arch_detail() {
        ArchDetail::ArmDetail(arm_det) => {
            let access = if mn.starts_with("str")
                || mn.starts_with("stm")
                || mn == "push"
                || mn.starts_with("vst")
            {
                Some("write")
            } else if mn.starts_with("ldr")
                || mn.starts_with("ldm")
                || mn == "pop"
                || mn.starts_with("vld")
            {
                Some("read")
            } else {
                None
            };
            let ops: Vec<_> = arm_det.operands().collect();
            for op in &ops {
                if let ArmOperandType::Mem(m) = op.op_type {
                    let mut addr: u64 = if m.base().0 != 0 {
                        let Some(b) = read_crash_cs_reg(qemu, cs, arch, m.base(), raw_pc, is_thumb) else {
                            return (None, access);
                        };
                        b
                    } else {
                        0
                    };
                    if m.index().0 != 0 {
                        let Some(idx_v) = read_crash_cs_reg(qemu, cs, arch, m.index(), raw_pc, is_thumb) else {
                            return (None, access);
                        };
                        let shifted = match op.shift {
                            ArmShift::Lsl(n) => idx_v.wrapping_shl(n),
                            ArmShift::Lsr(n) => (idx_v as u32).wrapping_shr(n) as u64,
                            ArmShift::Asr(n) => ((idx_v as u32 as i32).wrapping_shr(n)) as u32 as u64,
                            ArmShift::Ror(n) => (idx_v as u32).rotate_right(n) as u64,
                            _ => idx_v,
                        };
                        let signed_idx = if m.scale() < 0 || op.subtracted {
                            0u64.wrapping_sub(shifted)
                        } else {
                            shifted
                        };
                        addr = addr.wrapping_add(signed_idx);
                    }
                    addr = addr.wrapping_add(m.disp() as i64 as u64);
                    return (Some(mask_arch_addr(arch, addr)), access);
                }
            }
            if mn == "push" || mn == "pop" {
                let sp = qemu.read_reg(Regs::Sp).ok().map(|v| mask_arch_addr(arch, v as u64));
                return (sp, access);
            }
            if (mn.starts_with("stm") || mn.starts_with("ldm")) && !ops.is_empty() {
                if let ArmOperandType::Reg(base_r) = ops[0].op_type {
                    let base = read_crash_cs_reg(qemu, cs, arch, base_r, raw_pc, is_thumb)
                        .map(|v| mask_arch_addr(arch, v));
                    return (base, access);
                }
            }
            (None, access)
        }
        ArchDetail::X86Detail(x86_det) => {
            for (idx, op) in x86_det.operands().enumerate() {
                if let X86OperandType::Mem(m) = op.op_type {
                    if mn == "lea" {
                        return (None, None);
                    }
                    let access = if mn.starts_with("push") || mn.starts_with("stos") {
                        Some("write")
                    } else if mn.starts_with("pop")
                        || mn.starts_with("lods")
                        || mn.starts_with("cmp")
                        || mn.starts_with("test")
                    {
                        Some("read")
                    } else if idx == 0 {
                        Some("write")
                    } else {
                        Some("read")
                    };
                    let mut addr: u64 = if m.base().0 != 0 {
                        let Some(b) = read_crash_cs_reg(qemu, cs, arch, m.base(), raw_pc, false) else {
                            return (None, access);
                        };
                        b
                    } else {
                        0
                    };
                    if m.index().0 != 0 {
                        let Some(iv) = read_crash_cs_reg(qemu, cs, arch, m.index(), raw_pc, false) else {
                            return (None, access);
                        };
                        addr = addr.wrapping_add(iv.wrapping_mul(m.scale().max(1) as u64));
                    }
                    addr = addr.wrapping_add(m.disp() as u64);
                    return (Some(mask_arch_addr(arch, addr)), access);
                }
            }
            (None, None)
        }
        ArchDetail::MipsDetail(mips_det) => {
            let access = if mn.starts_with('s') {
                Some("write")
            } else if mn.starts_with('l') {
                Some("read")
            } else {
                None
            };
            for op in mips_det.operands() {
                if let MipsOperand::Mem(m) = op {
                    let Some(b) = read_crash_cs_reg(qemu, cs, arch, m.base(), raw_pc, false) else {
                        return (None, access);
                    };
                    let addr = b.wrapping_add(m.disp() as u64);
                    return (Some(mask_arch_addr(arch, addr)), access);
                }
            }
            (None, access)
        }
        ArchDetail::PpcDetail(ppc_det) => {
            let access = if mn.starts_with("st") {
                Some("write")
            } else if mn.starts_with('l') {
                Some("read")
            } else {
                None
            };
            for op in ppc_det.operands() {
                if let PpcOperand::Mem(m) = op {
                    let Some(b) = read_crash_cs_reg(qemu, cs, arch, m.base(), raw_pc, false) else {
                        return (None, access);
                    };
                    let addr = b.wrapping_add(m.disp() as i64 as u64);
                    return (Some(mask_arch_addr(arch, addr)), access);
                }
            }
            (None, access)
        }
        _ => (None, None),
    }
}

pub fn os_signal_crash_oracle_verdict(qemu: Qemu, driver: &HarnessDriver, pc: u64) -> OracleVerdict {
    let (addr_opt, access_type) = infer_crash_mem_access(qemu, driver, pc);
    let detail = match (addr_opt, access_type) {
        (Some(a), Some(op)) => format!("guest OS crash ({op} @ 0x{a:x}, pc=0x{pc:x})"),
        (Some(a), None) => format!("guest OS crash (addr=0x{a:x}, pc=0x{pc:x})"),
        (None, Some(op)) => format!("guest OS crash ({op} at pc=0x{pc:x})"),
        (None, None) => format!("guest OS crash at 0x{pc:x}"),
    };
    OracleVerdict {
        oracle: OracleKind::OsSignalCrash,
        fault_pc: pc,
        fault_addr: addr_opt.unwrap_or(0),
        fault_addr_known: addr_opt.is_some(),
        access_type,
        pc_tainted: false,
        arbitrary_write: access_type == Some("write"),
        dos_amp_ratio: None,
        oom_delta_bytes: 0,
        loop_backedge_pc: None,
        detail,
    }
}

pub fn os_signal_crash_single_shot(
    qemu: Qemu,
    driver: &HarnessDriver,
    fallback_module: &str,
    pc: u64,
    entered_funcs: Vec<String>,
) -> SingleShotVerdict {
    let v = os_signal_crash_oracle_verdict(qemu, driver, pc);
    verdict_from_oracle(qemu, fallback_module, &v, entered_funcs)
}

pub fn empty_verdict(
    execution_outcome: &str,
    guest_exit_code: Option<i32>,
    entered_funcs: Vec<String>,
) -> SingleShotVerdict {
    SingleShotVerdict {
        triggered: false,
        oracle: None,
        execution_outcome: execution_outcome.to_string(),
        guest_exit_code,
        fault_module: None,
        fault_rva: None,
        fault_addr: None,
        access_type: None,
        pc_tainted: false,
        dos_amp_ratio: None,
        oom_delta_bytes: 0,
        detail: None,
        entered_funcs,
    }
}

fn emit_verdict_once(emitted: &AtomicBool, verdict: &SingleShotVerdict) {
    if emitted
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        if let Ok(line) = serde_json::to_string(verdict) {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "\n{line}");
            let _ = out.flush();
        }
    }
}

pub fn clean_verdict(guest_exit_code: Option<i32>, entered_funcs: Vec<String>) -> SingleShotVerdict {
    empty_verdict("clean", guest_exit_code, entered_funcs)
}

pub fn build_disasm(arch: &str, endianness: &str) -> Result<DisasmPair, String> {
    let endian = if endianness == "big" {
        Endian::Big
    } else {
        Endian::Little
    };
    match arch {
        "arm" | "armeb" => {
            let mut primary = Capstone::new()
                .arm()
                .mode(capstone::arch::arm::ArchMode::Arm)
                .endian(endian)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone ARM init failed: {e}"))?;
            primary.set_detail(true).ok();

            let mut thumb = Capstone::new()
                .arm()
                .mode(capstone::arch::arm::ArchMode::Thumb)
                .endian(endian)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone Thumb init failed: {e}"))?;
            thumb.set_detail(true).ok();

            Ok(DisasmPair {
                primary,
                thumb: Some(thumb),
            })
        }
        "mips" | "mipsel" => {
            let primary = Capstone::new()
                .mips()
                .mode(capstone::arch::mips::ArchMode::Mips32)
                .endian(endian)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone MIPS init failed: {e}"))?;
            Ok(DisasmPair {
                primary,
                thumb: None,
            })
        }
        "i386" => {
            let primary = Capstone::new()
                .x86()
                .mode(capstone::arch::x86::ArchMode::Mode32)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone i386 init failed: {e}"))?;
            Ok(DisasmPair {
                primary,
                thumb: None,
            })
        }
        "x86_64" => {
            let primary = Capstone::new()
                .x86()
                .mode(capstone::arch::x86::ArchMode::Mode64)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone x86_64 init failed: {e}"))?;
            Ok(DisasmPair {
                primary,
                thumb: None,
            })
        }
        "ppc" | "powerpc" => {
            let primary = Capstone::new()
                .ppc()
                .mode(capstone::arch::ppc::ArchMode::Mode32)
                .endian(Endian::Big)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone PPC init failed: {e}"))?;
            Ok(DisasmPair {
                primary,
                thumb: None,
            })
        }
        "aarch64" | "arm64" => {
            let primary = Capstone::new()
                .arm64()
                .mode(capstone::arch::arm64::ArchMode::Arm)
                .detail(true)
                .build()
                .map_err(|e| format!("Capstone aarch64 init failed: {e}"))?;
            Ok(DisasmPair {
                primary,
                thumb: None,
            })
        }
        other => Err(format!("Unsupported arch for Capstone: {other}")),
    }
}

fn read_code_window(qemu: Qemu, addr: u64, buf: &mut [u8]) -> usize {
    let mut len = buf.len();
    while len >= 4 {
        if qemu.read_mem(addr as GuestAddr, &mut buf[..len]).is_ok() {
            return len;
        }
        len /= 2;
    }
    if qemu.read_mem(addr as GuestAddr, &mut buf[..2]).is_ok() {
        return 2;
    }
    0
}

#[cfg(any(feature = "arm", feature = "armeb"))]
fn arm_cc_holds(cc: ArmCC, cpsr: u32) -> bool {
    let n = (cpsr >> 31) & 1 != 0;
    let z = (cpsr >> 30) & 1 != 0;
    let c = (cpsr >> 29) & 1 != 0;
    let v = (cpsr >> 28) & 1 != 0;
    match cc {
        ArmCC::ARM_CC_EQ => z,
        ArmCC::ARM_CC_NE => !z,
        ArmCC::ARM_CC_HS => c,
        ArmCC::ARM_CC_LO => !c,
        ArmCC::ARM_CC_MI => n,
        ArmCC::ARM_CC_PL => !n,
        ArmCC::ARM_CC_VS => v,
        ArmCC::ARM_CC_VC => !v,
        ArmCC::ARM_CC_HI => c && !z,
        ArmCC::ARM_CC_LS => !c || z,
        ArmCC::ARM_CC_GE => n == v,
        ArmCC::ARM_CC_LT => n != v,
        ArmCC::ARM_CC_GT => !z && (n == v),
        ArmCC::ARM_CC_LE => z || (n != v),
        ArmCC::ARM_CC_AL | ArmCC::ARM_CC_INVALID => true,
    }
}

#[cfg(not(any(feature = "arm", feature = "armeb")))]
fn arm_cc_holds(_cc: ArmCC, _cpsr: u32) -> bool {
    true
}

fn check_arm_cc(qemu: Qemu, cc: Option<ArmCC>) -> bool {
    let Some(cond) = cc else {
        return true;
    };
    if cond == ArmCC::ARM_CC_AL || cond == ArmCC::ARM_CC_INVALID {
        return true;
    }
    #[cfg(any(feature = "arm", feature = "armeb"))]
    {
        let cpsr = qemu.read_reg(Regs::Cpsr).unwrap_or(0);
        arm_cc_holds(cond, cpsr)
    }
    #[cfg(not(any(feature = "arm", feature = "armeb")))]
    {
        let _ = qemu;
        true
    }
}

pub fn read_guest_ptr(qemu: Qemu, addr: u64, bits: u8, big_endian: bool) -> Option<u64> {
    if bits == 64 {
        let mut buf = [0u8; 8];
        qemu.read_mem(addr as GuestAddr, &mut buf).ok()?;
        Some(if big_endian {
            u64::from_be_bytes(buf)
        } else {
            u64::from_le_bytes(buf)
        })
    } else {
        let mut buf = [0u8; 4];
        qemu.read_mem(addr as GuestAddr, &mut buf).ok()?;
        let v = if big_endian {
            u32::from_be_bytes(buf)
        } else {
            u32::from_le_bytes(buf)
        };
        Some(v as u64)
    }
}

pub fn read_ret_reg_value(qemu: Qemu) -> u64 {
    let ret_reg = get_exit_arch_regs()[ExitArgs::Ret];
    qemu.read_reg(ret_reg).map(|v| v as u64).unwrap_or(0)
}

pub fn write_ret_reg_value(qemu: Qemu, val: u64) {
    let ret_reg = get_exit_arch_regs()[ExitArgs::Ret];
    let _ = qemu.write_reg(ret_reg, val as libafl_qemu::GuestReg);
}

pub fn read_named_reg(qemu: Qemu, arch: &str, reg_name: &str) -> Option<u64> {
    let lower = reg_name.trim_start_matches('$').to_ascii_lowercase();
    if matches!(arch, "ppc" | "powerpc") {
        match lower.as_str() {
            "r3" => return qemu.read_function_argument(0).ok().map(|v| v as u64),
            "r4" => return qemu.read_function_argument(1).ok().map(|v| v as u64),
            "r5" => return qemu.read_function_argument(2).ok().map(|v| v as u64),
            "r6" => return qemu.read_function_argument(3).ok().map(|v| v as u64),
            "r7" => return qemu.read_function_argument(4).ok().map(|v| v as u64),
            "r8" => return qemu.read_function_argument(5).ok().map(|v| v as u64),
            "r1" | "sp" => return qemu.read_reg(Regs::Sp).ok().map(|v| v as u64),
            _ => {}
        }
    }
    match lower.as_str() {
        "r0" | "a0" | "rdi" => qemu.read_function_argument(0).ok().map(|v| v as u64),
        "r1" | "a1" | "rsi" => qemu.read_function_argument(1).ok().map(|v| v as u64),
        "r2" | "a2" | "rdx" => qemu.read_function_argument(2).ok().map(|v| v as u64),
        "r3" | "a3" | "rcx" => qemu.read_function_argument(3).ok().map(|v| v as u64),
        "r4" | "r8" => qemu.read_function_argument(4).ok().map(|v| v as u64),
        "r5" | "r9" => qemu.read_function_argument(5).ok().map(|v| v as u64),
        "sp" | "esp" | "rsp" => qemu.read_reg(Regs::Sp).ok().map(|v| v as u64),
        "pc" | "eip" | "rip" => qemu.read_reg(Regs::Pc).ok().map(|v| v as u64),
        "lr" | "ra" => qemu.read_return_address().ok().map(|v| v as u64),
        _ => None,
    }
}

pub fn write_named_reg(qemu: Qemu, arch: &str, reg_name: &str, val: u64) -> bool {
    let lower = reg_name.trim_start_matches('$').to_ascii_lowercase();
    let v = val as libafl_qemu::GuestReg;
    if matches!(arch, "ppc" | "powerpc") {
        match lower.as_str() {
            "r3" => return qemu.write_function_argument(0, v).is_ok(),
            "r4" => return qemu.write_function_argument(1, v).is_ok(),
            "r5" => return qemu.write_function_argument(2, v).is_ok(),
            "r6" => return qemu.write_function_argument(3, v).is_ok(),
            "r7" => return qemu.write_function_argument(4, v).is_ok(),
            "r8" => return qemu.write_function_argument(5, v).is_ok(),
            "r1" | "sp" => return qemu.write_reg(Regs::Sp, v).is_ok(),
            _ => {}
        }
    }
    match lower.as_str() {
        "r0" | "a0" | "rdi" => qemu.write_function_argument(0, v).is_ok(),
        "r1" | "a1" | "rsi" => qemu.write_function_argument(1, v).is_ok(),
        "r2" | "a2" | "rdx" => qemu.write_function_argument(2, v).is_ok(),
        "r3" | "a3" | "rcx" => qemu.write_function_argument(3, v).is_ok(),
        "r4" | "r8" => qemu.write_function_argument(4, v).is_ok(),
        "r5" | "r9" => qemu.write_function_argument(5, v).is_ok(),
        "sp" | "esp" | "rsp" => qemu.write_reg(Regs::Sp, v).is_ok(),
        "pc" | "eip" | "rip" => qemu.write_reg(Regs::Pc, v).is_ok(),
        _ => false,
    }
}

fn read_link_or_stack_ret(qemu: Qemu, target: &TargetConfig) -> u64 {
    if matches!(
        target.arch.as_str(),
        "arm" | "armeb" | "mips" | "mipsel" | "ppc" | "powerpc"
    ) {
        qemu.read_return_address().map(|v| v as u64).unwrap_or(0)
    } else {
        let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
        read_guest_ptr(qemu, sp, target.bits.unwrap_or(32), target.endianness == "big")
            .unwrap_or(0)
    }
}

fn read_caller_pc_at_fn_entry(qemu: Qemu, target: &TargetConfig) -> u64 {
    let ret = read_link_or_stack_ret(qemu, target);
    (ret & !1).saturating_sub(4)
}

#[cfg(any(feature = "arm", feature = "armeb"))]
fn read_arm_reg_by_idx(qemu: Qemu, idx: u8) -> Option<u64> {
    let reg = Regs::try_from(idx as i32).ok()?;
    qemu.read_reg(reg).ok().map(|v| v as u64)
}

#[cfg(not(any(feature = "arm", feature = "armeb")))]
fn read_arm_reg_by_idx(_qemu: Qemu, _idx: u8) -> Option<u64> {
    None
}

fn capstone_arm_reg_to_idx(r: RegId) -> Option<u8> {
    let id = r.0 as u32;
    if (ArmReg::ARM_REG_R0..=ArmReg::ARM_REG_R12).contains(&id) {
        return Some((id - ArmReg::ARM_REG_R0) as u8);
    }
    match id {
        ArmReg::ARM_REG_SP => Some(13),
        ArmReg::ARM_REG_LR => Some(14),
        ArmReg::ARM_REG_PC => Some(15),
        _ => None,
    }
}

#[inline]
fn arch_has_shadow_stack(arch: Arch) -> bool {
    !matches!(arch, Arch::I386 | Arch::X86_64)
}

fn classify_insn(
    cs: &Capstone,
    insn: &capstone::Insn,
    target_arch: &str,
) -> (bool, CallTarget, Option<RetTargetKind>, Option<ArmCC>, bool) {
    let Ok(detail) = cs.insn_detail(insn) else {
        return (false, CallTarget::Unknown, None, None, false);
    };

    let mut is_call = false;
    let mut is_ret_group = false;
    let mut is_tb_end = false;
    let mut is_call_or_ret_tb_end = false;
    for g in detail.groups() {
        match u32::from(g.0) {
            InsnGroupType::CS_GRP_CALL => {
                is_call = true;
                is_call_or_ret_tb_end = true;
            }
            InsnGroupType::CS_GRP_RET => {
                is_ret_group = true;
                is_call_or_ret_tb_end = true;
            }
            InsnGroupType::CS_GRP_INVALID
            | InsnGroupType::CS_GRP_JUMP
            | InsnGroupType::CS_GRP_IRET
            | InsnGroupType::CS_GRP_PRIVILEGE => {
                is_tb_end = true;
            }
            _ => {}
        }
    }

    let mut arm_cc: Option<ArmCC> = None;
    let mut call_target = CallTarget::Unknown;
    let mut ret_kind: Option<RetTargetKind> = None;

    if let ArchDetail::ArmDetail(arm_det) = detail.arch_detail() {
        arm_cc = Some(arm_det.cc());
        let id = insn.id().0;
        let pc_reg = RegId(ArmReg::ARM_REG_PC as _);
        let lr_reg = RegId(ArmReg::ARM_REG_LR as _);
        let sp_reg = RegId(ArmReg::ARM_REG_SP as _);

        let ops: Vec<_> = arm_det.operands().collect();
        if is_call {
            if let Some(op0) = ops.first() {
                call_target = match op0.op_type {
                    ArmOperandType::Imm(imm) => CallTarget::Direct(imm as u32 as u64),
                    ArmOperandType::Reg(r) => {
                        capstone_arm_reg_to_idx(r).map_or(CallTarget::Unknown, CallTarget::ArmReg)
                    }
                    _ => CallTarget::Unknown,
                };
            }
        }

        let writes_pc_pop = (id == ArmInsn::ARM_INS_POP as u32
            || id == ArmInsn::ARM_INS_LDM as u32
            || id == ArmInsn::ARM_INS_LDMDA as u32
            || id == ArmInsn::ARM_INS_LDMDB as u32
            || id == ArmInsn::ARM_INS_LDMIB as u32)
            && ops
                .iter()
                .any(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == pc_reg));

        if writes_pc_pop {
            let (base_idx, list_start) = if id == ArmInsn::ARM_INS_POP as u32 {
                (Some(13u8), 0usize)
            } else if let Some(ArmOperandType::Reg(base_r)) = ops.first().map(|op| &op.op_type) {
                (capstone_arm_reg_to_idx(*base_r), 1usize)
            } else {
                (None, 0usize)
            };

            let regs: Vec<RegId> = ops[list_start..]
                .iter()
                .filter_map(|op| match op.op_type {
                    ArmOperandType::Reg(r) => Some(r),
                    _ => None,
                })
                .collect();

            if let (Some(base_idx), Some(pc_pos)) = (base_idx, regs.iter().position(|&r| r == pc_reg)) {
                let n = regs.len() as i64;
                let pos = pc_pos as i64;
                let byte_offset = if id == ArmInsn::ARM_INS_LDMIB as u32 {
                    (pos + 1) * 4
                } else if id == ArmInsn::ARM_INS_LDMDA as u32 {
                    -((n - 1 - pos) * 4)
                } else if id == ArmInsn::ARM_INS_LDMDB as u32 {
                    -((n - pos) * 4)
                } else {
                    pos * 4
                };

                ret_kind = Some(if base_idx == 13 && byte_offset >= 0 {
                    RetTargetKind::StackOffset(byte_offset as u64)
                } else {
                    RetTargetKind::RegMemOffset {
                        reg_idx: base_idx,
                        offset: byte_offset,
                    }
                });
            }
            is_tb_end = true;
        } else if id == ArmInsn::ARM_INS_LDR as u32
            && ops
                .first()
                .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == pc_reg))
            && ops
                .get(1)
                .is_some_and(|op| matches!(op.op_type, ArmOperandType::Mem(m) if m.base() == sp_reg))
        {
            ret_kind = Some(RetTargetKind::StackOffset(0));
            is_tb_end = true;
        } else if (id == ArmInsn::ARM_INS_BX as u32
            && ops
                .first()
                .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == lr_reg)))
            || (id == ArmInsn::ARM_INS_MOV as u32
                && ops
                    .first()
                    .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == pc_reg))
                && ops
                    .get(1)
                    .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == lr_reg)))
        {
            ret_kind = Some(RetTargetKind::LinkReg);
            is_tb_end = true;
        } else if id == ArmInsn::ARM_INS_BX as u32 {
            if let Some(ArmOperandType::Reg(r)) = ops.first().map(|op| &op.op_type) {
                if let Some(reg_idx) = capstone_arm_reg_to_idx(*r) {
                    ret_kind = Some(RetTargetKind::KuserHelperTail {
                        reg_idx,
                        add_imm: 0,
                    });
                    is_tb_end = true;
                }
            }
        } else if (id == ArmInsn::ARM_INS_SUB as u32 || id == ArmInsn::ARM_INS_ADD as u32)
            && ops
                .first()
                .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == pc_reg))
        {
            if let (Some(ArmOperandType::Reg(r)), Some(ArmOperandType::Imm(imm))) = (
                ops.get(1).map(|op| &op.op_type),
                ops.get(2).map(|op| &op.op_type),
            ) {
                if let Some(reg_idx) = capstone_arm_reg_to_idx(*r) {
                    let add_imm = if id == ArmInsn::ARM_INS_SUB as u32 {
                        -(*imm as i64)
                    } else {
                        *imm as i64
                    };
                    ret_kind = Some(RetTargetKind::KuserHelperTail { reg_idx, add_imm });
                    is_tb_end = true;
                }
            }
        } else if id == ArmInsn::ARM_INS_MOV as u32
            && ops
                .first()
                .is_some_and(|op| matches!(op.op_type, ArmOperandType::Reg(r) if r == pc_reg))
        {
            if let Some(ArmOperandType::Reg(r)) = ops.get(1).map(|op| &op.op_type) {
                if let Some(reg_idx) = capstone_arm_reg_to_idx(*r) {
                    ret_kind = Some(RetTargetKind::KuserHelperTail {
                        reg_idx,
                        add_imm: 0,
                    });
                    is_tb_end = true;
                }
            }
        } else if is_ret_group {
            ret_kind = Some(RetTargetKind::LinkReg);
        }
    } else {
        if is_call {
            if let ArchDetail::X86Detail(x86_det) = detail.arch_detail() {
                if let Some(op0) = x86_det.operands().next() {
                    if let X86OperandType::Imm(imm) = op0.op_type {
                        call_target = CallTarget::Direct(imm as u64);
                    }
                }
            }
        }
        if is_ret_group {
            ret_kind = match target_arch {
                "i386" | "x86" | "x86_64" | "amd64" => None,
                _ => Some(RetTargetKind::LinkReg),
            };
        }
    }

    let is_arm_cond = matches!(
        arm_cc,
        Some(c) if c != ArmCC::ARM_CC_AL && c != ArmCC::ARM_CC_INVALID
    );
    if !is_arm_cond && (is_call_or_ret_tb_end || ret_kind.is_some()) {
        is_tb_end = true;
    }

    (is_call, call_target, ret_kind, arm_cc, is_tb_end)
}

fn scan_tb_range(
    driver: &mut HarnessDriver,
    qemu: Qemu,
    data: u64,
    start_pc: u64,
    exact_byte_len: Option<usize>,
    invalidate_new: bool,
) -> u32 {
    let is_thumb = (start_pc & 1) == 1 && matches!(driver.target.arch.as_str(), "arm" | "armeb");
    let raw_pc = start_pc & !1;

    let max_read = exact_byte_len.unwrap_or(256).clamp(2, 512);
    let mut buf = vec![0u8; max_read];
    let avail = read_code_window(qemu, raw_pc, &mut buf);
    if avail == 0 {
        return 1;
    }
    let slice_len = exact_byte_len.map_or(avail, |l| l.min(avail));

    let cs = if is_thumb {
        driver.disasm.thumb.as_ref().unwrap_or(&driver.disasm.primary)
    } else {
        &driver.disasm.primary
    };

    let mut offset = 0usize;
    let mut icount = 0u32;
    let mut calls = Vec::new();
    let mut rets = Vec::new();

    while offset < slice_len && icount < 128 {
        let Ok(insns) = cs.disasm_count(&buf[offset..slice_len], raw_pc + offset as u64, 1) else {
            break;
        };
        let Some(insn) = insns.first() else {
            break;
        };
        let len = insn.bytes().len();
        if len == 0 {
            break;
        }
        icount += 1;
        let addr = insn.address();
        let (is_call, call_target, ret_kind, arm_cc, is_tb_end) =
            classify_insn(cs, insn, &driver.target.arch);

        if is_call {
            calls.push((
                addr,
                CallSiteInfo {
                    call_len: len as u64,
                    is_thumb,
                    arm_cc,
                    target: call_target,
                },
            ));
        }
        if let Some(kind) = ret_kind {
            rets.push((addr, RetSiteInfo { kind, arm_cc }));
        }

        offset += len;
        if exact_byte_len.is_none() && is_tb_end {
            break;
        }
    }

    for (addr, info) in calls {
        let key = addr & !1;
        driver.call_sites.insert(key, info);
        if driver.hooked_calls.insert(key) {
            qemu.hooks()
                .add_instruction_hooks(data, key as GuestAddr, on_call_insn, invalidate_new);
        }
    }
    for (addr, info) in rets {
        let key = addr & !1;
        driver.ret_sites.insert(key, info);
        if driver.hooked_rets.insert(key) {
            qemu.hooks()
                .add_instruction_hooks(data, key as GuestAddr, on_ret_insn, invalidate_new);
        }
    }

    icount.max(1)
}

pub unsafe extern "C" fn block_gen_cb(data: u64, pc: GuestAddr) -> u64 {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    try_install_pending_code_seams(qemu, driver, data, false);
    if !driver.alloc_hooks_installed {
        install_allocator_hooks(qemu, driver, data, true, false);
    }
    if !driver.nvram_hooks_installed {
        install_nvram_fn_hooks(qemu, driver, data);
    }
    if !driver.target.diff_priority_rvas.is_empty() && driver.diff_priority_pcs.is_empty() {
        let base = if driver.target.is_pie {
            qemu.load_addr() as u64
        } else {
            driver.target.static_base.unwrap_or(0)
        };
        if base != 0 || !driver.target.is_pie {
            for &rva in &driver.target.diff_priority_rvas {
                driver.diff_priority_pcs.insert(base.wrapping_add(rva) & !1);
            }
        }
    }

    let icount = scan_tb_range(driver, qemu, data, pc as u64, None, false);
    let tb_id = driver.tb_metas.len();
    driver.tb_metas.push(TbMeta {
        pc: pc as u64,
        icount,
    });
    driver.pending_tb_by_pc.insert(pc as u64, tb_id);
    tb_id as u64
}

pub unsafe extern "C" fn block_post_gen_cb(data: u64, pc: GuestAddr, block_length: GuestUsize) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    if let Some(&tb_id) = driver.pending_tb_by_pc.get(&(pc as u64)) {
        let exact_icount = scan_tb_range(
            driver,
            qemu,
            data,
            pc as u64,
            Some(block_length as usize),
            true,
        );
        if let Some(meta) = driver.tb_metas.get_mut(tb_id) {
            meta.icount = exact_icount;
        }
    }
}

pub unsafe extern "C" fn block_exec_cb(data: u64, tb_id: u64) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };

    if driver.pending_bootstrap_stop {
        driver.pending_bootstrap_stop = false;
        let pc = driver
            .tb_metas
            .get(tb_id as usize)
            .map(|m| m.pc)
            .unwrap_or_else(|| qemu.read_reg(Regs::Pc).map(|v| v as u64).unwrap_or(0));
        if let Some(ref mut seam) = driver.captured_seam {
            seam.seam_pc = pc;
        }
        driver.last_pc = pc;
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint();
        }
        return;
    }

    driver.tb_tick = driver.tb_tick.wrapping_add(1);
    if (driver.tb_tick & 0xfff) == 0 {
        if driver.iter_deadline.is_some_and(|d| Instant::now() >= d) {
            driver.iter_timed_out = true;
            driver.iteration_done = true;
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
            return;
        }
    }

    if let Some(&meta) = driver.tb_metas.get(tb_id as usize) {
        driver.last_pc = meta.pc;
        if driver.oracles.alloc_table.pending_count() > 0
            && driver.oracles.alloc_table.has_pending_return_at(meta.pc)
        {
            capture_alloc_return(qemu, driver, meta.pc);
        }
        if driver.oracles.alloc_table.has_pending_free_return_at(meta.pc) {
            let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
            driver.oracles.alloc_table.on_free_return(&qmem, meta.pc);
        }
        if driver.trace_active {
            if let Some(ref mut ring) = driver.trace_ring {
                ring.record(meta.pc, MemOp::None, 0, 0);
            }
        }
        let dpc = meta.pc & !1;
        if driver.diff_priority_pcs.contains(&dpc) {
            driver.diff_hit_count = driver.diff_hit_count.saturating_add(1);
            if driver.diff_rvas_seen.insert(dpc) {
                driver.diff_novel_hit = true;
            }
        }
        if driver.oracles.first_verdict.is_some() {
            return;
        }
        let v = driver.oracles.loop_dos.on_tb_exec(meta.pc, meta.icount);
        if driver.oracles.latch(v) {
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
        }
    }
}

unsafe extern "C" fn on_call_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    let Some(info) = driver.call_sites.get(&key).copied() else {
        return;
    };
    if !check_arm_cc(qemu, info.arm_cc) {
        return;
    }
    let delay_slot = if matches!(driver.arch, Arch::Mips32Be | Arch::Mips32El) {
        4
    } else {
        0
    };
    let ret_addr = if info.is_thumb {
        (key + info.call_len) | 1
    } else {
        key + info.call_len + delay_slot
    };
    let resolved_target = match info.target {
        CallTarget::Direct(t) => Some(t),
        CallTarget::ArmReg(idx) => read_arm_reg_by_idx(qemu, idx),
        CallTarget::Unknown => None,
    };
    if let Some(t) = resolved_target {
        if t >= 0xffff_0000 || (t & !1) == (ret_addr & !1) {
            return;
        }
    }
    if matches!(driver.mode, DriverMode::SingleShot | DriverMode::TraceOut) {
        if let Some(t) = resolved_target {
            let tkey = t & !1;
            if tkey != 0 && driver.entered_funcs.len() < 4096 && driver.entered_seen.insert(tkey) {
                let fallback = driver.target.binary_path.clone();
                if let (Some(m), Some(r)) = resolve_pc_module(qemu, t, &fallback) {
                    driver.entered_funcs.push(format!("{m}+{r}"));
                }
            }
        }
    }
    if arch_has_shadow_stack(driver.arch) {
        let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
        driver.oracles.shadow_stack.on_call(ret_addr, sp);
    }
}

fn verify_ret_site(qemu: Qemu, driver: &mut HarnessDriver, key: u64) -> bool {
    let Some(info) = driver.ret_sites.get(&key).copied() else {
        return false;
    };
    if !check_arm_cc(qemu, info.arm_cc) {
        return false;
    }
    let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
    let actual_target = match info.kind {
        RetTargetKind::LinkReg => read_link_or_stack_ret(qemu, &driver.target),
        RetTargetKind::StackOffset(off) => {
            if off == 0 {
                let lr = read_link_or_stack_ret(qemu, &driver.target) & !1;
                if lr == key + 4 || lr == key + 2 {
                    return false;
                }
            }
            read_guest_ptr(
                qemu,
                sp.wrapping_add(off),
                driver.target.bits.unwrap_or(32),
                driver.target.endianness == "big",
            )
            .unwrap_or(0)
        }
        RetTargetKind::RegMemOffset { reg_idx, offset } => {
            let base = read_arm_reg_by_idx(qemu, reg_idx).unwrap_or(0);
            read_guest_ptr(
                qemu,
                base.wrapping_add_signed(offset),
                driver.target.bits.unwrap_or(32),
                driver.target.endianness == "big",
            )
            .unwrap_or(0)
        }
        RetTargetKind::KuserHelperTail { reg_idx, add_imm } => {
            let base = read_arm_reg_by_idx(qemu, reg_idx).unwrap_or(0);
            let dest = base.wrapping_add_signed(add_imm);
            if dest < 0xffff_0000 {
                return false;
            }
            let lr = read_link_or_stack_ret(qemu, &driver.target);
            if (lr & !1) >= key && (lr & !1) <= key + 8 {
                return false;
            }
            lr
        }
    };
    let verdict = driver
        .oracles
        .shadow_stack
        .on_ret(key, actual_target, sp);
    driver.input_injected && driver.oracles.latch(verdict)
}

unsafe extern "C" fn on_ret_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    if driver.active_seam_end_pc == Some(key) {
        return;
    }
    if verify_ret_site(qemu, driver, key) {
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint();
        }
    }
}

unsafe extern "C" fn on_alloc_entry_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    let Some(&kind) = driver.alloc_entries.get(&key) else {
        return;
    };
    if kind == AllocFnKind::Malloc && driver.oracles.alloc_table.pending_count() > 0 {
        return;
    }
    let ret_addr = read_link_or_stack_ret(qemu, &driver.target);
    let caller_pc = (ret_addr & !1).saturating_sub(4);

    let (req_size, old_ptr, size_arg_idx) = match kind {
        AllocFnKind::Malloc => {
            let sz = qemu.read_function_argument(0).unwrap_or(0) as usize;
            (sz, None, Some(0u8))
        }
        AllocFnKind::Calloc => {
            let n = qemu.read_function_argument(0).unwrap_or(0) as usize;
            let sz = qemu.read_function_argument(1).unwrap_or(0) as usize;
            (n.saturating_mul(sz), None, None)
        }
        AllocFnKind::Realloc => {
            let old = qemu.read_function_argument(0).unwrap_or(0) as u64;
            let sz = qemu.read_function_argument(1).unwrap_or(0) as usize;
            (sz, Some(old), Some(1u8))
        }
    };

    let guest_reg_max: u64 = if driver.target.bits == Some(64) {
        u64::MAX
    } else {
        u32::MAX as u64
    };
    let pad_redzone = req_size > 0
        && (req_size as u64)
            .checked_add(crate::oracles::alloc_table::REDZONE_SIZE as u64)
            .is_some_and(|p| p <= guest_reg_max);

    let padded = driver
        .oracles
        .alloc_table
        .on_alloc_entry(req_size, caller_pc, ret_addr, old_ptr, pad_redzone);
    if pad_redzone {
        match kind {
            AllocFnKind::Calloc => {
                let _ = qemu.write_function_argument(0, 1 as libafl_qemu::GuestReg);
                let _ = qemu.write_function_argument(1, padded as libafl_qemu::GuestReg);
            }
            _ => {
                if let Some(idx) = size_arg_idx {
                    let _ = qemu.write_function_argument(idx, padded as libafl_qemu::GuestReg);
                }
            }
        }
    }

    let ret_key = ret_addr & !1;
    if ret_key != 0 && driver.hooked_alloc_rets.insert(ret_key) {
        qemu.hooks().add_instruction_hooks(
            data,
            ret_key as GuestAddr,
            on_alloc_ret_insn,
            true,
        );
        qemu.flush_jit();
    }
}

fn capture_alloc_return(qemu: Qemu, driver: &mut HarnessDriver, ret_pc: u64) {
    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    let ptr = read_ret_reg_value(qemu);
    if let Some((req_size, caller_pc, old_freed)) =
        driver
            .oracles
            .alloc_table
            .on_alloc_return(&qmem, ptr, ret_pc)
    {
        if old_freed > 0 {
            driver.oracles.oom_watch.on_heap_free(old_freed as u64);
        }
        let v = driver
            .oracles
            .oom_watch
            .on_heap_alloc(req_size as u64, caller_pc);
        if driver.oracles.latch(v) {
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
        }
    }
}

unsafe extern "C" fn on_alloc_ret_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    capture_alloc_return(qemu, driver, pc as u64);
}

unsafe extern "C" fn on_free_entry_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    if !driver.free_entries.contains(&key) {
        return;
    }
    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    let ptr = qemu.read_function_argument(0).unwrap_or(0) as u64;
    let ret_addr = read_link_or_stack_ret(qemu, &driver.target);
    let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
    if driver.oracles.alloc_table.is_reentrant_free(ptr, ret_addr, sp) {
        return;
    }
    let ret_key = ret_addr & !1;
    if ret_key != 0 && driver.hooked_free_rets.insert(ret_key) {
        qemu.hooks().add_instruction_hooks(
            data,
            ret_key as GuestAddr,
            on_free_ret_insn,
            true,
        );
        qemu.flush_jit();
    }
    let caller_pc = (ret_addr & !1).saturating_sub(4);

    let (verdict, freed_size) = driver
        .oracles
        .alloc_table
        .on_free_entry(&qmem, ptr, caller_pc);
    if freed_size > 0 {
        driver.oracles.oom_watch.on_heap_free(freed_size as u64);
    }
    if driver.oracles.latch(verdict) {
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint();
        }
    }
}

unsafe extern "C" fn on_free_ret_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    driver.oracles.alloc_table.on_free_return(&qmem, pc as u64);
}

unsafe extern "C" fn on_nvram_fn_insn(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    let Some(&which) = driver.nvram_entries.get(&key) else {
        return;
    };
    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    let mut regs = QemuAbiRegs { qemu };
    let mut cpu = AbiCpu::new(driver.arch, &mut regs);
    let res = driver.syscalls.handle_nvram_fn(&mut cpu, &qmem, which);
    if res.bypassed_body {
        driver.oracles.shadow_stack.on_synthetic_return();
        driver.synthetic_divert = true;
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint();
        }
    }
}

unsafe extern "C" fn on_code_seam_start(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    if let Some(active) = driver.active_seam_start_pc {
        if active != key {
            return;
        }
    } else if let Some((seam, resolved_end)) = driver.hooked_seam_configs.get(&key).cloned() {
        driver.active_seam_start_pc = Some(key);
        driver.active_seam_cfg = Some(seam);
        if let Some(epc) = resolved_end {
            let end_key = epc & !1;
            driver.active_seam_end_pc = Some(end_key);
            driver.active_seam_entry_sp = None;
            if driver.hooked_seam_ends.insert(end_key) {
                qemu.hooks().add_instruction_hooks(
                    data,
                    end_key as GuestAddr,
                    on_code_seam_end,
                    true,
                );
            }
        } else {
            let ret_pc = read_link_or_stack_ret(qemu, &driver.target) & !1;
            if ret_pc != 0 {
                driver.active_seam_end_pc = Some(ret_pc);
                driver.active_seam_entry_sp = qemu.read_reg(Regs::Sp).ok().map(|v| v as u64);
                if driver.hooked_seam_ends.insert(ret_pc) {
                    qemu.hooks().add_instruction_hooks(
                        data,
                        ret_pc as GuestAddr,
                        on_code_seam_end,
                        true,
                    );
                }
            }
        }
    } else {
        return;
    }

    match driver.mode {
        DriverMode::FuzzIter => return,
        DriverMode::FuzzBootstrap => {
            if driver.captured_seam.is_some() {
                return;
            }
            driver
                .syscalls
                .daemon
                .seed_brk_if_unset(qemu.get_brk() as u64);
            install_allocator_hooks(qemu, driver, data, true, true);
            install_nvram_fn_hooks(qemu, driver, data);

            if driver.cgi_plan.is_some() && driver.active_seam_cfg.is_none() {
                if let Some(ref mut plan) = driver.cgi_plan {
                    apply_cgi_payload_guest(qemu, &mut driver.syscalls, plan, &driver.input);
                }
                driver.captured_seam = Some(CapturedSeam {
                    kind: SeamKind::CgiEntry { entry_pc: pc as u64 },
                    seam_pc: pc as u64,
                    buf_addr: 0,
                    max_len: driver
                        .cgi_plan
                        .as_ref()
                        .map(|p| p.max_stdin_len)
                        .unwrap_or(4096),
                });
            } else {
                let seam = driver.active_seam_cfg.clone().unwrap_or(SeamConfig {
                    symbol: "seam".to_string(),
                    start_rva: None,
                    end_rva: None,
                    module_path: None,
                    resolves_in: None,
                    reachability_node_id: None,
                    input_ptr_reg: None,
                    input_len_reg: None,
                    input_stack_offset: None,
                    max_input_len: Some(4096),
                });
                let (buf_addr, max_len) = resolve_seam_buffer(qemu, &driver.target, &seam);
                driver.captured_seam = Some(CapturedSeam {
                    kind: SeamKind::CodeSeam {
                        start_pc: pc as u64,
                        end_pc: driver.active_seam_end_pc,
                        seam,
                    },
                    seam_pc: pc as u64,
                    buf_addr,
                    max_len,
                });
            }
            driver.last_pc = pc as u64;
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
        }
        DriverMode::SingleShot | DriverMode::TraceOut => {
            if driver.input_injected {
                return;
            }
            let mut injected_len = driver.input.len().max(1);
            if let Some(ref s) = driver.active_seam_cfg.clone() {
                let (buf_addr, max_len) = resolve_seam_buffer(qemu, &driver.target, s);
                let n = driver.input.len().min(max_len);
                injected_len = n;
                if buf_addr != 0 && n > 0 {
                    let _ = qemu.write_mem(buf_addr as GuestAddr, &driver.input[..n]);
                    if n < max_len {
                        let _ = qemu.write_mem((buf_addr + n as u64) as GuestAddr, &[0u8]);
                    }
                }
                if let Some(ref len_reg) = s.input_len_reg {
                    let _ = write_named_reg(qemu, &driver.target.arch, len_reg, n as u64);
                }
            }
            if let Some(ref mut plan) = driver.cgi_plan {
                apply_cgi_payload_guest(qemu, &mut driver.syscalls, plan, &driver.input);
            }
            driver.input_injected = true;
            if driver.mode == DriverMode::TraceOut {
                driver.trace_active = true;
            }
            driver
                .syscalls
                .daemon
                .seed_brk_if_unset(qemu.get_brk() as u64);
            driver.oracles.begin_iteration(injected_len);
            driver.oracles.alloc_table.enable_validation();
            install_allocator_hooks(qemu, driver, data, true, true);
            install_nvram_fn_hooks(qemu, driver, data);
        }
    }
}

unsafe extern "C" fn on_code_seam_end(data: u64, pc: GuestAddr) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let key = (pc as u64) & !1;
    if driver.active_seam_end_pc != Some(key) {
        return;
    }
    if verify_ret_site(qemu, driver, key) {
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint();
        }
        return;
    }
    if !driver.input_injected {
        return;
    }
    if let Some(entry_sp) = driver.active_seam_entry_sp {
        let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
        if sp < entry_sp {
            return;
        }
    }

    driver.last_pc = pc as u64;
    driver.iteration_done = true;
    driver.guest_exit_code = Some(0);

    match driver.mode {
        DriverMode::FuzzIter => {
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
        }
        DriverMode::SingleShot | DriverMode::TraceOut => {
            let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
            let _ = driver.oracles.finalize_iteration(&qmem, pc as u64);
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
        }
        DriverMode::FuzzBootstrap => {}
    }
}

pub fn resolve_seam_buffer(qemu: Qemu, target: &TargetConfig, seam: &SeamConfig) -> (u64, usize) {
    let max_len = seam.max_input_len.unwrap_or(4096).clamp(1, 65536);
    let ptr = if let Some(ref reg) = seam.input_ptr_reg {
        read_named_reg(qemu, &target.arch, reg).unwrap_or(0)
    } else if let Some(off) = seam.input_stack_offset {
        let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
        let addr = sp.wrapping_add_signed(off);
        read_guest_ptr(qemu, addr, target.bits.unwrap_or(32), target.endianness == "big")
            .unwrap_or(0)
    } else {
        qemu.read_function_argument(0).unwrap_or(0) as u64
    };
    (ptr, max_len)
}

pub fn apply_cgi_payload_guest(
    qemu: Qemu,
    syscalls: &mut SyscallVirtualizer,
    plan: &mut CgiEnvPlan,
    payload: &[u8],
) {
    if plan.slots.iter().any(|s| s.val_addr == 0) {
        let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
        let mut stack_window = vec![0u8; 65536];
        let mut loaded = 0usize;
        while loaded < stack_window.len() {
            let chunk = (stack_window.len() - loaded).min(4096);
            if qemu
                .read_mem((sp + loaded as u64) as GuestAddr, &mut stack_window[loaded..loaded + chunk])
                .is_err()
            {
                break;
            }
            loaded += chunk;
        }
        let hay = &stack_window[..loaded];
        for slot in &mut plan.slots {
            if slot.val_addr != 0 {
                continue;
            }
            let needle = format!("{}={}", slot.key, slot.marker);
            if let Some(pos) = hay.windows(needle.len()).position(|w| w == needle.as_bytes()) {
                slot.val_addr = sp + pos as u64 + slot.key.len() as u64 + 1;
            }
        }
    }

    let (env_vals, stdin_bytes) = plan.partition_payload(payload);
    for (slot, val) in plan.slots.iter().zip(env_vals.iter()) {
        if slot.val_addr == 0 {
            continue;
        }
        let n = val.len().min(slot.max_val_len);
        let _ = qemu.write_mem(slot.val_addr as GuestAddr, &val[..n]);
        let _ = qemu.write_mem((slot.val_addr + n as u64) as GuestAddr, &[0u8]);
    }
    if plan.stdin_fuzzable {
        syscalls.net.set_stdin_payload(stdin_bytes);
    }
}

#[derive(Debug, Clone)]
pub struct GuestRegion {
    pub start: u64,
    pub end: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub path: Option<String>,
}

pub fn guest_mappings(qemu: Qemu) -> Vec<GuestRegion> {
    let mut out = Vec::new();
    for m in qemu.mappings() {
        let flags = m.flags();
        let readable = matches!(
            flags,
            libafl_qemu::MmapPerms::Read
                | libafl_qemu::MmapPerms::ReadWrite
                | libafl_qemu::MmapPerms::ReadExecute
                | libafl_qemu::MmapPerms::ReadWriteExecute
        );
        let writable = matches!(
            flags,
            libafl_qemu::MmapPerms::Write
                | libafl_qemu::MmapPerms::ReadWrite
                | libafl_qemu::MmapPerms::WriteExecute
                | libafl_qemu::MmapPerms::ReadWriteExecute
        );
        let executable = matches!(
            flags,
            libafl_qemu::MmapPerms::Execute
                | libafl_qemu::MmapPerms::ReadExecute
                | libafl_qemu::MmapPerms::WriteExecute
                | libafl_qemu::MmapPerms::ReadWriteExecute
        );
        out.push(GuestRegion {
            start: m.start() as u64,
            end: m.end() as u64,
            readable,
            writable,
            executable,
            path: m.path().cloned(),
        });
    }
    if !out.is_empty() {
        return out;
    }

    let gbase = qemu.g2h::<u8>(0) as u64;
    if gbase == 0 {
        return out;
    }
    let gend = gbase.saturating_add(0x1_0000_0000);
    let Ok(maps_txt) = std::fs::read_to_string("/proc/self/maps") else {
        return out;
    };
    for line in maps_txt.lines() {
        let mut parts = line.splitn(6, ' ');
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        let _off = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let path_part = parts.next().map(str::trim).filter(|s| !s.is_empty());

        let Some((s_hex, e_hex)) = range.split_once('-') else { continue };
        let (Ok(hs), Ok(he)) = (u64::from_str_radix(s_hex, 16), u64::from_str_radix(e_hex, 16))
        else {
            continue;
        };
        if he <= gbase || hs >= gend {
            continue;
        }
        let pb = perms.as_bytes();
        let readable = pb.first() == Some(&b'r');
        let writable = pb.get(1) == Some(&b'w');
        let executable = pb.get(2) == Some(&b'x');
        if !readable && !writable && !executable {
            continue;
        }
        let gs = hs.max(gbase) - gbase;
        let ge = he.min(gend) - gbase;
        if ge > gs {
            out.push(GuestRegion {
                start: gs,
                end: ge,
                readable,
                writable,
                executable,
                path: path_part.map(str::to_string),
            });
        }
    }
    out
}

pub fn find_module_base(qemu: Qemu, module_path: &str) -> Option<u64> {
    let needle = Path::new(module_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(module_path);
    for m in guest_mappings(qemu) {
        if let Some(ref p) = m.path {
            if p == module_path || p.ends_with(needle) {
                return Some(m.start);
            }
        }
    }
    None
}

pub fn find_mapped_host_file(qemu: Qemu, needle: &str) -> Option<(u64, PathBuf)> {
    for m in guest_mappings(qemu) {
        if let Some(ref p) = m.path {
            if p.contains(needle) && Path::new(p).is_file() {
                return Some((m.start, PathBuf::from(p)));
            }
        }
    }
    None
}

fn try_install_pending_code_seams(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    invalidate_new: bool,
) {
    if driver.active_seam_start_pc.is_some() {
        return;
    }

    if driver.pending_code_seams.is_empty() {
        if driver.cgi_plan.is_some() {
            let base = if driver.target.is_pie {
                let la = qemu.load_addr() as u64;
                if la == 0 {
                    return;
                }
                la
            } else {
                driver.target.static_base.unwrap_or(0)
            };
            let bin = resolve_target_binary(
                driver.effective_uvf_root.as_deref(),
                &driver.target.binary_path,
            );
            if let Ok(info) = elf_syms::parse_elf(&bin) {
                let rva = info
                    .resolve_rva("main")
                    .unwrap_or_else(|| info.e_entry.saturating_sub(info.base_vaddr));
                let entry_base = if driver.target.is_pie {
                    base
                } else {
                    driver.target.static_base.unwrap_or(info.base_vaddr)
                };
                let entry_pc = entry_base.wrapping_add(rva) & !1;
                driver.active_seam_start_pc = Some(entry_pc);
                if driver.hooked_seam_starts.insert(entry_pc) {
                    qemu.hooks().add_instruction_hooks(
                        data,
                        entry_pc as GuestAddr,
                        on_code_seam_start,
                        invalidate_new,
                    );
                }
            }
        }
        return;
    }
    let want_code_seam = uses_callsite_library_seam(&driver.target)
        || driver.cgi_plan.is_some()
        || driver
            .target
            .snapshot_trigger
            .as_deref()
            .is_some_and(|t| t != "first_recv_return");
    if !want_code_seam {
        return;
    }

    let seams = std::mem::take(&mut driver.pending_code_seams);
    let mut still_pending = Vec::new();
    for seam in seams {
        let mod_path = seam
            .module_path
            .as_deref()
            .or_else(|| {
                if seam.resolves_in.as_deref() == Some("target_library") {
                    driver.target.target_library.as_deref()
                } else {
                    None
                }
            });

        let (base, host_elf_opt): (u64, Option<PathBuf>) = if let Some(mp) = mod_path {
            let Some(b) = find_module_base(qemu, mp) else {
                still_pending.push(seam);
                continue;
            };
            let host = find_mapped_host_file(
                qemu,
                Path::new(mp).file_name().and_then(|s| s.to_str()).unwrap_or(mp),
            )
            .map(|(_, p)| p);
            (b, host)
        } else {
            let host = resolve_target_binary(
                driver.effective_uvf_root.as_deref(),
                &driver.target.binary_path,
            );
            let b = if driver.target.is_pie {
                let la = qemu.load_addr() as u64;
                if la == 0 {
                    still_pending.push(seam);
                    continue;
                }
                la
            } else if let Some(sb) = driver.target.static_base {
                sb
            } else {
                elf_syms::parse_elf(&host).map(|e| e.base_vaddr).unwrap_or(0)
            };
            (b, Some(host))
        };

        let elf_opt = host_elf_opt.and_then(|p| elf_syms::parse_elf(&p).ok());
        let start_rva = seam
            .start_rva
            .or_else(|| elf_opt.as_ref().and_then(|e| e.resolve_rva(&seam.symbol)));
        let Some(srva) = start_rva else {
            continue;
        };
        let start_pc = base.wrapping_add(srva);
        let end_pc = seam.end_rva.map(|er| base.wrapping_add(er));

        let start_key = start_pc & !1;
        driver
            .hooked_seam_configs
            .entry(start_key)
            .or_insert_with(|| (seam, end_pc));
        if driver.hooked_seam_starts.insert(start_key) {
            qemu.hooks().add_instruction_hooks(
                data,
                start_key as GuestAddr,
                on_code_seam_start,
                true,
            );
        }
    }
    driver.pending_code_seams = still_pending;
    if driver.pending_code_seams.is_empty()
        && driver.hooked_seam_configs.is_empty()
        && driver.cgi_plan.is_none()
    {
        driver.syscalls.net.code_seam_mode = false;
    }
}

fn nvram_hooks_has_rvas(h: &NvramHooks) -> bool {
    h.nvram_get_rva.is_some()
        || h.nvram_safe_get_rva.is_some()
        || h.nvram_default_get_rva.is_some()
        || h.nvram_get_int_rva.is_some()
        || h.nvram_set_rva.is_some()
        || h.nvram_match_rva.is_some()
        || h.nvram_unset_rva.is_some()
}

fn resolve_nvram_module_base(qemu: Qemu, driver: &HarnessDriver, hooks: &NvramHooks) -> Option<u64> {
    let module = hooks.module_path.as_deref().or_else(|| {
        match hooks.resolves_in.as_deref() {
            Some("target_library") => driver.target.target_library.as_deref(),
            _ => Some(driver.target.binary_path.as_str()),
        }
    })?;

    if module == driver.target.binary_path.as_str() {
        if driver.target.is_pie {
            let la = qemu.load_addr() as u64;
            if la == 0 {
                None
            } else {
                Some(la)
            }
        } else {
            Some(driver.target.static_base.unwrap_or(0))
        }
    } else {
        find_module_base(qemu, module)
    }
}

fn install_nvram_rvas(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    hooks: &NvramHooks,
    base: u64,
) {
    let entries = [
        (hooks.nvram_get_rva, NvramFn::Get),
        (hooks.nvram_safe_get_rva, NvramFn::SafeGet),
        (hooks.nvram_default_get_rva, NvramFn::DefaultGet),
        (hooks.nvram_get_int_rva, NvramFn::GetInt),
        (hooks.nvram_set_rva, NvramFn::Set),
        (hooks.nvram_match_rva, NvramFn::Match),
        (hooks.nvram_unset_rva, NvramFn::Unset),
    ];
    let mut any = false;
    for (opt_rva, fn_kind) in entries {
        if let Some(rva) = opt_rva {
            let addr = base.wrapping_add(rva) & !1;
            driver.nvram_entries.insert(addr, fn_kind);
            qemu.hooks()
                .add_instruction_hooks(data, addr as GuestAddr, on_nvram_fn_insn, true);
            any = true;
        }
    }
    if any {
        if let Ok(scratch) = qemu.map_private(0, 4096, MmapPerms::ReadWrite) {
            driver.syscalls.enable_mode_b(scratch as u64, 4096);
        }
    }
}

pub fn install_nvram_fn_hooks(qemu: Qemu, driver: &mut HarnessDriver, data: u64) {
    if driver.nvram_hooks_installed {
        return;
    }

    if let Some(hooks) = driver.target.nvram_hooks.clone() {
        if nvram_hooks_has_rvas(&hooks) {
            if let Some(base) = resolve_nvram_module_base(qemu, driver, &hooks) {
                install_nvram_rvas(qemu, driver, data, &hooks, base);
                driver.nvram_hooks_installed = true;
                return;
            }
        }
    }

    let mut needles: Vec<String> = vec!["libnvram".to_string()];
    
    needles.push("libCfm".to_string());
    needles.push("libcommon".to_string());
    needles.push("libtcapi".to_string());
    needles.push("libmib".to_string());
    needles.push("libenvram".to_string());
    
    if let Some(ref lib) = driver.target.target_library {
        if let Some(base) = Path::new(lib).file_name().and_then(|s| s.to_str()) {
            needles.push(base.to_string());
        }
    }
    if let Some(ref hooks) = driver.target.nvram_hooks {
        if let Some(ref mp) = hooks.module_path {
            if let Some(base) = Path::new(mp).file_name().and_then(|s| s.to_str()) {
                needles.push(base.to_string());
            }
        }
    }

    let Some((base, host_path)) = needles.iter().find_map(|n| find_mapped_host_file(qemu, n)) else {
        return;
    };
    let Ok(info) = elf_syms::parse_elf(&host_path) else {
        driver.nvram_hooks_installed = true;
        return;
    };

    let map = [
        ("nvram_get", NvramFn::Get),
        ("nvram_safe_get", NvramFn::SafeGet),
        ("nvram_default_get", NvramFn::DefaultGet),
        ("nvram_get_int", NvramFn::GetInt),
        ("nvram_set", NvramFn::Set),
        ("nvram_match", NvramFn::Match),
        ("nvram_unset", NvramFn::Unset),
        
        ("GetValue", NvramFn::Get),
        ("GetCfmValue", NvramFn::Get),
        ("GetCfmUrlValue", NvramFn::Get),
        ("GetUrlValue", NvramFn::Get),
        ("mib_get_value", NvramFn::Get),
        ("envram_get", NvramFn::Get),
        ("envram_get_value", NvramFn::Get),
        ("bcm_nvram_get", NvramFn::Get),
        
        ("SetCfmValue", NvramFn::Set),
        ("SetCfmUrlValue", NvramFn::Set),
        ("mib_set_value", NvramFn::Set),
        ("envram_set", NvramFn::Set),
        ("envram_set_value", NvramFn::Set),
        ("bcm_nvram_set", NvramFn::Set),
        
        ("mib_unset_value", NvramFn::Unset),
        ("bcm_nvram_unset", NvramFn::Unset),
        
        ("tcapi_get", NvramFn::Get),
        ("tcapi_set", NvramFn::Set),
    ];

    let mut any = false;
    for (sym, fn_kind) in map {
        if let Some(rva) = info.resolve_rva(sym) {
            let addr = base.wrapping_add(rva) & !1;
            driver.nvram_entries.insert(addr, fn_kind);
            qemu.hooks()
                .add_instruction_hooks(data, addr as GuestAddr, on_nvram_fn_insn, true);
            any = true;
            eprintln!("[nvram_hooks] Hooked {sym} at 0x{addr:x} (type: {fn_kind:?})");
        }
    }
    if any {
        eprintln!("[nvram_hooks] Successfully installed hooks from {}", 
                  host_path.display());
        if let Ok(scratch) = qemu.map_private(0, 4096, MmapPerms::ReadWrite) {
            driver.syscalls.enable_mode_b(scratch as u64, 4096);
        }
    }
    driver.nvram_hooks_installed = true;
}

fn install_allocator_hooks_from_symbols(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    invalidate_new: bool,
) -> Option<bool> {
    let mut needles: Vec<String> = Vec::new();
    if driver.target.is_static {
        if let Some(b) = Path::new(&driver.target.binary_path)
            .file_name()
            .and_then(|s| s.to_str())
        {
            needles.push(b.to_string());
        }
    } else {
        if let Some(lp) = driver
            .target
            .allocator_hooks
            .as_ref()
            .and_then(|h| h.libc_path.as_deref())
        {
            if let Some(b) = Path::new(lp).file_name().and_then(|s| s.to_str()) {
                needles.push(b.to_string());
            }
        }
        needles.push("libc.so".to_string());
        needles.push("libc-".to_string());
        needles.push("libuClibc".to_string());
        needles.push("ld-musl".to_string());
        needles.push("libc.musl".to_string());
    }

    let map = [
        ("malloc", Some(AllocFnKind::Malloc)),
        ("calloc", Some(AllocFnKind::Calloc)),
        ("realloc", Some(AllocFnKind::Realloc)),
        ("free", None),
    ];

    let mut saw_libc = false;
    let mut seen_paths = std::collections::HashSet::new();
    for m in guest_mappings(qemu) {
        let Some(ref p) = m.path else {
            continue;
        };
        let host_path = PathBuf::from(p);
        let Some(fname) = host_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let matched = if driver.target.is_static {
            needles.iter().any(|n| fname == n)
        } else {
            needles.iter().any(|n| fname.starts_with(n.as_str()))
        };
        if !matched || !host_path.is_file() || !seen_paths.insert(host_path.clone()) {
            continue;
        }
        let base = m.start;
        saw_libc = true;
        let Ok(info) = elf_syms::parse_elf(&host_path) else {
            continue;
        };
        if info.resolve_rva("malloc").is_none() {
            continue;
        }
        for &(sym, opt_kind) in &map {
            let Some(rva) = info.resolve_rva(sym) else {
                continue;
            };
            let addr = base.wrapping_add(rva) & !1;
            match opt_kind {
                Some(kind) => {
                    driver.alloc_entries.insert(addr, kind);
                    qemu.hooks().add_instruction_hooks(
                        data,
                        addr as GuestAddr,
                        on_alloc_entry_insn,
                        invalidate_new,
                    );
                }
                None => {
                    driver.free_entries.insert(addr);
                    qemu.hooks().add_instruction_hooks(
                        data,
                        addr as GuestAddr,
                        on_free_entry_insn,
                        invalidate_new,
                    );
                }
            }
        }
        driver.oracles.alloc_table.enabled = true;
        driver.alloc_hooks_installed = true;
        return Some(true);
    }

    if saw_libc {
        driver.alloc_hooks_installed = true;
        return Some(false);
    }
    None
}

pub fn install_allocator_hooks(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    allow_dynamic_lookup: bool,
    invalidate_new: bool,
) {
    if driver.alloc_hooks_installed {
        return;
    }
    if !driver.target.is_static {
        if !allow_dynamic_lookup {
            return;
        }
        match install_allocator_hooks_from_symbols(qemu, driver, data, true) {
            Some(true) | None => return,
            Some(false) => {
                if driver
                    .target
                    .allocator_hooks
                    .as_ref()
                    .is_some_and(|h| h.is_usable())
                {
                    driver.alloc_hooks_installed = false;
                }
            }
        }
    }
    if !driver
        .target
        .allocator_hooks
        .as_ref()
        .is_some_and(|h| h.is_usable())
    {
        if allow_dynamic_lookup {
            let _ = install_allocator_hooks_from_symbols(qemu, driver, data, invalidate_new);
        }
        return;
    }
    let hooks = driver.target.allocator_hooks.as_ref().unwrap();

    let targets_libc = hooks.hook_target.as_deref() == Some("libc")
        || uses_dlopen_trampoline(&driver.target)
        || hooks
            .module_path
            .as_deref()
            .is_some_and(|p| p != driver.target.binary_path);

    let base = if targets_libc {
        if !allow_dynamic_lookup {
            return;
        }
        let mod_name = hooks
            .module_path
            .as_deref()
            .or(hooks.libc_path.as_deref())
            .unwrap_or("libc");
        let Some(b) = find_module_base(qemu, mod_name) else {
            return;
        };
        b
    } else if driver.target.is_pie {
        if !allow_dynamic_lookup {
            return;
        }
        let la = qemu.load_addr() as u64;
        if la == 0 {
            return;
        }
        la
    } else {
        driver.target.static_base.unwrap_or(0)
    };

    let entries = [
        (hooks.malloc_rva, Some(AllocFnKind::Malloc)),
        (hooks.calloc_rva, Some(AllocFnKind::Calloc)),
        (hooks.realloc_rva, Some(AllocFnKind::Realloc)),
        (hooks.free_rva, None),
    ];

    for (opt_rva, opt_kind) in entries {
        let Some(rva) = opt_rva else {
            continue;
        };
        let addr = base.wrapping_add(rva) & !1;
        if let Some(kind) = opt_kind {
            driver.alloc_entries.insert(addr, kind);
            qemu.hooks().add_instruction_hooks(
                data,
                addr as GuestAddr,
                on_alloc_entry_insn,
                invalidate_new,
            );
        } else {
            driver.free_entries.insert(addr);
            qemu.hooks().add_instruction_hooks(
                data,
                addr as GuestAddr,
                on_free_entry_insn,
                invalidate_new,
            );
        }
    }
    driver.alloc_hooks_installed = true;
}

pub extern "C" fn pre_syscall_hook(
    data: u64,
    sys_num: i32,
    a0: GuestAddr,
    a1: GuestAddr,
    a2: GuestAddr,
    a3: GuestAddr,
    a4: GuestAddr,
    a5: GuestAddr,
    _a6: GuestAddr,
    _a7: GuestAddr,
) -> SyscallHookResult {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    let qemu = unsafe { Qemu::get_unchecked() };
    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    let pc = qemu.read_reg(Regs::Pc).map(|v| v as u64).unwrap_or(0);
    driver.last_pc = pc;

    if sys_num == driver.syscalls.abi.ioctl
        && (a0 as i32) == -1
        && (a1 as u64) == FFTR_IOCTL_MAGIC
        && (a2 as u64) != 0
    {
        let mut raw = [0u8; 40];
        if qemu.read_mem(a2, &mut raw).is_ok() {
            if let Some(meta) = TrampolineMeta::decode(&raw, driver.arch.is_little_endian()) {
                return handle_trampoline_handshake(qemu, driver, data, meta);
            }
        }
    }

    if sys_num == driver.syscalls.abi.brk && (a0 as u64) == 0 {
        driver
            .syscalls
            .daemon
            .seed_brk_if_unset(qemu.get_brk() as u64);
    }

    if sys_num == driver.syscalls.abi.mmap2 || sys_num == driver.syscalls.abi.munmap {
        if let Some(t) = driver.cow_tracker {
            unsafe {
                (*t).mmap_event = true;
            }
        }
    }

    let action = driver.syscalls.handle_syscall(
        &qmem,
        &mut driver.oracles,
        pc,
        sys_num,
        a0 as u64,
        a1 as u64,
        a2 as u64,
        a3 as u64,
        a4 as u64,
        a5 as u64,
    );

    if let Some(ref v) = driver.oracles.first_verdict {
        match driver.mode {
            DriverMode::SingleShot => {
                driver.done.store(true, Ordering::SeqCst);
                let verdict =
                    verdict_from_oracle(qemu, &driver.target.binary_path, v, driver.entered_funcs.clone());
                emit_verdict_once(&driver.verdict_emitted, &verdict);
                cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
                process::exit(0);
            }
            DriverMode::TraceOut | DriverMode::FuzzIter | DriverMode::FuzzBootstrap => {
                driver.iteration_done = true;
                if let Some(cpu) = qemu.current_cpu() {
                    cpu.trigger_breakpoint();
                }
                return SyscallHookResult::Skip(0);
            }
        }
    }

    match action {
        SyscallAction::Run => SyscallHookResult::Run,
        SyscallAction::Skip(retval) => SyscallHookResult::Skip(retval as GuestAddr),
        SyscallAction::SnapshotAndInject { buf_addr, max_len } => {
            handle_snapshot_and_inject(qemu, driver, data, buf_addr, max_len)
        }
        SyscallAction::EndIteration => {
            if !driver.end_iteration_hit {
                driver.end_iteration_hit = true;
                return SyscallHookResult::Skip(0);
            }
            finish_guest_iteration(qemu, driver, 0)
        }
        SyscallAction::GuestExit(code) => finish_guest_iteration(qemu, driver, code),
    }
}

fn handle_trampoline_handshake(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    meta: TrampolineMeta,
) -> SyscallHookResult {
    driver
        .syscalls
        .daemon
        .seed_brk_if_unset(qemu.get_brk() as u64);
    install_allocator_hooks(qemu, driver, data, true, true);
    install_nvram_fn_hooks(qemu, driver, data);

    let seam_cap = driver
        .target
        .candidate_seams
        .first()
        .and_then(|s| s.max_input_len)
        .unwrap_or(meta.max_len);
    let max_len = meta.max_len.min(seam_cap);

    match driver.mode {
        DriverMode::FuzzBootstrap => {
            driver.captured_seam = Some(CapturedSeam {
                kind: SeamKind::TrampolineIoctl { meta },
                seam_pc: 0,
                buf_addr: meta.buf_ptr,
                max_len,
            });
            driver.pending_bootstrap_stop = true;
            SyscallHookResult::Skip(0)
        }
        DriverMode::SingleShot | DriverMode::TraceOut => {
            let n = driver.input.len().min(max_len);
            if n > 0 {
                let _ = qemu.write_mem(meta.buf_ptr as GuestAddr, &driver.input[..n]);
            }
            if n < meta.max_len {
                let _ = qemu.write_mem((meta.buf_ptr + n as u64) as GuestAddr, &[0u8]);
            }
            driver.input_injected = true;
            if driver.mode == DriverMode::TraceOut {
                driver.trace_active = true;
            }
            driver.oracles.begin_iteration(n);
            driver.oracles.alloc_table.enable_validation();
            SyscallHookResult::Skip(n as GuestAddr)
        }
        DriverMode::FuzzIter => SyscallHookResult::Skip(0),
    }
}

fn handle_snapshot_and_inject(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    data: u64,
    buf_addr: u64,
    max_len: usize,
) -> SyscallHookResult {
    driver
        .syscalls
        .daemon
        .seed_brk_if_unset(qemu.get_brk() as u64);
    install_allocator_hooks(qemu, driver, data, true, true);
    install_nvram_fn_hooks(qemu, driver, data);

    match driver.mode {
        DriverMode::FuzzBootstrap => {
            driver.captured_seam = Some(CapturedSeam {
                kind: SeamKind::SyscallIngress,
                seam_pc: 0,
                buf_addr,
                max_len,
            });
            driver.pending_bootstrap_stop = true;
            SyscallHookResult::Skip(0)
        }
        DriverMode::SingleShot | DriverMode::TraceOut => {
            let n = driver.input.len().min(max_len);
            if n > 0 {
                if let Err(e) = qemu.write_mem(buf_addr as GuestAddr, &driver.input[..n]) {
                    eprintln!("[engine] failed injecting {n} bytes at 0x{buf_addr:x}: {e:?}");
                    return SyscallHookResult::Skip((-libc::EFAULT) as GuestAddr);
                }
            }
            driver.input_injected = true;
            if driver.mode == DriverMode::TraceOut {
                driver.trace_active = true;
            }
            driver.oracles.begin_iteration(n);
            driver.oracles.alloc_table.enable_validation();
            SyscallHookResult::Skip(n as GuestAddr)
        }
        DriverMode::FuzzIter => SyscallHookResult::Skip(0),
    }
}

fn finish_guest_iteration(qemu: Qemu, driver: &mut HarnessDriver, code: i32) -> SyscallHookResult {
    driver.guest_exit_code = Some(code);
    driver.iteration_done = true;
    match driver.mode {
        DriverMode::SingleShot => {
            driver.done.store(true, Ordering::SeqCst);
            let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
            let _ = driver.oracles.finalize_iteration(&qmem, driver.last_pc);
            let verdict = if let Some(ref v) = driver.oracles.first_verdict {
                verdict_from_oracle(qemu, &driver.target.binary_path, v, driver.entered_funcs.clone())
            } else {
                clean_verdict(driver.guest_exit_code, driver.entered_funcs.clone())
            };
            emit_verdict_once(&driver.verdict_emitted, &verdict);
            cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
            process::exit(0);
        }
        DriverMode::TraceOut | DriverMode::FuzzIter | DriverMode::FuzzBootstrap => {
            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint();
            }
            SyscallHookResult::Skip(code as GuestAddr)
        }
    }
}

pub fn default_qemu_cpu(arch: &str) -> Option<&'static str> {
    match arch {
        "arm" | "armeb" => Some("cortex-a9"),
        "arm64" | "aarch64" => Some("cortex-a57"),
        "mips" | "mipsel" => Some("24Kc"),
        "i386" => Some("pentium2"),
        "x86_64" | "amd64" => Some("qemu64"),
        "powerpc" | "ppc" => Some("ppc32"),
        _ => None,
    }
}

pub fn resolve_target_binary(uvf_root: Option<&Path>, binary_path: &str) -> PathBuf {
    if let Some(root) = uvf_root {
        if root.is_dir() {
            if let Ok(p) = rootfs::resolve_uvf_confined(root, binary_path) {
                if p.exists() {
                    return p;
                }
            }
            let candidate = root.join(binary_path.trim_start_matches('/'));
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from(binary_path)
}

pub fn build_qemu_args(
    target: &TargetConfig,
    effective_uvf_root: Option<&Path>,
    arch: Arch,
    cgi_plan: Option<&CgiEnvPlan>,
    seed_file_for_trampoline: Option<&Path>,
) -> Result<Vec<String>, String> {
    let cpu: String = match target.qemu_cpu.as_deref() {
        Some(explicit) => explicit.to_string(),
        None => default_qemu_cpu(&target.arch)
            .ok_or_else(|| {
                format!(
                    "no pinned QEMU CPU model for architecture '{}'; refusing a silent cortex-a9 fallback",
                    target.arch
                )
            })?
            .to_string(),
    };
    if cpu.as_str() == "host" {
        return Err("Refusing qemu_cpu == 'host'; deterministic pinned CPU required".to_string());
    }

    let mut args = vec![
        "firmfuzz-engine".to_string(),
        "-cpu".to_string(),
        cpu,
    ];

    if let Some(root) = effective_uvf_root {
        if root.is_dir() {
            let root_str = root.to_string_lossy().into_owned();
            args.push("-L".to_string());
            args.push(root_str.clone());
            let ld_path = target.build_ld_library_path(&root_str);
            if !ld_path.is_empty() {
                args.push("-E".to_string());
                args.push(format!("LD_LIBRARY_PATH={ld_path}"));
            }
        }
    }

    if let Some(plan) = cgi_plan {
        for kv in plan.qemu_env_pairs() {
            args.push("-E".to_string());
            args.push(kv);
        }
    }

    if cgi_plan.is_some() {
        if let Some(ref cgi) = target.cgi_config {
            if let Some(ref alias) = cgi.entry_argv0 {
                args.push("-0".to_string());
                args.push(alias.clone());
            } else if let Some(alias) = target.argv0_aliases.first() {
                args.push("-0".to_string());
                args.push(alias.clone());
            }
        }
    } else if let Some(alias) = target.argv0_aliases.first() {
        args.push("-0".to_string());
        args.push(alias.clone());
    }

    if uses_dlopen_trampoline(target) {
        let trampoline = find_trampoline_binary(arch)?;
        let (lib_path, spec) = trampoline_lib_and_spec(target)?;
        let resolved_lib = if let Some(root) = effective_uvf_root {
            if root.is_dir() {
                let host_lib = resolve_target_binary(Some(root), &lib_path);
                if host_lib.exists() {
                    host_lib.to_string_lossy().into_owned()
                } else {
                    lib_path
                }
            } else {
                lib_path
            }
        } else {
            lib_path
        };
        let seed_arg = seed_file_for_trampoline
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "none".to_string());
        args.push(trampoline.to_string_lossy().into_owned());
        args.push(resolved_lib);
        args.push(spec);
        args.push(seed_arg);
    } else {
        let bin_path = resolve_target_binary(effective_uvf_root, &target.binary_path);
        if !bin_path.exists() {
            return Err(format!("Target binary not found at {}", bin_path.display()));
        }
        args.push(bin_path.to_string_lossy().into_owned());
        args.extend(target.argv.iter().cloned());
    }

    Ok(args)
}

pub fn normalize_overlay_module_path(path: &str) -> String {
    if let Some(idx) = path.find("/uvf_overlay_") {
        let after = &path[idx + "/uvf_overlay_".len()..];
        if let Some(slash) = after.find('/') {
            let pid_part = &after[..slash];
            if !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()) {
                return format!("/{}", &after[slash + 1..]);
            }
        }
    }
    path.to_string()
}

pub fn normalize_overlay_module_path_with_root(path: &str, uvf_root: Option<&Path>) -> String {
    if let Some(root) = uvf_root {
        if let Ok(rel) = Path::new(path).strip_prefix(root) {
            return format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        }
    }
    normalize_overlay_module_path(path)
}

pub fn resolve_pc_module(
    qemu: Qemu,
    pc: u64,
    fallback_module: &str,
) -> (Option<String>, Option<String>) {
    if pc == 0 {
        return (None, None);
    }
    let maps = guest_mappings(qemu);
    for m in &maps {
        if pc >= m.start && pc < m.end {
            let module = m
                .path
                .as_deref()
                .map(normalize_overlay_module_path)
                .unwrap_or_else(|| fallback_module.to_string());
            let mod_base = m
                .path
                .as_ref()
                .and_then(|p| maps.iter().find(|r| r.path.as_ref() == Some(p)).map(|r| r.start))
                .unwrap_or(m.start);
            let rva = pc.saturating_sub(mod_base);
            return (Some(module), Some(format!("0x{rva:x}")));
        }
    }
    (Some(fallback_module.to_string()), Some(format!("0x{pc:x}")))
}

pub fn list_mapped_modules(qemu: Qemu) -> Vec<(Option<String>, u64, u64)> {
    guest_mappings(qemu)
        .into_iter()
        .map(|m| (m.path.as_deref().map(normalize_overlay_module_path), m.start, m.end))
        .collect()
}

pub fn capture_registers(qemu: Qemu) -> (u64, u64, u64) {
    let pc = qemu.read_reg(Regs::Pc).map(|v| v as u64).unwrap_or(0);
    let sp = qemu.read_reg(Regs::Sp).map(|v| v as u64).unwrap_or(0);
    let ra = qemu.read_return_address().map(|v| v as u64).unwrap_or(0);
    (pc, sp, ra)
}

pub fn run_single_shot(
    manifest_path: &Path,
    target_id: &str,
    input_path: &Path,
    timeout_ms: u64,
    uvf_overlay: Option<&Path>,
) -> Result<i32, String> {
    let input = fs::read(input_path)
        .map_err(|e| format!("Failed reading input {}: {e}", input_path.display()))?;

    let mut manifest = Manifest::load(manifest_path)?;
    crate::known_target_overrides::apply(&mut manifest, target_id);
    let target = manifest.target_by_id(target_id)?.clone();
    let nvram_defaults = manifest.load_nvram_defaults();
    let effective_uvf =
        prepare_effective_uvf_root_with_override(&manifest, &std::env::temp_dir(), uvf_overlay)?;
    let owned_overlay = effective_uvf.owned_overlay_path().map(Path::to_path_buf);
    let mut driver = Box::new(HarnessDriver::new(
        DriverMode::SingleShot,
        target.clone(),
        effective_uvf.to_path_buf(),
        nvram_defaults,
        input,
        false,
    )?);
    driver.owned_uvf_overlay = owned_overlay.clone();

    let qemu_args = build_qemu_args(
        &target,
        effective_uvf.as_deref(),
        driver.arch,
        driver.cgi_plan.as_ref(),
        Some(input_path),
    )?;

    let qemu = Qemu::init(&qemu_args).map_err(|e| format!("Qemu::init failed: {e}"))?;
    unsafe {
        qemu.set_target_crash_handling(&TargetSignalHandling::ReturnToHarness);
    }
    qemu.force_dfl();

    let done = Arc::clone(&driver.done);
    let verdict_emitted = Arc::clone(&driver.verdict_emitted);

    let driver_ptr = (&raw mut *driver) as u64;
    qemu.hooks()
        .add_pre_syscall_hook(driver_ptr, pre_syscall_hook);
    qemu.hooks().add_block_hooks(
        driver_ptr,
        Some(block_gen_cb),
        Some(block_post_gen_cb),
        Some(block_exec_cb),
    );
    install_allocator_hooks(qemu, &mut driver, driver_ptr, false, false);
    try_install_pending_code_seams(qemu, &mut driver, driver_ptr, false);

    let effective_timeout_ms = timeout_ms
        .saturating_add(crate::known_target_overrides::min_bootstrap_timeout_ms(&target.id));
    let done_watchdog = Arc::clone(&done);
    let emitted_watchdog = Arc::clone(&verdict_emitted);
    let overlay_watchdog = owned_overlay;
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(effective_timeout_ms));
        if !done_watchdog.load(Ordering::SeqCst) {
            let verdict = empty_verdict("timeout", None, Vec::new());
            emit_verdict_once(&emitted_watchdog, &verdict);
            cleanup_overlay_dir(overlay_watchdog.as_deref());
            process::exit(124);
        }
    });

    driver.syscalls.daemon.snapshot_protected_host_fds();

    let exit_res = loop {
        let r = unsafe { qemu.run() };
        let divert = driver.synthetic_divert;
        driver.synthetic_divert = false;
        if divert
            && driver.oracles.first_verdict.is_none()
            && matches!(r, Ok(QemuExitReason::Breakpoint(_)))
        {
            continue;
        }
        break r;
    };
    done.store(true, Ordering::SeqCst);

    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    if driver.oracles.first_verdict.is_none()
        && matches!(
            exit_res,
            Ok(QemuExitReason::End(_)) | Ok(QemuExitReason::Breakpoint(_)) | Ok(QemuExitReason::SyncExit)
        )
    {
        let _ = driver.oracles.finalize_iteration(&qmem, driver.last_pc);
    }

    let verdict = if let Some(ref v) = driver.oracles.first_verdict {
        verdict_from_oracle(qemu, &target.binary_path, v, driver.entered_funcs.clone())
    } else {
        match exit_res {
            Ok(QemuExitReason::Crash) => {
                let pc = qemu
                    .read_reg(Regs::Pc)
                    .map(|v| v as u64)
                    .unwrap_or(driver.last_pc);
                os_signal_crash_single_shot(
                    qemu,
                    &driver,
                    &target.binary_path,
                    pc,
                    driver.entered_funcs.clone(),
                )
            }
            Ok(QemuExitReason::Timeout) => {
                empty_verdict("timeout", None, driver.entered_funcs.clone())
            }
            Ok(QemuExitReason::End(_))
            | Ok(QemuExitReason::Breakpoint(_))
            | Ok(QemuExitReason::SyncExit) => {
                clean_verdict(driver.guest_exit_code, driver.entered_funcs.clone())
            }
            Err(e) => {
                eprintln!("[single-shot] QEMU exit error: {e:?}");
                empty_verdict("error", driver.guest_exit_code, driver.entered_funcs.clone())
            }
        }
    };

    emit_verdict_once(&verdict_emitted, &verdict);
    cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
    Ok(0)
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd-length hex payload".to_string());
    }
    let hex_val = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex byte: {b:#x}")),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((hex_val(pair[0])? << 4) | hex_val(pair[1])?);
    }
    Ok(out)
}

pub fn run_batch_replay(
    manifest_path: &Path,
    target_id: &str,
    bootstrap_input_path: Option<&Path>,
    timeout_ms: u64,
    bootstrap_timeout_ms: Option<u64>,
    uvf_overlay: Option<&Path>,
) -> Result<i32, String> {
    use std::io::{BufRead, Write};

    let mut manifest = Manifest::load(manifest_path)?;
    crate::known_target_overrides::apply(&mut manifest, target_id);
    let target = manifest.target_by_id(target_id)?.clone();
    let nvram_defaults = manifest.load_nvram_defaults();

    let effective_uvf =
        prepare_effective_uvf_root_with_override(&manifest, &std::env::temp_dir(), uvf_overlay)?;
    let owned_overlay = effective_uvf.owned_overlay_path().map(Path::to_path_buf);

    let bootstrap_seed = bootstrap_input_path
        .and_then(|p| fs::read(p).ok())
        .unwrap_or_else(|| b"GET / HTTP/1.0\r\n\r\n".to_vec());

    let mut driver = Box::new(HarnessDriver::new(
        DriverMode::FuzzBootstrap,
        target.clone(),
        effective_uvf.to_path_buf(),
        nvram_defaults,
        bootstrap_seed,
        false,
    )?);
    driver.owned_uvf_overlay = owned_overlay;

    let qemu_args = build_qemu_args(
        &target,
        effective_uvf.as_deref(),
        driver.arch,
        driver.cgi_plan.as_ref(),
        bootstrap_input_path,
    )?;

    let qemu = match Qemu::init(&qemu_args) {
        Ok(q) => q,
        Err(e) => {
            cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
            return Err(format!("Qemu::init failed: {e}"));
        }
    };
    let driver_ptr = (&raw mut *driver) as u64;

    let boot_ms = bootstrap_timeout_ms.unwrap_or_else(|| {
        timeout_ms
            .max(10_000)
            .max(crate::known_target_overrides::min_bootstrap_timeout_ms(&target.id))
    });
    let mut snap = match snapshot::capture_seam_snapshot(
        qemu,
        &mut driver,
        driver_ptr,
        Duration::from_millis(boot_ms),
    ) {
        Ok(s) => s,
        Err(e) => {
            cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
            return Err(e);
        }
    };

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(out, "{{\"batch_ready\":true}}");
    let _ = out.flush();

    let stdin = std::io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(raw_line) = line_res else {
            break;
        };
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "QUIT" {
            break;
        }
        let payload = if let Some(hex_str) = line.strip_prefix("hex:") {
            match decode_hex_bytes(hex_str) {
                Ok(b) => b,
                Err(e) => {
                    let v = empty_verdict("error", None, Vec::new());
                    eprintln!("[batch-replay] bad hex line: {e}");
                    if let Ok(s) = serde_json::to_string(&v) {
                        let _ = writeln!(out, "{s}");
                        let _ = out.flush();
                    }
                    continue;
                }
            }
        } else if let Some(path_str) = line.strip_prefix("file:") {
            match fs::read(path_str) {
                Ok(b) => b,
                Err(e) => {
                    let v = empty_verdict("error", None, Vec::new());
                    eprintln!("[batch-replay] failed reading {path_str}: {e}");
                    if let Ok(s) = serde_json::to_string(&v) {
                        let _ = writeln!(out, "{s}");
                        let _ = out.flush();
                    }
                    continue;
                }
            }
        } else {
            continue;
        };

        let outcome =
            snapshot::run_persistent_iteration(qemu, &mut snap, &mut driver, &payload, timeout_ms);
        let verdict = match outcome {
            snapshot::IterOutcome::Defect(v) => {
                verdict_from_oracle(qemu, &target.binary_path, &v, Vec::new())
            }
            snapshot::IterOutcome::Timeout => empty_verdict("timeout", None, Vec::new()),
            snapshot::IterOutcome::Clean => clean_verdict(driver.guest_exit_code, Vec::new()),
            snapshot::IterOutcome::Error(e) => {
                eprintln!("[batch-replay] iteration error: {e}");
                empty_verdict("error", driver.guest_exit_code, Vec::new())
            }
        };
        if let Ok(s) = serde_json::to_string(&verdict) {
            let _ = writeln!(out, "{s}");
            let _ = out.flush();
        }
    }

    cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
    Ok(0)
}

#[cfg(test)]
mod ldm_ret_tests {
    use super::*;

    fn classify_arm_word(word: u32) -> Option<RetTargetKind> {
        let cs = Capstone::new()
            .arm()
            .mode(capstone::arch::arm::ArchMode::Arm)
            .endian(capstone::Endian::Little)
            .detail(true)
            .build()
            .unwrap();
        let bytes = word.to_le_bytes();
        let insns = cs.disasm_all(&bytes, 0x1000).unwrap();
        let insn = insns.iter().next().unwrap();
        let (_, _, ret_kind, _, _) = classify_insn(&cs, insn, "arm");
        ret_kind
    }

    #[test]
    fn arm_ldm_variants_resolve_base_and_offset() {
        assert_eq!(
            classify_arm_word(0xe91b_aff0),
            Some(RetTargetKind::RegMemOffset {
                reg_idx: 11,
                offset: -4,
            })
        );
        assert_eq!(
            classify_arm_word(0xe8bd_8010),
            Some(RetTargetKind::StackOffset(4))
        );
        assert_eq!(
            classify_arm_word(0xe99d_8010),
            Some(RetTargetKind::StackOffset(8))
        );
        assert_eq!(
            classify_arm_word(0xe81b_8010),
            Some(RetTargetKind::RegMemOffset {
                reg_idx: 11,
                offset: 0,
            })
        );
    }

    #[test]
    fn normalize_overlay_module_path_strips_ephemeral_pid_dir() {
        assert_eq!(
            normalize_overlay_module_path("/tmp/uvf_overlay_150442/lib/libc.so.0"),
            "/lib/libc.so.0"
        );
        assert_eq!(
            normalize_overlay_module_path("/scratch/out/uvf_overlay_987/bin/httpd"),
            "/bin/httpd"
        );
        assert_eq!(
            normalize_overlay_module_path("/usr/lib/libfoo.so"),
            "/usr/lib/libfoo.so"
        );
        assert_eq!(
            normalize_overlay_module_path_with_root(
                "/tmp/one_hour_run/_replay_ov/lib/libc.so.0",
                Some(Path::new("/tmp/one_hour_run/_replay_ov"))
            ),
            "/lib/libc.so.0"
        );
    }
}
