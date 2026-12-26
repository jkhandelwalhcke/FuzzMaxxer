use super::{
    block_exec_cb, block_gen_cb, block_post_gen_cb, guest_mappings, install_allocator_hooks,
    pre_syscall_hook, try_install_pending_code_seams, write_named_reg, write_ret_reg_value,
    CapturedSeam, HarnessDriver, QemuGuestMem, SeamKind,
};
use crate::harness::apply_cgi_payload_guest;
use crate::oracles::{OracleVerdict, SnapshotResettable};
use libafl_qemu::{GuestAddr, Qemu, QemuExitReason, Regs, TargetSignalHandling};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

const PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = !(PAGE_SIZE as u64 - 1);
const BITMAP_32_PAGES: usize = 1 << 20;

pub struct CowDirtyTracker {
    pub active: bool,
    pub mmap_event: bool,
    bitmap_32: Vec<u8>,
    high_dirty: HashSet<u64>,
    dirty_pages: Vec<u64>,
}

impl CowDirtyTracker {
    pub fn new() -> Self {
        Self {
            active: false,
            mmap_event: false,
            bitmap_32: vec![0u8; BITMAP_32_PAGES],
            high_dirty: HashSet::new(),
            dirty_pages: Vec::with_capacity(256),
        }
    }

    #[inline(always)]
    pub fn mark_page(&mut self, page_addr: u64) {
        if !self.active {
            return;
        }
        let idx = (page_addr >> 12) as usize;
        if idx < self.bitmap_32.len() {
            if self.bitmap_32[idx] == 0 {
                self.bitmap_32[idx] = 1;
                self.dirty_pages.push(page_addr);
            }
        } else if self.high_dirty.insert(page_addr) {
            self.dirty_pages.push(page_addr);
        }
    }

    #[inline(always)]
    pub fn mark_range(&mut self, addr: u64, len: usize) {
        if !self.active || len == 0 {
            return;
        }
        let start = addr & PAGE_MASK;
        let end = addr.saturating_add(len as u64 - 1) & PAGE_MASK;
        let mut p = start;
        loop {
            self.mark_page(p);
            if p == end {
                break;
            }
            p = p.saturating_add(PAGE_SIZE as u64);
        }
    }

    pub fn take_dirty(&mut self) -> Vec<u64> {
        for &p in &self.dirty_pages {
            let idx = (p >> 12) as usize;
            if idx < self.bitmap_32.len() {
                self.bitmap_32[idx] = 0;
            }
        }
        self.high_dirty.clear();
        std::mem::take(&mut self.dirty_pages)
    }
}

unsafe extern "C" fn cow_write_1(data: u64, _id: u64, _pc: GuestAddr, addr: GuestAddr) {
    let t = unsafe { &mut *(data as *mut CowDirtyTracker) };
    t.mark_page((addr as u64) & PAGE_MASK);
}
unsafe extern "C" fn cow_write_2(data: u64, _id: u64, _pc: GuestAddr, addr: GuestAddr) {
    let t = unsafe { &mut *(data as *mut CowDirtyTracker) };
    t.mark_range(addr as u64, 2);
}
unsafe extern "C" fn cow_write_4(data: u64, _id: u64, _pc: GuestAddr, addr: GuestAddr) {
    let t = unsafe { &mut *(data as *mut CowDirtyTracker) };
    t.mark_range(addr as u64, 4);
}
unsafe extern "C" fn cow_write_8(data: u64, _id: u64, _pc: GuestAddr, addr: GuestAddr) {
    let t = unsafe { &mut *(data as *mut CowDirtyTracker) };
    t.mark_range(addr as u64, 8);
}
unsafe extern "C" fn cow_write_n(
    data: u64,
    _id: u64,
    _pc: GuestAddr,
    addr: GuestAddr,
    size: usize,
) {
    let t = unsafe { &mut *(data as *mut CowDirtyTracker) };
    t.mark_range(addr as u64, size);
}

pub struct CowSnapshot {
    saved_pages: HashMap<u64, Box<[u8; PAGE_SIZE]>>,
    saved_regions: Vec<(u64, u64)>,
    reset_count: u64,
    pub tracker: Box<CowDirtyTracker>,
    hook_installed: bool,
    snap_sigmask: libc::sigset_t,
    has_sigmask: bool,
}

impl CowSnapshot {
    pub fn new() -> Self {
        Self {
            saved_pages: HashMap::with_capacity(512),
            saved_regions: Vec::with_capacity(64),
            reset_count: 0,
            tracker: Box::new(CowDirtyTracker::new()),
            hook_installed: false,
            snap_sigmask: unsafe { std::mem::zeroed() },
            has_sigmask: false,
        }
    }

    pub fn tracker_ptr(&mut self) -> *mut CowDirtyTracker {
        &raw mut *self.tracker
    }

    pub fn capture(&mut self, qemu: Qemu) {
        self.saved_pages.clear();
        self.saved_regions.clear();
        self.reset_count = 0;

        for m in guest_mappings(qemu) {
            let start = m.start & PAGE_MASK;
            let end = m.end.saturating_add(PAGE_SIZE as u64 - 1) & PAGE_MASK;
            if end > start {
                self.saved_regions.push((start, end));
            }

            if !m.writable {
                continue;
            }
            let raw_end = m.end;
            let mut addr = start;
            while addr < raw_end {
                let mut page = Box::new([0u8; PAGE_SIZE]);
                if qemu.read_mem(addr as GuestAddr, page.as_mut()).is_ok() {
                    self.saved_pages.insert(addr, page);
                }
                addr = addr.saturating_add(PAGE_SIZE as u64);
            }
        }

        self.saved_regions.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.saved_regions.len());
        for (s, e) in self.saved_regions.drain(..) {
            if e <= s {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.saved_regions = merged;

        if !self.hook_installed {
            let ptr = (&raw mut *self.tracker) as u64;
            qemu.hooks().add_write_hooks(
                ptr,
                None,
                Some(cow_write_1),
                Some(cow_write_2),
                Some(cow_write_4),
                Some(cow_write_8),
                Some(cow_write_n),
            );
            qemu.flush_jit();
            self.hook_installed = true;
        }
        self.tracker.take_dirty();
        self.tracker.active = false;
        let rc = unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut self.snap_sigmask)
        };
        self.has_sigmask = rc == 0;
    }

    fn unmap_post_snapshot_regions(&self, qemu: Qemu) -> Vec<(u64, u64)> {
        let mut post_regions: Vec<(u64, u64)> = Vec::new();
        for m in guest_mappings(qemu) {
            let start = m.start & PAGE_MASK;
            let end = m.end.saturating_add(PAGE_SIZE as u64 - 1) & PAGE_MASK;
            if end > start {
                post_regions.push((start, end));
            }
        }

        let mut to_unmap: Vec<(u64, u64)> = Vec::new();
        for (cur_start, cur_end) in post_regions {
            let mut pos = cur_start;
            for &(s, e) in &self.saved_regions {
                if e <= pos {
                    continue;
                }
                if s >= cur_end {
                    break;
                }
                if s > pos {
                    to_unmap.push((pos, s));
                }
                pos = pos.max(e);
                if pos >= cur_end {
                    break;
                }
            }
            if pos < cur_end {
                to_unmap.push((pos, cur_end));
            }
        }

        let mut unmapped: Vec<(u64, u64)> = Vec::with_capacity(to_unmap.len());
        for (seg_start, seg_end) in to_unmap {
            if let Ok(len) = usize::try_from(seg_end - seg_start) {
                if len > 0 && qemu.unmap(seg_start as GuestAddr, len).is_ok() {
                    unmapped.push((seg_start, seg_end));
                }
            }
        }
        unmapped
    }

    pub fn reset(&mut self, qemu: Qemu) {
        self.tracker.active = false;
        if self.has_sigmask {
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &self.snap_sigmask, std::ptr::null_mut());
            }
        }
        let dirty = self.tracker.take_dirty();
        let mmap_changed = self.tracker.mmap_event;
        self.tracker.mmap_event = false;
        let mut unsaved_dirty: Vec<u64> = Vec::new();

        for page_addr in dirty {
            if let Some(orig) = self.saved_pages.get(&page_addr) {
                let _ = qemu.write_mem(page_addr as GuestAddr, orig.as_ref());
            } else {
                unsaved_dirty.push(page_addr);
            }
        }

        self.reset_count = self.reset_count.wrapping_add(1);
        if !unsaved_dirty.is_empty() || mmap_changed || (self.reset_count & 0xff) == 0 {
            let unmapped = self.unmap_post_snapshot_regions(qemu);
            if !unsaved_dirty.is_empty() {
                let zeros = [0u8; PAGE_SIZE];
                for page_addr in unsaved_dirty {
                    let was_unmapped = unmapped
                        .iter()
                        .any(|&(s, e)| page_addr >= s && page_addr < e);
                    if was_unmapped {
                        continue;
                    }
                    let in_baseline = self
                        .saved_regions
                        .iter()
                        .any(|&(s, e)| page_addr >= s && page_addr < e);
                    if in_baseline {
                        continue;
                    }
                    let _ = qemu.write_mem(page_addr as GuestAddr, &zeros);
                }
            }
        }
    }
}

pub struct PersistentSnapshot {
    pub cpu_state: libafl_qemu::sys::CPUArchState,
    pub seam: CapturedSeam,
    pub cow: CowSnapshot,
    pub snap_brk: u64,
}

#[derive(Debug, Clone)]
pub enum IterOutcome {
    Clean,
    Defect(OracleVerdict),
    Timeout,
    Error(String),
}

pub fn capture_seam_snapshot(
    qemu: Qemu,
    driver: &mut HarnessDriver,
    driver_ptr: u64,
    bootstrap_timeout: Duration,
) -> Result<PersistentSnapshot, String> {
    unsafe {
        qemu.set_target_crash_handling(&TargetSignalHandling::ReturnToHarness);
    }
    qemu.force_dfl();

    qemu.hooks()
        .add_pre_syscall_hook(driver_ptr, pre_syscall_hook);
    qemu.hooks().add_block_hooks(
        driver_ptr,
        Some(block_gen_cb),
        Some(block_post_gen_cb),
        Some(block_exec_cb),
    );
    install_allocator_hooks(qemu, driver, driver_ptr, false, false);
    try_install_pending_code_seams(qemu, driver, driver_ptr, false);

    driver.syscalls.daemon.snapshot_protected_host_fds();

    let started = Instant::now();
    driver.iter_deadline = Some(started + bootstrap_timeout);
    driver.iter_timed_out = false;
    driver.tb_tick = 0;

    loop {
        if driver.iter_timed_out || started.elapsed() > bootstrap_timeout {
            driver.iter_deadline = None;
            driver.iter_timed_out = false;
            return Err("Bootstrap timed out before reaching snapshot seam".to_string());
        }
        let exit_res = unsafe { qemu.run() };
        if let Some(mut seam) = driver.captured_seam.take() {
            driver.iter_deadline = None;
            driver.iter_timed_out = false;
            if matches!(seam.kind, SeamKind::CodeSeam { .. })
                && seam.buf_addr == 0
                && driver.cgi_plan.is_none()
            {
                return Err(
                    "Code seam input buffer pointer resolved to 0 at capture (check input_ptr_reg)"
                        .to_string(),
                );
            }
            let cpu = qemu
                .current_cpu()
                .or_else(|| qemu.cpu_from_index(0))
                .ok_or_else(|| "No guest CPU available at snapshot seam".to_string())?;
            if seam.seam_pc == 0 {
                seam.seam_pc = qemu.read_reg(Regs::Pc).map(|v| v as u64).unwrap_or(0);
            }
            driver.syscalls.checkpoint_snapshot();
            driver.oracles.checkpoint_snapshot();
                    let cpu_state = cpu.save_state();
            let snap_brk = qemu.get_brk() as u64;
            let mut cow = CowSnapshot::new();
            cow.capture(qemu);
            driver.cow_tracker = Some(cow.tracker_ptr());
            return Ok(PersistentSnapshot {
                cpu_state,
                seam,
                cow,
                snap_brk,
            });
        }

        if driver.iter_timed_out {
            driver.iter_deadline = None;
            driver.iter_timed_out = false;
            return Err("Bootstrap timed out before reaching snapshot seam".to_string());
        }

        if driver.iteration_done {
            driver.iter_deadline = None;
            return Err(format!(
                "Target finished/closed ingress during bootstrap (code={:?}) before reaching snapshot seam",
                driver.guest_exit_code
            ));
        }

        match exit_res {
            Ok(QemuExitReason::Breakpoint(_)) | Ok(QemuExitReason::SyncExit) => continue,
            Ok(QemuExitReason::End(_)) => {
                driver.iter_deadline = None;
                return Err(format!(
                    "Target exited during bootstrap (code={:?}) before reaching snapshot seam",
                    driver.guest_exit_code
                ));
            }
            Ok(QemuExitReason::Crash) => {
                driver.iter_deadline = None;
                return Err(
                    "Target crashed during bootstrap before reaching snapshot seam".to_string(),
                );
            }
            Ok(QemuExitReason::Timeout) => {
                driver.iter_deadline = None;
                return Err(
                    "QEMU timeout during bootstrap before reaching snapshot seam".to_string(),
                );
            }
            Err(e) => {
                driver.iter_deadline = None;
                return Err(format!("QEMU bootstrap error: {e:?}"));
            }
        }
    }
}

pub fn run_persistent_iteration(
    qemu: Qemu,
    snap: &mut PersistentSnapshot,
    driver: &mut HarnessDriver,
    bytes: &[u8],
    timeout_ms: u64,
) -> IterOutcome {
    let Some(cpu) = qemu.cpu_from_index(0) else {
        return IterOutcome::Error("Missing guest CPU 0".to_string());
    };

    qemu.set_brk(snap.snap_brk as GuestAddr);
    snap.cow.reset(qemu);
    cpu.restore_state(&snap.cpu_state);
    driver.syscalls.restore_snapshot();
    driver.oracles.restore_snapshot();
    driver.prepare_iteration(bytes.to_vec());
    driver.last_pc = snap.seam.seam_pc;

    snap.cow.tracker.active = true;

    let injected_len = match &snap.seam.kind {
        SeamKind::SyscallIngress | SeamKind::TrampolineIoctl { .. } => {
            let n = bytes.len().min(snap.seam.max_len);
            if n > 0 {
                snap.cow.tracker.mark_range(snap.seam.buf_addr, n);
                if qemu
                    .write_mem(snap.seam.buf_addr as GuestAddr, &bytes[..n])
                    .is_err()
                {
                    snap.cow.tracker.active = false;
                    return IterOutcome::Error(format!(
                        "Failed writing {n} bytes to 0x{:x}",
                        snap.seam.buf_addr
                    ));
                }
            }
            if matches!(snap.seam.kind, SeamKind::TrampolineIoctl { .. }) && n < snap.seam.max_len
            {
                snap.cow
                    .tracker
                    .mark_range(snap.seam.buf_addr + n as u64, 1);
                let _ = qemu.write_mem((snap.seam.buf_addr + n as u64) as GuestAddr, &[0u8]);
            }
            write_ret_reg_value(qemu, n as u64);
            driver.syscalls.net.payload_delivered = true;
            driver.syscalls.net.set_ingress_payload(bytes.to_vec());
            n
        }
        SeamKind::CodeSeam { seam, .. } => {
            let n = bytes.len().min(snap.seam.max_len);
            if snap.seam.buf_addr != 0 {
                if n > 0 {
                    snap.cow.tracker.mark_range(snap.seam.buf_addr, n);
                    if qemu
                        .write_mem(snap.seam.buf_addr as GuestAddr, &bytes[..n])
                        .is_err()
                    {
                        snap.cow.tracker.active = false;
                        return IterOutcome::Error(format!(
                            "Failed writing {n} bytes to code seam buffer 0x{:x}",
                            snap.seam.buf_addr
                        ));
                    }
                }
                if n < snap.seam.max_len {
                    snap.cow
                        .tracker
                        .mark_range(snap.seam.buf_addr + n as u64, 1);
                    let _ = qemu.write_mem((snap.seam.buf_addr + n as u64) as GuestAddr, &[0u8]);
                }
                if let Some(ref len_reg) = seam.input_len_reg {
                    let _ = write_named_reg(qemu, &driver.target.arch, len_reg, n as u64);
                }
            } else if driver.cgi_plan.is_none() {
                snap.cow.tracker.active = false;
                return IterOutcome::Error(
                    "Code seam input buffer pointer resolved to 0 (check input_ptr_reg)"
                        .to_string(),
                );
            }
            if let Some(ref mut plan) = driver.cgi_plan {
                apply_cgi_payload_guest(qemu, &mut driver.syscalls, plan, bytes);
                for slot in &plan.slots {
                    if slot.val_addr != 0 {
                        snap.cow
                            .tracker
                            .mark_range(slot.val_addr, slot.max_val_len + 1);
                    }
                }
            }
            n
        }
        SeamKind::CgiEntry { .. } => {
            if let Some(ref mut plan) = driver.cgi_plan {
                apply_cgi_payload_guest(qemu, &mut driver.syscalls, plan, bytes);
                for slot in &plan.slots {
                    if slot.val_addr != 0 {
                        snap.cow
                            .tracker
                            .mark_range(slot.val_addr, slot.max_val_len + 1);
                    }
                }
            }
            bytes.len().max(1)
        }
    };

    driver.oracles.begin_iteration(injected_len);
    driver.oracles.alloc_table.enable_validation();

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    driver.iter_deadline = Some(deadline);
    driver.iter_timed_out = false;
    driver.tb_tick = 0;

    let final_res;
    loop {
        if driver.iter_timed_out || Instant::now() >= deadline {
            driver.iter_deadline = None;
            snap.cow.tracker.active = false;
            return IterOutcome::Timeout;
        }
        let res = unsafe { qemu.run() };
        if driver.iter_timed_out {
            driver.iter_deadline = None;
            snap.cow.tracker.active = false;
            return IterOutcome::Timeout;
        }
        if driver.synthetic_divert
            && !driver.iteration_done
            && driver.oracles.first_verdict.is_none()
        {
            driver.synthetic_divert = false;
            if Instant::now() >= deadline {
                driver.iter_deadline = None;
                snap.cow.tracker.active = false;
                return IterOutcome::Timeout;
            }
            continue;
        }
        if driver.iteration_done || driver.oracles.first_verdict.is_some() {
            final_res = res;
            break;
        }
        match res {
            Ok(QemuExitReason::Breakpoint(_)) => {
                if Instant::now() >= deadline {
                    driver.iter_deadline = None;
                    snap.cow.tracker.active = false;
                    return IterOutcome::Timeout;
                }
                final_res = res;
                break;
            }
            other => {
                final_res = other;
                break;
            }
        }
    }
    driver.iter_deadline = None;

    let qmem = QemuGuestMem::with_tracker(qemu, driver.cow_tracker);
    if driver.oracles.first_verdict.is_none()
        && matches!(
            final_res,
            Ok(QemuExitReason::End(_))
                | Ok(QemuExitReason::Breakpoint(_))
                | Ok(QemuExitReason::SyncExit)
        )
    {
        let _ = driver.oracles.finalize_iteration(&qmem, driver.last_pc);
    }
    snap.cow.tracker.active = false;

    if let Some(ref v) = driver.oracles.first_verdict {
        return IterOutcome::Defect(v.clone());
    }

    match final_res {
        Ok(QemuExitReason::Crash) => {
            let pc = qemu
                .read_reg(Regs::Pc)
                .map(|v| v as u64)
                .unwrap_or(driver.last_pc);
            IterOutcome::Defect(crate::harness::os_signal_crash_oracle_verdict(
                qemu, driver, pc,
            ))
        }
        Ok(QemuExitReason::Timeout) => IterOutcome::Timeout,
        Ok(QemuExitReason::End(_))
        | Ok(QemuExitReason::Breakpoint(_))
        | Ok(QemuExitReason::SyncExit) => IterOutcome::Clean,
        Err(e) => IterOutcome::Error(format!("QEMU run error: {e:?}")),
    }
}
