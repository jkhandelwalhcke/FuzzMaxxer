use super::rootfs::{cleanup_overlay_dir, prepare_effective_uvf_root_with_override};
use super::{
    block_exec_cb, block_gen_cb, block_post_gen_cb, build_qemu_args, clean_verdict,
    install_allocator_hooks, pre_syscall_hook, try_install_pending_code_seams,
    verdict_from_oracle, DriverMode, HarnessDriver, QemuGuestMem, SingleShotVerdict,
};
use crate::config::Manifest;
use crate::tracer::MemOp;
use libafl_qemu::{GuestAddr, MemAccessInfo, Qemu, QemuExitReason, Regs, TargetSignalHandling};
use serde::Serialize;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Debug, Serialize)]
struct MapRegion {
    start: String,
    base: String,
    end: String,
    flags: String,
    path: Option<String>,
    module: Option<String>,
}

fn emit_trace_verdict_once(emitted: &AtomicBool, verdict: &SingleShotVerdict) {
    if emitted
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        if let Ok(line) = serde_json::to_string(verdict) {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    }
}

fn record_mem_access(data: u64, pc: GuestAddr, addr: GuestAddr, size: usize, op: MemOp) {
    let driver = unsafe { &mut *(data as *mut HarnessDriver) };
    if !driver.trace_active {
        return;
    }
    if let Some(ref mut ring) = driver.trace_ring {
        ring.record(pc as u64, op, addr as u64, size.min(255) as u8);
    }
}

unsafe extern "C" fn read_hook_1(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 1, MemOp::Read);
}
unsafe extern "C" fn read_hook_2(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 2, MemOp::Read);
}
unsafe extern "C" fn read_hook_4(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 4, MemOp::Read);
}
unsafe extern "C" fn read_hook_8(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 8, MemOp::Read);
}
unsafe extern "C" fn read_hook_n(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr, size: usize) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, size, MemOp::Read);
}

unsafe extern "C" fn write_hook_1(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 1, MemOp::Write);
}
unsafe extern "C" fn write_hook_2(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 2, MemOp::Write);
}
unsafe extern "C" fn write_hook_4(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 4, MemOp::Write);
}
unsafe extern "C" fn write_hook_8(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, 8, MemOp::Write);
}
unsafe extern "C" fn write_hook_n(data: u64, id: u64, pc: GuestAddr, addr: GuestAddr, size: usize) {
    let pc_val = if id != 0 { id as GuestAddr } else { pc };
    record_mem_access(data, pc_val, addr, size, MemOp::Write);
}

unsafe extern "C" fn mem_gen_cb(
    _data: u64,
    pc: GuestAddr,
    _addr: *mut libafl_qemu::sys::TCGTemp,
    _info: MemAccessInfo,
) -> u64 {
    pc as u64
}

fn dump_maps(qemu: Qemu, path: &Path) -> Result<(), String> {
    let mut regions = Vec::new();
    for m in super::guest_mappings(qemu) {
        let start = format!("0x{:x}", m.start);
        let flags = format!(
            "{}{}{}",
            if m.readable { 'r' } else { '-' },
            if m.writable { 'w' } else { '-' },
            if m.executable { 'x' } else { '-' }
        );
        let norm_path = m.path.as_deref().map(super::normalize_overlay_module_path);
        regions.push(MapRegion {
            base: start.clone(),
            start,
            end: format!("0x{:x}", m.end),
            flags,
            module: norm_path.clone(),
            path: norm_path,
        });
    }
    let json = serde_json::to_string_pretty(&regions)
        .map_err(|e| format!("Failed serializing maps: {e}"))?;
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(path, json).map_err(|e| format!("Failed writing maps {}: {e}", path.display()))?;
    Ok(())
}

pub fn run_trace_out(
    manifest_path: &Path,
    target_id: &str,
    input_path: &Path,
    trace_file: &Path,
    maps_file: Option<&Path>,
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
        DriverMode::TraceOut,
        target.clone(),
        effective_uvf.to_path_buf(),
        nvram_defaults,
        input,
        true,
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

    let driver_ptr = (&raw mut *driver) as u64;
    qemu.hooks()
        .add_pre_syscall_hook(driver_ptr, pre_syscall_hook);
    qemu.hooks().add_block_hooks(
        driver_ptr,
        Some(block_gen_cb),
        Some(block_post_gen_cb),
        Some(block_exec_cb),
    );
    qemu.hooks().add_read_hooks(
        driver_ptr,
        Some(mem_gen_cb),
        Some(read_hook_1),
        Some(read_hook_2),
        Some(read_hook_4),
        Some(read_hook_8),
        Some(read_hook_n),
    );
    qemu.hooks().add_write_hooks(
        driver_ptr,
        Some(mem_gen_cb),
        Some(write_hook_1),
        Some(write_hook_2),
        Some(write_hook_4),
        Some(write_hook_8),
        Some(write_hook_n),
    );
    install_allocator_hooks(qemu, &mut driver, driver_ptr, false, false);
    try_install_pending_code_seams(qemu, &mut driver, driver_ptr, false);

    let effective_timeout_ms = timeout_ms
        .saturating_add(crate::known_target_overrides::min_bootstrap_timeout_ms(&target.id));
    let done = Arc::clone(&driver.done);
    let verdict_emitted = Arc::clone(&driver.verdict_emitted);
    let done_watchdog = Arc::clone(&done);
    let emitted_watchdog = Arc::clone(&verdict_emitted);
    let overlay_watchdog = owned_overlay;
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(effective_timeout_ms));
        if !done_watchdog.load(Ordering::SeqCst) {
            eprintln!("[trace-out] execution timed out after {effective_timeout_ms}ms");
            let verdict = crate::harness::empty_verdict("timeout", None, Vec::new());
            emit_trace_verdict_once(&emitted_watchdog, &verdict);
            cleanup_overlay_dir(overlay_watchdog.as_deref());
            std::process::exit(124);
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

    if driver.oracles.first_verdict.is_none()
        && matches!(
            exit_res,
            Ok(QemuExitReason::End(_))
                | Ok(QemuExitReason::Breakpoint(_))
                | Ok(QemuExitReason::SyncExit)
        )
    {
        let qmem = QemuGuestMem::new(qemu);
        let _ = driver.oracles.finalize_iteration(&qmem, driver.last_pc);
    }

    if let Some(parent) = trace_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let count = driver
        .trace_ring
        .as_ref()
        .ok_or("Trace ring missing")?
        .dump_to_file(trace_file)
        .map_err(|e| format!("Failed writing trace file {}: {e}", trace_file.display()))?;

    if let Some(mp) = maps_file {
        dump_maps(qemu, mp)?;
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
                crate::harness::os_signal_crash_single_shot(
                    qemu,
                    &driver,
                    &target.binary_path,
                    pc,
                    driver.entered_funcs.clone(),
                )
            }
            Ok(QemuExitReason::Timeout) => {
                crate::harness::empty_verdict("timeout", None, driver.entered_funcs.clone())
            }
            Ok(QemuExitReason::End(_))
            | Ok(QemuExitReason::Breakpoint(_))
            | Ok(QemuExitReason::SyncExit) => {
                clean_verdict(driver.guest_exit_code, driver.entered_funcs.clone())
            }
            Err(e) => {
                eprintln!("[trace-out] QEMU exit error: {e:?}");
                crate::harness::empty_verdict(
                    "error",
                    driver.guest_exit_code,
                    driver.entered_funcs.clone(),
                )
            }
        }
    };

    emit_trace_verdict_once(&verdict_emitted, &verdict);
    eprintln!(
        "[trace-out] wrote {count} events to {}",
        trace_file.display()
    );
    cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
    Ok(0)
}
