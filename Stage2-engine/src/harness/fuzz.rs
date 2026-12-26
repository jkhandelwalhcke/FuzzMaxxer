use super::rootfs::{cleanup_overlay_dir, prepare_effective_uvf_root_with_override};
use super::snapshot::{capture_seam_snapshot, run_persistent_iteration, IterOutcome};
use super::{
    build_qemu_args, capture_registers, default_qemu_cpu, list_mapped_modules, oracle_kind_str,
    outcome_for_oracle, resolve_pc_module, DriverMode, HarnessDriver,
};
use crate::config::{Manifest, TargetConfig};
use crate::metrics::{BenchmarkSummary, FirstFinding, MetricsWriter, OracleCounts};
use crate::oracles::{OracleKind, OracleVerdict};
use crate::scheduler::bandit::{DiscountedGammaPoissonBandit, MutatorArm};
use libafl::corpus::{Corpus, InMemoryCorpus, OnDiskCorpus};
use libafl::inputs::{BytesInput, HasMutatorBytes};
use libafl::mutators::{
    havoc_mutations, tokens_mutations, HavocScheduledMutator, I2SRandReplace, Mutator, Tokens,
};
use libafl::observers::{CmpValues, CmpValuesMetadata};
use libafl::state::{HasCorpus, StdState};
use libafl::HasMetadata;
use libafl_bolts::rands::StdRand;
use libafl_bolts::Truncate;
use libafl_qemu::{GuestAddr, Qemu};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const COVERAGE_MAP_SIZE: usize = 65536;
const SNAPSHOT_MILESTONES: &[(&str, u64)] = &[
    ("15m", 15 * 60),
    ("30m", 30 * 60),
    ("1h", 60 * 60),
    ("2h", 2 * 60 * 60),
];

#[derive(Serialize)]
struct RawFindingRecord {
    schema_version: &'static str,
    address_convention: &'static str,
    raw_id: String,
    timestamp_sec: f64,
    cpu_seconds_elapsed: Option<f64>,
    target_id: String,
    harness_mode: Option<String>,
    qemu_cpu: Option<String>,
    execution_outcome: String,
    fault_origin: &'static str,
    diagnostic_trace_ref: Option<String>,
    exec_context: ExecContext,
    seam: Option<SeamBlock>,
    inputs: InputsBlock,
    oracle: OracleBlock,
    runtime_context: RuntimeContext,
}

#[derive(Serialize)]
struct ExecContext {
    argv: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    trampoline_path: Option<String>,
}

#[derive(Serialize)]
struct SeamBlock {
    symbol: Option<String>,
    resolves_in: Option<String>,
    reachability_node_id: Option<String>,
    start_pc: Option<String>,
    end_pc: Option<String>,
    input_ptr_reg: Option<String>,
    input_len_reg: Option<String>,
    input_stack_offset: Option<i64>,
}

#[derive(Serialize)]
struct InputsBlock {
    payload_file: String,
    payload_sha256: Option<String>,
    payload_len: usize,
    input_buf_addr: Option<String>,
    cgi_env: std::collections::BTreeMap<String, String>,
}

#[derive(Serialize)]
struct OracleBlock {
    #[serde(rename = "type")]
    oracle_type: String,
    fault_pc: Option<String>,
    fault_module: Option<String>,
    fault_module_offset: Option<String>,
    fault_addr: Option<String>,
    access_type: Option<String>,
    access_size: Option<u32>,
    fault_write_value: Option<String>,
    write_value_tainted: Option<bool>,
    detail: Option<String>,
    slice_anchor: SliceAnchor,
    metrics: OracleMetrics,
}

#[derive(Serialize, Default)]
struct SliceAnchor {
    target_reg: Option<String>,
    ret_slot_addr: Option<String>,
    expected_ret_addr: Option<String>,
    actual_ret_addr: Option<String>,
    chunk_base: Option<String>,
    chunk_size: Option<u64>,
    alloc_pc: Option<String>,
    free_pc: Option<String>,
    loop_header_pc: Option<String>,
    loop_backedge_pc: Option<String>,
    alloc_call_pc: Option<String>,
    alloc_size_reg: Option<String>,
    alloc_size_requested: Option<u64>,
    leak_buf_addr: Option<String>,
    leak_offset: Option<u64>,
    leak_len: Option<u64>,
    leak_source_state: Option<String>,
}

#[derive(Serialize)]
struct OracleMetrics {
    insn_count: Option<u64>,
    dos_amplification_ratio: Option<f64>,
    oom_delta_bytes: Option<u64>,
}

#[derive(Serialize)]
struct RuntimeContext {
    mapped_modules: Vec<MappedModule>,
    call_stack_pcs: Vec<String>,
    registers: Registers,
    hit_diff_rvas: Vec<ModuleRva>,
}

#[derive(Serialize)]
struct MappedModule {
    path: Option<String>,
    base_addr: String,
    end_addr: String,
}

#[derive(Serialize)]
struct Registers {
    pc: Option<String>,
    sp: Option<String>,
    ra: Option<String>,
}

#[derive(Serialize)]
struct ModuleRva {
    module: String,
    rva: String,
}

struct EdgeTracker {
    prev_loc: u64,
    virgin: Vec<u8>,
    run_seen: Vec<u8>,
    run_hits: Vec<usize>,
    total_edges: u64,
}

impl EdgeTracker {
    fn new() -> Self {
        Self {
            prev_loc: 0,
            virgin: vec![0u8; COVERAGE_MAP_SIZE],
            run_seen: vec![0u8; COVERAGE_MAP_SIZE],
            run_hits: Vec::with_capacity(512),
            total_edges: 0,
        }
    }

    #[inline]
    fn reset_run(&mut self) {
        self.prev_loc = 0;
        for &idx in &self.run_hits {
            self.run_seen[idx] = 0;
        }
        self.run_hits.clear();
    }

    #[inline]
    fn record_hit(&mut self, idx: usize) {
        let slot = idx & (COVERAGE_MAP_SIZE - 1);
        if self.run_seen[slot] == 0 {
            self.run_seen[slot] = 1;
            self.run_hits.push(slot);
        }
    }

    #[allow(dead_code)]
    #[inline]
    fn record_edge(&mut self, pc: u64) {
        let cur = (pc >> 1) ^ (pc << 7);
        let idx = ((cur ^ self.prev_loc) as usize) & (COVERAGE_MAP_SIZE - 1);
        self.prev_loc = cur >> 1;
        self.record_hit(idx);
    }

    fn commit(&mut self) -> u64 {
        let mut new_edges = 0u64;
        for &idx in &self.run_hits {
            if self.virgin[idx] == 0 {
                self.virgin[idx] = 1;
                new_edges += 1;
            }
        }
        self.total_edges += new_edges;
        new_edges
    }
}

struct FuzzEdgeCtx {
    tracker: EdgeTracker,
    active: bool,
    cmp_capture: bool,
    cmp_vals: Vec<CmpValues>,
}

unsafe extern "C" fn fuzz_cmp_gen_cb(_data: u64, pc: GuestAddr, _size: usize) -> u64 {
    pc as u64
}

#[inline]
fn push_cmp(ctx: &mut FuzzEdgeCtx, val: CmpValues) {
    if ctx.cmp_capture && ctx.cmp_vals.len() < 128 {
        ctx.cmp_vals.push(val);
    }
}

unsafe extern "C" fn fuzz_cmp_exec1(data: u64, _id: u64, v0: u8, v1: u8) {
    let ctx = unsafe { &mut *(data as *mut FuzzEdgeCtx) };
    if v0 != v1 {
        push_cmp(ctx, CmpValues::U8((v0, v1, false)));
    }
}

unsafe extern "C" fn fuzz_cmp_exec2(data: u64, _id: u64, v0: u16, v1: u16) {
    let ctx = unsafe { &mut *(data as *mut FuzzEdgeCtx) };
    if v0 != v1 {
        push_cmp(ctx, CmpValues::U16((v0, v1, false)));
    }
}

unsafe extern "C" fn fuzz_cmp_exec4(data: u64, _id: u64, v0: u32, v1: u32) {
    let ctx = unsafe { &mut *(data as *mut FuzzEdgeCtx) };
    if v0 != v1 {
        push_cmp(ctx, CmpValues::U32((v0, v1, false)));
    }
}

unsafe extern "C" fn fuzz_cmp_exec8(data: u64, _id: u64, v0: u64, v1: u64) {
    let ctx = unsafe { &mut *(data as *mut FuzzEdgeCtx) };
    if v0 != v1 {
        push_cmp(ctx, CmpValues::U64((v0, v1, false)));
    }
}

unsafe extern "C" fn fuzz_edge_gen_cb(
    _data: u64,
    src: GuestAddr,
    dst: GuestAddr,
) -> u64 {
    let s = (src as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let d = dst as u64;
    (s ^ d.rotate_left(13)) & ((COVERAGE_MAP_SIZE as u64) - 1)
}

unsafe extern "C" fn fuzz_edge_exec_cb(data: u64, edge_id: u64) {
    let ctx = unsafe { &mut *(data as *mut FuzzEdgeCtx) };
    if ctx.active {
        ctx.tracker.record_hit(edge_id as usize);
    }
}

fn load_afl_dict(path: &Path) -> Tokens {
    let mut tokens = Tokens::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return tokens;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rhs = trimmed
            .split_once('=')
            .map(|(_, v)| v.trim())
            .unwrap_or(trimmed);
        let unquoted = rhs
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(rhs);
        let bytes = unescape_afl_token(unquoted);
        if !bytes.is_empty() {
            tokens.add_token(&bytes);
        }
    }
    tokens
}

fn unescape_afl_token(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 3 < bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                        if let Ok(val) = u8::from_str_radix(hex, 16) {
                            out.push(val);
                            i += 4;
                            continue;
                        }
                    }
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn load_seed_bytes(target: &TargetConfig, corpus_dir: Option<&Path>) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let dirs: Vec<&Path> = corpus_dir
        .into_iter()
        .chain(target.seeds_dir.as_deref().map(Path::new))
        .collect();

    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            if target.seeds_dir.as_deref() == Some(dir.to_string_lossy().as_ref()) {
                eprintln!(
                    "[fuzz][warn] target seeds_dir '{}' does not exist or is unreadable",
                    dir.display()
                );
            }
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(data) = fs::read(&p) {
                    if !data.is_empty() {
                        seeds.push(data);
                    }
                }
            }
        }
    }
    if seeds.is_empty() {
        seeds.push(b"HELLO\n".to_vec());
        seeds.push(b"GET / HTTP/1.0\r\n\r\n".to_vec());
        seeds.push(b"\x30\x06\x02\x01\x01\x04\x01a".to_vec());
    }
    seeds
}

fn snapshot_corpus_dir(queue_dir: &Path, snap_dir: &Path) -> Result<usize, String> {
    fs::create_dir_all(snap_dir).map_err(|e| format!("mkdir {}: {e}", snap_dir.display()))?;
    let Ok(entries) = fs::read_dir(queue_dir) else {
        return Ok(0);
    };
    let mut copied = 0usize;
    for entry in entries.flatten() {
        let src = entry.path();
        if !src.is_file() {
            continue;
        }
        let Some(name) = src.file_name() else {
            continue;
        };
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let dst = snap_dir.join(name);
        if fs::copy(&src, &dst).is_ok() {
            copied += 1;
        }
    }
    Ok(copied)
}

fn maybe_take_corpus_snapshots(
    campaign_start: Instant,
    next_snapshot_idx: &mut usize,
    queue_dir: &Path,
    out_root: &Path,
) {
    while *next_snapshot_idx < SNAPSHOT_MILESTONES.len() {
        let (label, secs) = SNAPSHOT_MILESTONES[*next_snapshot_idx];
        if campaign_start.elapsed() < Duration::from_secs(secs) {
            break;
        }
        let snap_dir = out_root.join("snapshots").join(label);
        match snapshot_corpus_dir(queue_dir, &snap_dir) {
            Ok(n) => eprintln!(
                "[fuzz] Saved corpus snapshot '{label}' ({n} files) to {}",
                snap_dir.display()
            ),
            Err(err) => eprintln!("[fuzz] Corpus snapshot '{label}' failed: {err}"),
        }
        *next_snapshot_idx += 1;
    }
}

fn mutate_length_tlv(buf: &mut Vec<u8>, rng_seed: u64) {
    if buf.is_empty() {
        buf.extend_from_slice(&[0x00, 0x04, 0x41, 0x41, 0x41, 0x41]);
        return;
    }
    let choice = rng_seed % 4;
    match choice {
        0 if buf.len() >= 2 => {
            let idx = (rng_seed as usize / 4) % (buf.len() - 1);
            let big = [0xffu8, 0xff, 0x7f, 0x10][(rng_seed as usize) % 4];
            buf[idx] = big;
            buf[idx + 1] = big;
        }
        1 => {
            let mut prefix = match (rng_seed / 7) % 3 {
                0 => vec![0x00, 0x00, 0x04, 0x00],
                1 => vec![0x84, 0x01, 0x00, 0x00],
                _ => vec![b'A'; 16],
            };
            prefix.extend_from_slice(&buf[..buf.len().min(1024)]);
            *buf = prefix;
        }
        2 => {
            let tail_start = buf.len() / 2;
            let tail = buf[tail_start..].to_vec();
            if buf.len() + tail.len() <= 4096 {
                buf.extend_from_slice(&tail);
            }
        }
        _ => {
            buf.extend_from_slice(b":\x00\x00\xff\xff");
        }
    }
}

fn record_oracle_count(counts: &mut OracleCounts, kind: OracleKind) {
    match kind {
        OracleKind::ShadowCallStackMismatch => counts.stack += 1,
        OracleKind::HeapOobWrite
        | OracleKind::HeapUaf
        | OracleKind::HeapDoubleFree
        | OracleKind::HeapInvalidFree => counts.alloc += 1,
        OracleKind::CpuLoopAmplification => counts.loop_dos += 1,
        OracleKind::MemoryExhaustionOom => counts.oom += 1,
        OracleKind::OutboundInfoLeak => counts.info_leak += 1,
        OracleKind::OsSignalCrash => counts.signal += 1,
    }
}

fn heap_stable_signature(detail: &str) -> String {
    let mut toks: Vec<&str> = detail
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '@' || c == '_' || c == '='))
        .filter(|t| {
            t.starts_with("alloc@")
                || t.starts_with("first_free@")
                || t.starts_with("freed@")
                || t.starts_with("free@")
                || t.starts_with("size=")
        })
        .collect();
    toks.sort_unstable();
    toks.dedup();
    toks.join("|")
}

fn finding_dedup_key(verdict: &OracleVerdict) -> (String, u64) {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let is_heap = matches!(
        verdict.oracle,
        OracleKind::HeapOobWrite
            | OracleKind::HeapUaf
            | OracleKind::HeapDoubleFree
            | OracleKind::HeapInvalidFree
    );
    if is_heap {
        let sig = heap_stable_signature(&verdict.detail);
        if sig.is_empty() {
            verdict.fault_pc.hash(&mut h);
        } else {
            sig.hash(&mut h);
        }
    } else {
        verdict.fault_pc.hash(&mut h);
    }
    (oracle_kind_str(verdict.oracle).to_string(), h.finish())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
#[derive(Debug, Serialize)]
struct ReplayExpectation {
    oracle: String,
    execution_outcome: String,
}

#[derive(Debug, Serialize)]
struct ReplayRequest {
    schema_version: &'static str,
    replay_request_id: String,
    raw_id: String,
    mode: &'static str,
    manifest: String,
    target_id: String,
    payload_file: String,
    timeout_ms: u64,
    expected: ReplayExpectation,
}

#[allow(clippy::too_many_arguments)]
fn save_raw_finding(
    out_dir: &Path,
    qemu: Qemu,
    target: &TargetConfig,
    captured_seam: &super::CapturedSeam,
    verdict: &OracleVerdict,
    input: &[u8],
    discovered_at_sec: u64,
    cpu_seconds: f64,
    insn_count: u64,
    finding_seq: usize,
    manifest_path: &Path,
    timeout_ms: u64,
) -> Result<(), String> {
    let raw_id = format!("raw_{finding_seq:04}");
    let dir = out_dir.join("findings_raw").join(&raw_id);
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

    let input_path = dir.join("input.bin");
    fs::write(&input_path, input).map_err(|e| format!("write {}: {e}", input_path.display()))?;

    let opt_hx = |v: u64| if v != 0 { Some(format!("0x{v:x}")) } else { None };

    let (fault_module, fault_module_offset) =
        resolve_pc_module(qemu, verdict.fault_pc, &target.binary_path);

    let mut argv = vec![target.binary_path.clone()];
    argv.extend(target.argv.iter().cloned());
    let mut env = std::collections::BTreeMap::new();
    if !target.resolved_ld_paths.is_empty() {
        env.insert(
            "LD_LIBRARY_PATH".to_string(),
            target.resolved_ld_paths.join(":"),
        );
    }

    let seam = match &captured_seam.kind {
        super::SeamKind::CodeSeam { start_pc, end_pc, seam: s } => Some(SeamBlock {
            symbol: Some(s.symbol.clone()),
            resolves_in: s.resolves_in.clone(),
            reachability_node_id: s.reachability_node_id.clone(),
            start_pc: Some(format!("0x{start_pc:x}")),
            end_pc: end_pc.map(|e| format!("0x{e:x}")),
            input_ptr_reg: s.input_ptr_reg.clone(),
            input_len_reg: s.input_len_reg.clone(),
            input_stack_offset: s.input_stack_offset,
        }),
        _ => target.candidate_seams.first().map(|s| {
            let base = if s.resolves_in.as_deref() == Some("target_library") {
                target
                    .target_library
                    .as_deref()
                    .and_then(|lib| super::find_module_base(qemu, lib))
                    .unwrap_or(0)
            } else if target.is_pie {
                qemu.load_addr() as u64
            } else {
                target.static_base.unwrap_or(0)
            };
            SeamBlock {
                symbol: Some(s.symbol.clone()),
                resolves_in: s.resolves_in.clone(),
                reachability_node_id: s.reachability_node_id.clone(),
                start_pc: s.start_rva.map(|r| format!("0x{:x}", base.wrapping_add(r))),
                end_pc: s.end_rva.map(|r| format!("0x{:x}", base.wrapping_add(r))),
                input_ptr_reg: s.input_ptr_reg.clone(),
                input_len_reg: s.input_len_reg.clone(),
                input_stack_offset: s.input_stack_offset,
            }
        }),
    };

    let (pc, sp, ra) = capture_registers(qemu);
    let mapped_modules = list_mapped_modules(qemu)
        .into_iter()
        .map(|(path, b, e)| MappedModule {
            path,
            base_addr: format!("0x{b:x}"),
            end_addr: format!("0x{e:x}"),
        })
        .collect();

    let rec = RawFindingRecord {
        schema_version: "1.1",
        address_convention: "runtime_absolute_va",
        raw_id: raw_id.clone(),
        timestamp_sec: discovered_at_sec as f64,
        cpu_seconds_elapsed: Some(cpu_seconds),
        target_id: target.id.clone(),
        harness_mode: target.harness_mode.clone(),
        qemu_cpu: target
            .qemu_cpu
            .clone()
            .or_else(|| default_qemu_cpu(&target.arch).map(|cpu| cpu.to_string())),
        execution_outcome: outcome_for_oracle(verdict.oracle).to_string(),
        fault_origin: "guest",
        diagnostic_trace_ref: None,
        exec_context: ExecContext {
            argv,
            env,
            trampoline_path: None,
        },
        seam,
        inputs: InputsBlock {
            payload_file: "input.bin".to_string(),
            payload_sha256: Some(sha256_hex(input)),
            payload_len: input.len(),
            input_buf_addr: None,
            cgi_env: std::collections::BTreeMap::new(),
        },
        oracle: OracleBlock {
            oracle_type: oracle_kind_str(verdict.oracle).to_string(),
            fault_pc: opt_hx(verdict.fault_pc),
            fault_module,
            fault_module_offset,
            fault_addr: if verdict.fault_addr_known || verdict.fault_addr != 0 {
                Some(format!("0x{:x}", verdict.fault_addr))
            } else {
                None
            },
            access_type: verdict.access_type.map(str::to_string).or_else(|| {
                if verdict.arbitrary_write {
                    Some("write".to_string())
                } else {
                    None
                }
            }),
            access_size: None,
            fault_write_value: None,
            write_value_tainted: Some(verdict.pc_tainted),
            detail: if verdict.detail.is_empty() {
                None
            } else {
                Some(verdict.detail.clone())
            },
            slice_anchor: SliceAnchor {
                loop_backedge_pc: verdict.loop_backedge_pc.and_then(opt_hx),
                ..SliceAnchor::default()
            },
            metrics: OracleMetrics {
                insn_count: if insn_count > 0 { Some(insn_count) } else { None },
                dos_amplification_ratio: verdict.dos_amp_ratio,
                oom_delta_bytes: if verdict.oom_delta_bytes != 0 {
                    Some(verdict.oom_delta_bytes)
                } else {
                    None
                },
            },
        },
        runtime_context: RuntimeContext {
            mapped_modules,
            call_stack_pcs: Vec::new(),
            registers: Registers {
                pc: opt_hx(pc),
                sp: opt_hx(sp),
                ra: opt_hx(ra),
            },
            hit_diff_rvas: Vec::new(),
        },
    };

    let meta_path = dir.join("raw_finding.json");
    let json = serde_json::to_string_pretty(&rec)
        .map_err(|e| format!("serialize raw_finding: {e}"))?;
    fs::write(&meta_path, json).map_err(|e| format!("write {}: {e}", meta_path.display()))?;

    let replay = ReplayRequest {
        schema_version: "1.0",
        replay_request_id: format!("replay_{finding_seq:04}"),
        raw_id: raw_id.clone(),
        mode: "single-shot",
        manifest: manifest_path.to_string_lossy().into_owned(),
        target_id: target.id.clone(),
        payload_file: "input.bin".to_string(),
        timeout_ms,
        expected: ReplayExpectation {
            oracle: oracle_kind_str(verdict.oracle).to_string(),
            execution_outcome: outcome_for_oracle(verdict.oracle).to_string(),
        },
    };
    let replay_path = dir.join("replay_request.json");
    let rjson = serde_json::to_string_pretty(&replay)
        .map_err(|e| format!("serialize replay_request: {e}"))?;
    fs::write(&replay_path, rjson)
        .map_err(|e| format!("write {}: {e}", replay_path.display()))?;
    Ok(())
}

use std::sync::atomic::{AtomicBool, Ordering};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

pub fn run_fuzz(
    manifest_path: &Path,
    target_id: &str,
    out_dir: Option<&Path>,
    corpus_dir: Option<&Path>,
    metrics_path: Option<&Path>,
    budget_secs: Option<u64>,
    stall_timeout_secs: Option<u64>,
    timeout_ms: u64,
    bootstrap_timeout_ms: Option<u64>,
    uvf_overlay: Option<&Path>,
) -> Result<i32, String> {
    STOP_REQUESTED.store(false, Ordering::Relaxed);
    unsafe {
        libc::signal(libc::SIGUSR1, handle_sigusr1 as *const () as libc::sighandler_t);
    }
    let fn_entry = Instant::now();
    let mut manifest = Manifest::load(manifest_path)?;
    crate::known_target_overrides::apply(&mut manifest, target_id);
    let target = manifest.target_by_id(target_id)?.clone();
    let nvram_defaults = manifest.load_nvram_defaults();

    let out_root = out_dir.unwrap_or_else(|| Path::new("output")).to_path_buf();
    fs::create_dir_all(out_root.join("findings_raw"))
        .map_err(|e| format!("Failed creating output dir {}: {e}", out_root.display()))?;
    let queue_dir = corpus_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| out_root.join("queue"));
    let _ = fs::create_dir_all(&queue_dir);

    let effective_uvf = prepare_effective_uvf_root_with_override(&manifest, &out_root, uvf_overlay)?;
    let seeds = load_seed_bytes(&target, corpus_dir);

    let trampoline_seed_file = out_root.join(".bootstrap_seed.bin");
    let _ = fs::write(&trampoline_seed_file, &seeds[0]);

    let mut driver = Box::new(HarnessDriver::new(
        DriverMode::FuzzBootstrap,
        target.clone(),
        effective_uvf.to_path_buf(),
        nvram_defaults,
        seeds[0].clone(),
        false,
    )?);
    driver.owned_uvf_overlay = effective_uvf.owned_overlay_path().map(Path::to_path_buf);

    let qemu_args = build_qemu_args(
        &target,
        effective_uvf.as_deref(),
        driver.arch,
        driver.cgi_plan.as_ref(),
        Some(&trampoline_seed_file),
    )?;

    let mut corpus = OnDiskCorpus::new(&queue_dir)
        .map_err(|e| format!("OnDiskCorpus init failed: {e:?}"))?;
    for s in &seeds {
        let tc = libafl::corpus::Testcase::new(BytesInput::new(s.clone()));
        let _ = corpus.add(tc);
    }

    let solutions = InMemoryCorpus::<BytesInput>::new();
    let mut state = StdState::new(
        StdRand::with_seed(0x4649_524D_4655_5A5A),
        corpus,
        solutions,
        &mut (),
        &mut (),
    )
    .map_err(|e| format!("StdState init failed: {e:?}"))?;

    if let Some(ref dict_p) = target.dict_path {
        let p = Path::new(dict_p);
        if !p.is_file() {
            eprintln!("[fuzz][warn] target dict_path '{dict_p}' does not exist on disk");
        } else {
            let toks = load_afl_dict(p);
            if !toks.is_empty() {
                state.add_metadata(toks);
            }
        }
    }

    let qemu = Qemu::init(&qemu_args).map_err(|e| format!("Qemu::init failed: {e}"))?;
    let driver_ptr = (&raw mut *driver) as u64;

    let enable_cmplog = std::env::var("FIRMFUZZ_ENABLE_CMPLOG")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mut edge_ctx = Box::new(FuzzEdgeCtx {
        tracker: EdgeTracker::new(),
        active: false,
        cmp_capture: false,
        cmp_vals: Vec::with_capacity(128),
    });
    let edge_ptr = (&raw mut *edge_ctx) as u64;
    qemu.hooks().add_edge_hooks(
        edge_ptr,
        Some(fuzz_edge_gen_cb),
        Some(fuzz_edge_exec_cb),
    );
    if enable_cmplog {
        qemu.hooks().add_cmp_hooks(
            edge_ptr,
            Some(fuzz_cmp_gen_cb),
            Some(fuzz_cmp_exec1),
            Some(fuzz_cmp_exec2),
            Some(fuzz_cmp_exec4),
            Some(fuzz_cmp_exec8),
        );
    }

    eprintln!("[fuzz] Bootstrapping target '{}' to snapshot seam...", target.id);
    let mut snap = capture_seam_snapshot(
        qemu,
        &mut driver,
        driver_ptr,
        Duration::from_millis(bootstrap_timeout_ms.unwrap_or_else(|| {
            timeout_ms
                .max(10_000)
                .max(crate::known_target_overrides::min_bootstrap_timeout_ms(
                    &target.id,
                ))
        })),
    )?;
    eprintln!(
        "[fuzz] Snapshot captured at PC=0x{:x}, buf=0x{:x} (max_len={})",
        snap.seam.seam_pc, snap.seam.buf_addr, snap.seam.max_len
    );
    let _ = fs::remove_file(&trampoline_seed_file);

    let mut havoc_pure = HavocScheduledMutator::new(havoc_mutations());
    let mut tok_mutator = HavocScheduledMutator::new(tokens_mutations());
    let mut i2s_mutator = I2SRandReplace::new();

    let mut bandit = DiscountedGammaPoissonBandit::new(0.90, 0x5A5A_1234);
    let mut metrics = metrics_path.map(|p| MetricsWriter::new(p, target.id.clone()));
    let mut oracle_counts = OracleCounts::default();
    let mut seen_dedup_keys: HashSet<(String, u64)> = HashSet::new();
    let mut finding_seq = 0usize;
    let mut first_finding: Option<FirstFinding> = None;

    let campaign_start = Instant::now();
    let budget = budget_secs.map(Duration::from_secs);
    let stall_limit = stall_timeout_secs
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    let mut last_progress = Instant::now();
    let mut next_snapshot_idx = 0usize;
    let mut epoch_start = Instant::now();
    let mut epoch_edges = [0u64; 4];
    let mut epoch_secs = [0.0f64; 4];
    let mut total_execs = 0u64;
    let mut iter_rng: u64 = 0x1337_BEEF_CAFE_0001;
    let num_initial_seeds = seeds.len();
    let mut corpus_scores: Vec<u32> = vec![4; state.corpus().count().max(1)];
    let mut seed_eval_idx: usize = 0;

    edge_ctx.active = true;

    if let Some(ref mut mw) = metrics {
        mw.emit_now(
            0.0,
            edge_ctx.tracker.total_edges,
            total_execs,
            state.corpus().count(),
            &oracle_counts,
            &bandit.weights_map(),
        );
    }

    loop {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            eprintln!("[fuzz] SIGUSR1 received; stopping gracefully...");
            break;
        }
        if let Some(limit) = budget {
            if campaign_start.elapsed() >= limit {
                break;
            }
        }
        if let Some(slim) = stall_limit {
            if last_progress.elapsed() >= slim {
                eprintln!(
                    "[fuzz] Stall timeout reached ({}s without new edges/findings); stopping early.",
                    slim.as_secs()
                );
                break;
            }
        }

        let mut parent_idx: usize = 0;
        let arm: MutatorArm;
        let arm_idx: usize;
        let mut candidate: BytesInput;

        if seed_eval_idx < num_initial_seeds {
            parent_idx = seed_eval_idx.min(state.corpus().count().saturating_sub(1));
            candidate = BytesInput::new(seeds[seed_eval_idx].clone());
            seed_eval_idx += 1;
            arm = MutatorArm::HavocDict;
            arm_idx = arm as usize;
        } else {
            let count = state.corpus().count().max(1);
            if corpus_scores.len() < count {
                corpus_scores.resize(count, 2);
            }
            iter_rng = iter_rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let mode_pick = (iter_rng >> 56) & 3;
            let picked = if mode_pick < 2 && count > 4 {
                let recent_floor = count.saturating_sub((count * 3 / 10).max(4));
                let mut best = (iter_rng as usize) % count;
                let mut best_score = corpus_scores[best] + if best >= recent_floor { 4 } else { 0 };
                for k in 1..4 {
                    let r = iter_rng.rotate_left((k * 13) as u32) as usize;
                    let idx = if k <= 2 {
                        recent_floor + (r % (count - recent_floor).max(1))
                    } else {
                        r % count
                    };
                    let sc = corpus_scores[idx] + if idx >= recent_floor { 4 } else { 0 };
                    if sc > best_score {
                        best = idx;
                        best_score = sc;
                    }
                }
                best
            } else if mode_pick == 2 && count > 2 {
                let mut best = (iter_rng as usize) % count;
                let mut best_len = state
                    .corpus()
                    .get(libafl::corpus::CorpusId::from(best))
                    .ok()
                    .and_then(|tc| tc.borrow().input().as_ref().map(|i| i.as_ref().len()))
                    .unwrap_or(usize::MAX);
                for k in 1..4 {
                    let idx = (iter_rng.rotate_left((k * 17) as u32) as usize) % count;
                    let len = state
                        .corpus()
                        .get(libafl::corpus::CorpusId::from(idx))
                        .ok()
                        .and_then(|tc| tc.borrow().input().as_ref().map(|i| i.as_ref().len()))
                        .unwrap_or(usize::MAX);
                    if len < best_len {
                        best = idx;
                        best_len = len;
                    }
                }
                best
            } else {
                (iter_rng as usize) % count
            };

            parent_idx = picked;
            let corpus_idx = libafl::corpus::CorpusId::from(picked);
            candidate = state
                .corpus()
                .get(corpus_idx)
                .ok()
                .and_then(|tc| tc.borrow().input().clone())
                .unwrap_or_else(|| BytesInput::new(seeds[0].clone()));

            arm = bandit.select_arm();
            arm_idx = arm as usize;

            match arm {
                MutatorArm::HavocPure => {
                    if enable_cmplog
                        && state.has_metadata::<CmpValuesMetadata>()
                        && (iter_rng & 3) == 0
                    {
                        let _ = i2s_mutator.mutate(&mut state, &mut candidate);
                    }
                    let _ = havoc_pure.mutate(&mut state, &mut candidate);
                }
                MutatorArm::HavocDict => {
                    let _ = tok_mutator.mutate(&mut state, &mut candidate);
                    if (iter_rng & 1) == 0 {
                        let _ = havoc_pure.mutate(&mut state, &mut candidate);
                    }
                }
                MutatorArm::SpliceTokens => {
                    let other_idx =
                        libafl::corpus::CorpusId::from(((iter_rng >> 16) as usize) % count);
                    if let Some(other) = state
                        .corpus()
                        .get(other_idx)
                        .ok()
                        .and_then(|tc| tc.borrow().input().clone())
                    {
                        let mut combined = candidate.as_ref().to_vec();
                        let b: &[u8] = other.as_ref();
                        if !combined.is_empty() && !b.is_empty() {
                            let cut_a = (iter_rng as usize) % combined.len();
                            let cut_b = ((iter_rng >> 8) as usize) % b.len();
                            combined.truncate(cut_a);
                            combined.extend_from_slice(&b[cut_b..]);
                            candidate = BytesInput::new(combined);
                        }
                    }
                    let _ = tok_mutator.mutate(&mut state, &mut candidate);
                    if (iter_rng & 1) == 0 {
                        let _ = havoc_pure.mutate(&mut state, &mut candidate);
                    }
                }
                MutatorArm::LengthTlv => {
                    let mut vec_buf = candidate.as_ref().to_vec();
                    mutate_length_tlv(&mut vec_buf, iter_rng);
                    candidate = BytesInput::new(vec_buf);
                }
            }
        }

        let max_cap = snap.seam.max_len.max(1);
        if candidate.as_ref().len() > max_cap {
            candidate.mutator_bytes_mut().truncate(max_cap);
        }

        let exec_t0 = Instant::now();
        edge_ctx.tracker.reset_run();
        let mut outcome = run_persistent_iteration(
            qemu,
            &mut snap,
            &mut driver,
            candidate.as_ref(),
            timeout_ms,
        );
        let dt = exec_t0.elapsed().as_secs_f64();
        total_execs += 1;
        epoch_secs[arm_idx] += dt;

        let new_edges = edge_ctx.tracker.commit();
        epoch_edges[arm_idx] += new_edges;

        if new_edges > 0 || driver.diff_novel_hit {
            last_progress = Instant::now();
            if let Some(sc) = corpus_scores.get_mut(parent_idx) {
                *sc = (*sc).saturating_add(4).min(64);
            }
            if enable_cmplog {
                edge_ctx.cmp_vals.clear();
                edge_ctx.cmp_capture = true;
                let outcome2 = run_persistent_iteration(
                    qemu,
                    &mut snap,
                    &mut driver,
                    candidate.as_ref(),
                    timeout_ms,
                );
                edge_ctx.cmp_capture = false;
                if !matches!(outcome, IterOutcome::Defect(_)) {
                    if let IterOutcome::Defect(_) = outcome2 {
                        outcome = outcome2;
                    }
                }
                if !edge_ctx.cmp_vals.is_empty() {
                    let mut meta = CmpValuesMetadata::new();
                    meta.list.extend(edge_ctx.cmp_vals.drain(..));
                    state.add_metadata(meta);
                }
            }

            let tc = libafl::corpus::Testcase::new(candidate.clone());
            if state.corpus().count() < 4096 {
                let _ = state.corpus_mut().add(tc);
                corpus_scores.push(6);
            }
        }

        match outcome {
            IterOutcome::Clean => {}
            IterOutcome::Timeout => {}
            IterOutcome::Error(err) => {
                eprintln!("[fuzz] iteration error: {err}");
            }
            IterOutcome::Defect(verdict) => {
                record_oracle_count(&mut oracle_counts, verdict.oracle);
                let key = finding_dedup_key(&verdict);
                if seen_dedup_keys.insert(key) {
                    last_progress = Instant::now();
                    finding_seq += 1;
                    if first_finding.is_none() {
                        first_finding = Some(FirstFinding {
                            elapsed_secs: campaign_start.elapsed().as_secs_f64(),
                            execs: total_execs,
                        });
                    }
                    save_raw_finding(
                        &out_root,
                        qemu,
                        &target,
                        &snap.seam,
                        &verdict,
                        candidate.as_ref(),
                        campaign_start.elapsed().as_secs(),
                        campaign_start.elapsed().as_secs_f64(),
                        driver.oracles.loop_dos.n_insn,
                        finding_seq,
                        manifest_path,
                        timeout_ms,
                    )?;
                    eprintln!(
                        "[fuzz] NEW FINDING RAW-{finding_seq:04}: {} at pc=0x{:x} ({})",
                        oracle_kind_str(verdict.oracle),
                        verdict.fault_pc,
                        verdict.detail
                    );
                }
            }
        }

        maybe_take_corpus_snapshots(
            campaign_start,
            &mut next_snapshot_idx,
            &queue_dir,
            &out_root,
        );

        if epoch_start.elapsed() >= Duration::from_secs(60) {
            bandit.update_epoch(epoch_edges, epoch_secs);
            epoch_edges = [0u64; 4];
            epoch_secs = [0.0f64; 4];
            epoch_start = Instant::now();
        }

        if let Some(ref mut mw) = metrics {
            let elapsed = campaign_start.elapsed().as_secs_f64().max(1e-3);
            let exec_s = (total_execs as f64) / elapsed;
            mw.maybe_emit(
                exec_s,
                edge_ctx.tracker.total_edges,
                total_execs,
                state.corpus().count(),
                &oracle_counts,
                &bandit.weights_map(),
            );
        }
    }

    maybe_take_corpus_snapshots(
        campaign_start,
        &mut next_snapshot_idx,
        &queue_dir,
        &out_root,
    );

    if let Some(ref mut mw) = metrics {
        let elapsed = campaign_start.elapsed().as_secs_f64().max(1e-3);
        let exec_s = (total_execs as f64) / elapsed;
        mw.emit_now(
            exec_s,
            edge_ctx.tracker.total_edges,
            total_execs,
            state.corpus().count(),
            &oracle_counts,
            &bandit.weights_map(),
        );
    }

    eprintln!(
        "[fuzz] Finished {} execs in {:.2}s ({:.1} exec/s), {} edges, {} unique raw findings",
        total_execs,
        campaign_start.elapsed().as_secs_f64(),
        (total_execs as f64) / campaign_start.elapsed().as_secs_f64().max(1e-3),
        edge_ctx.tracker.total_edges,
        finding_seq
    );

    let campaign_secs = campaign_start.elapsed().as_secs_f64();
    let summary = BenchmarkSummary {
        schema_version: "1.0",
        engine: "firmfuzz",
        target: target.id.clone(),
        setup_secs: campaign_start.saturating_duration_since(fn_entry).as_secs_f64(),
        campaign_secs,
        total_execs,
        exec_s: (total_execs as f64) / campaign_secs.max(1e-3),
        edges: edge_ctx.tracker.total_edges,
        peak_rss_mb: crate::metrics::peak_rss_mb(),
        first_finding,
        oracles: oracle_counts.clone(),
    };
    if let Err(e) = summary.write_to(&out_root) {
        eprintln!("[fuzz] failed writing benchmark_summary.json: {e}");
    }

    cleanup_overlay_dir(driver.owned_uvf_overlay.as_deref());
    Ok(0)
}
