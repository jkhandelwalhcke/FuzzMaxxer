"""Capstone backward taint slicing over Stage 2 --mode trace-out binary traces."""
from __future__ import annotations

import json
import os
import struct
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .direct_replay import normalize_rva
from .storage import parse, sha

try:
    import capstone
except ImportError:
    capstone = None

try:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile
except ImportError:
    ELFError = OSError
    ELFFile = None

TRACE_RECORD_STRUCT = struct.Struct("<QQQBB6x")
MEM_OP_NONE = 0
MEM_OP_READ = 1
MEM_OP_WRITE = 2
VALID_MEM_SIZES = frozenset({1, 2, 4, 8, 16, 32, 64})
RING_CAP_MAX = 1_000_000
MAX_TRACE_TAIL = 524288
MAX_SLICE_STEPS = 1024


def _env_window_bound(name: str, default: int) -> int:
    """Resolve a positive slicing bound from the environment, capped at the ring size."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    if value <= 0:
        return default
    return min(value, RING_CAP_MAX)


def resolve_trace_tail(explicit: int | None = None) -> int:
    """Effective trace-tail bound: explicit arg, else TRIAGE_MAX_TRACE_TAIL, else default."""
    if explicit is not None and explicit > 0:
        return min(explicit, RING_CAP_MAX)
    return _env_window_bound("TRIAGE_MAX_TRACE_TAIL", MAX_TRACE_TAIL)


def resolve_slice_steps(explicit: int | None = None) -> int:
    """Effective backward-step bound: explicit arg, else TRIAGE_MAX_SLICE_STEPS, else default."""
    if explicit is not None and explicit > 0:
        return min(explicit, RING_CAP_MAX)
    return _env_window_bound("TRIAGE_MAX_SLICE_STEPS", MAX_SLICE_STEPS)

_NOISE_REGS = frozenset({"cpsr", "spsr", "apsr", "nzcv", "fpscr", "eflags", "rflags", "flags"})
_SP_REGS = frozenset({"sp", "rsp", "esp", "fp", "rbp", "ebp"})

_ALLOCATOR_ORACLES = frozenset({
    "heap_invalid_free",
    "heap_double_free",
    "heap_uaf",
    "heap_oob_write",
    "allocator_shadow_table",
})


def _abi_arg0_reg(arch: str | None) -> str | None:
    low = (arch or "arm").lower()
    if low in ("arm", "armeb"):
        return "r0"
    if low in ("aarch64", "arm64"):
        return "x0"
    if low in ("mips", "mipsel", "mips64", "mips64el"):
        return "a0"
    if low in ("x86_64", "amd64"):
        return "rdi"
    if low in ("ppc", "powerpc", "ppc64", "ppc64le"):
        return "r3"
    return None


@dataclass(frozen=True)
class TraceRecord:
    seq_id: int
    pc: int
    mem_addr: int
    mem_op: int
    mem_size: int


@dataclass(frozen=True)
class MapRegion:
    start: int
    end: int
    base: int
    flags: str
    path: str | None
    module: str | None
    file_offset: int | None = None
    has_explicit_base: bool = False

    @property
    def is_exec(self) -> bool:
        low = self.flags.lower()
        return "execute" in low or "x" in low


def _records_order_valid(records: list[TraceRecord]) -> bool:
    """Verify strict +1 monotonic progression across consecutive TraceRecord sequence IDs."""
    return all(
        records[idx].seq_id == records[idx - 1].seq_id + 1
        for idx in range(1, len(records))
    )


def _record_semantics_valid(mem_op: int, mem_size: int, mem_addr: int) -> bool:
    """Validate Stage 2 MemOp enum and access width/address semantics."""
    if mem_op == MEM_OP_NONE:
        return mem_size == 0 and mem_addr == 0
    if mem_op in (MEM_OP_READ, MEM_OP_WRITE):
        return mem_size in VALID_MEM_SIZES
    return False


def parse_trace_records(
    trace_bytes: bytes, *, allow_partial: bool = False
) -> tuple[list[TraceRecord], bool]:
    """Unpack 32-byte packed MemTraceRing records and detect truncation, ordering, or op errors."""
    rem = len(trace_bytes) % TRACE_RECORD_STRUCT.size
    if rem != 0:
        if not allow_partial:
            raise ValueError(f"trace byte length {len(trace_bytes)} is not a multiple of 32")
        trace_bytes = trace_bytes[: len(trace_bytes) - rem]
    count = len(trace_bytes) // TRACE_RECORD_STRUCT.size
    records = [
        TraceRecord(*TRACE_RECORD_STRUCT.unpack_from(trace_bytes, idx * 32))
        for idx in range(count)
    ]
    order_valid = _records_order_valid(records)
    records_valid = all(_record_semantics_valid(r.mem_op, r.mem_size, r.mem_addr) for r in records)
    truncated = (
        bool(rem)
        or count >= RING_CAP_MAX
        or (bool(records) and records[0].seq_id > 0)
        or not order_valid
        or not records_valid
    )
    return records, truncated


def parse_maps(maps_bytes: bytes) -> list[MapRegion]:
    """Parse Stage 2 maps.json regions into address ranges with normalized image bases."""
    raw = parse(maps_bytes)
    if not isinstance(raw, list):
        raise ValueError("maps.json must be a JSON array")
    regions: list[MapRegion] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        start = normalize_rva(entry.get("start"))
        end = normalize_rva(entry.get("end"))
        if start is None or end is None or end <= start:
            continue
        explicit_img_base = normalize_rva(entry.get("image_base") or entry.get("module_base"))
        file_off = normalize_rva(entry.get("file_offset") or entry.get("offset") or entry.get("p_offset"))
        raw_base = normalize_rva(entry.get("base"))
        has_explicit = explicit_img_base is not None or (raw_base is not None and raw_base != start)
        if explicit_img_base is not None:
            base = explicit_img_base
        elif raw_base is not None:
            base = raw_base
        elif file_off is not None:
            base = start - file_off
        else:
            base = start
        regions.append(MapRegion(
            start=start,
            end=end,
            base=base,
            flags=str(entry.get("flags") or ""),
            path=entry.get("path"),
            module=entry.get("module") or entry.get("path"),
            file_offset=file_off,
            has_explicit_base=has_explicit,
        ))
    return regions


def _implied_region_base(region: MapRegion) -> int | None:
    if region.start >= region.end or region.base > region.start or region.base < 0:
        return None
    if region.file_offset is not None:
        if region.file_offset < 0 or region.file_offset > region.start:
            return None
        cand = region.start - region.file_offset
        if region.has_explicit_base and region.base != cand:
            return None
        return cand if region.base == region.start else region.base
    return region.base


def _region_identity_match(a: MapRegion, b: MapRegion) -> bool:
    return (
        a is b
        or (a.start, a.end, a.base, a.flags, a.path, a.module, a.file_offset)
        == (b.start, b.end, b.base, b.flags, b.path, b.module, b.file_offset)
    )


def _segments_same_instance(
    cluster: list[MapRegion],
    prev: MapRegion,
    curr: MapRegion,
    other_regions: list[MapRegion],
) -> bool:
    prev_base = _implied_region_base(prev)
    curr_base = _implied_region_base(curr)
    if prev_base is None or curr_base is None or prev.end > curr.start:
        return False
    if prev.has_explicit_base or curr.has_explicit_base or prev.file_offset is not None or curr.file_offset is not None:
        if prev_base != curr_base:
            return False
    else:
        if curr.start != prev.end:
            return False
        if curr.is_exec and any(seg.is_exec for seg in cluster):
            return False
        prev_flags = prev.flags.lower()
        curr_flags = curr.flags.lower()
        if ("write" in prev_flags or "w" in prev_flags) and not ("write" in curr_flags or "w" in curr_flags):
            return False
    if any(other.start < other.end and not (other.end <= prev.end or other.start >= curr.start) for other in other_regions):
        return False
    return True


def _module_base_for_region(chosen: MapRegion, regions: list[MapRegion]) -> int | None:
    if _implied_region_base(chosen) is None:
        return None
    mod_key = chosen.path or chosen.module
    if not mod_key:
        return _implied_region_base(chosen)
    same_mod = sorted(
        (r for r in regions if (r.path or r.module) == mod_key),
        key=lambda r: (r.start, r.end),
    )
    if not same_mod:
        return _implied_region_base(chosen)
    if any(r.start >= r.end for r in same_mod):
        return None
    for idx in range(1, len(same_mod)):
        if same_mod[idx - 1].end > same_mod[idx].start:
            if any(_region_identity_match(r, chosen) and not (r.end <= same_mod[idx].start or r.start >= same_mod[idx - 1].end)
                   for r in (same_mod[idx - 1], same_mod[idx])):
                return None

    other_regions = [r for r in regions if (r.path or r.module) != mod_key]
    clusters: list[list[MapRegion]] = [[same_mod[0]]]
    for curr in same_mod[1:]:
        cluster = clusters[-1]
        if _segments_same_instance(cluster, cluster[-1], curr, other_regions):
            cluster.append(curr)
        else:
            clusters.append([curr])

    matching_clusters = [c for c in clusters if any(_region_identity_match(r, chosen) for r in c)]
    if len(matching_clusters) != 1:
        return None
    bases = [_implied_region_base(r) for r in matching_clusters[0]]
    if any(b is None for b in bases):
        return None
    mod_base = min(b for b in bases if b is not None)
    return mod_base if mod_base <= chosen.start else None


def resolve_pc_region(pc: int, regions: list[MapRegion]) -> tuple[MapRegion | None, int | None]:
    """Resolve runtime PC into its unique memory mapping and per-instance image-relative RVA."""
    matches = [region for region in regions if region.start < region.end and region.start <= pc < region.end]
    if len(matches) != 1:
        return None, None
    chosen = matches[0]
    module_base = _module_base_for_region(chosen, regions)
    if module_base is None:
        return None, None
    rva = pc - module_base
    if rva < 0:
        return None, None
    return chosen, rva


def _normalize_module_id(module_path: str | None, *, target: dict | None = None, uvf_root: Path | None = None) -> str:
    if not module_path:
        return (target or {}).get("binary_path") or "unknown"
    target_bin = (target or {}).get("binary_path")
    if target_bin:
        clean_target = target_bin.lstrip("/")
        if module_path == target_bin or module_path.endswith("/" + clean_target) or os.path.basename(module_path) == os.path.basename(clean_target):
            return target_bin
    if uvf_root is not None:
        uvf_prefix = str(uvf_root.resolve()).rstrip("/") + "/"
        if module_path.startswith(uvf_prefix):
            return "/" + module_path[len(uvf_prefix):]
    return module_path


def _resolve_elf_path(module_path: str | None, *, target: dict | None = None, uvf_root: Path | None = None, base_dir: Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if module_path:
        p = Path(module_path)
        candidates.append(p)
        if uvf_root is not None:
            candidates.append(uvf_root / module_path.lstrip("/"))
        if base_dir is not None:
            candidates.append(base_dir / module_path)
    target_bin = (target or {}).get("binary_path")
    if isinstance(target_bin, str) and target_bin:
        if uvf_root is not None:
            candidates.append(uvf_root / target_bin.lstrip("/"))
        if base_dir is not None:
            candidates.append(base_dir / target_bin)
        candidates.append(Path(target_bin))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class _ElfModule:
    """ELF image reader translating runtime mapping RVA back to executable file bytes."""

    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.arch = "arm"
        self.endianness = "little"
        self.bits = 32
        self.exec_segments: list[tuple[int, int, int, int]] = []
        if ELFFile is not None and self.data.startswith(b"\x7fELF"):
            try:
                with path.open("rb") as fh:
                    ef = ELFFile(fh)
                    self.endianness = "little" if ef.little_endian else "big"
                    self.bits = ef.elfclass
                    mach = ef.header.get("e_machine", "")
                    if "AARCH64" in str(mach):
                        self.arch = "aarch64"
                    elif "ARM" in str(mach):
                        self.arch = "arm"
                    elif "MIPS" in str(mach):
                        self.arch = "mipsel" if ef.little_endian else "mips"
                    elif "PPC64" in str(mach):
                        self.arch = "ppc64"
                    elif "PPC" in str(mach):
                        self.arch = "ppc"
                    elif "X86_64" in str(mach):
                        self.arch = "x86_64"
                    elif "386" in str(mach):
                        self.arch = "x86"
                    load_segs = [seg for seg in ef.iter_segments() if seg["p_type"] == "PT_LOAD"]
                    min_load_va = min((seg["p_vaddr"] & ~0xFFF for seg in load_segs), default=0)
                    for seg in load_segs:
                        if seg["p_flags"] & 0x1:
                            p_off = seg["p_offset"]
                            p_vaddr = seg["p_vaddr"]
                            page_off = p_off & ~0xFFF
                            page_va = p_vaddr & ~0xFFF
                            seg_rva_start = page_va - min_load_va
                            self.exec_segments.append((page_off, seg_rva_start, (p_off - page_off) + seg["p_filesz"], p_vaddr))
            except (ELFError, OSError, ValueError, KeyError, struct.error, EOFError):
                self.exec_segments = []

    def read_code_at_rva(self, rva: int, length: int = 256) -> bytes | None:
        if self.exec_segments:
            for page_off, seg_rva_start, map_filesz, _vaddr in self.exec_segments:
                rel = rva - seg_rva_start
                if 0 <= rel < map_filesz:
                    file_off = page_off + rel
                    end = min(file_off + length, page_off + map_filesz, len(self.data))
                    if file_off < end:
                        return self.data[file_off:end]
        if 0 <= rva < len(self.data):
            return self.data[rva:min(rva + length, len(self.data))]
        return None


def make_capstone(arch: str, endianness: str = "little", *, thumb: bool = False):
    """Instantiate Capstone disassembler configured with detail=True for an ELF arch."""
    if capstone is None:
        return None
    arch_low = (arch or "arm").lower()
    endian_mode = capstone.CS_MODE_BIG_ENDIAN if endianness == "big" else capstone.CS_MODE_LITTLE_ENDIAN
    if arch_low in ("arm", "armeb"):
        mode = (capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM) | endian_mode
        cs = capstone.Cs(capstone.CS_ARCH_ARM, mode)
    elif arch_low in ("aarch64", "arm64"):
        cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian_mode)
    elif arch_low in ("mips", "mipsel"):
        if arch_low == "mipsel":
            endian_mode = capstone.CS_MODE_LITTLE_ENDIAN
        cs = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | endian_mode)
    elif arch_low in ("mips64", "mips64el"):
        cs = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | endian_mode)
    elif arch_low in ("i386", "x86"):
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif arch_low in ("x86_64", "amd64"):
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif arch_low in ("ppc", "powerpc"):
        cs = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN)
    elif arch_low in ("ppc64", "ppc64le"):
        cs = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | endian_mode)
    else:
        return None
    cs.detail = True
    return cs


def _is_cf_insn(insn) -> bool:
    if capstone is None:
        return False
    for grp in getattr(insn, "groups", ()):
        if grp in (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET, capstone.CS_GRP_IRET):
            return True
    if insn.mnemonic.lower() in ("ret", "bx", "bl", "blx", "call", "jmp", "jal", "jalr", "jr"):
        return True
    try:
        _, regs_write = insn.regs_access()
        for reg_id in regs_write:
            if insn.reg_name(reg_id) in ("pc", "rip", "eip"):
                return True
    except capstone.CsError:
        pass
    return False


def _reg_rw(insn) -> tuple[set[str], set[str]]:
    if insn is None or capstone is None:
        return set(), set()
    try:
        reads_ids, writes_ids = insn.regs_access()
    except capstone.CsError:
        return set(), set()
    reads = {insn.reg_name(r) for r in reads_ids if insn.reg_name(r) not in _NOISE_REGS}
    writes = {insn.reg_name(w) for w in writes_ids if insn.reg_name(w) not in _NOISE_REGS}
    return reads, writes


def _multi_reg_mem_pairs(insn, mem_ops: list[TraceRecord]) -> list[tuple[str, TraceRecord]] | None:
    """Map ARM push/pop/ldm/stm register operands 1-to-1 to their ascending memory slots.

    ARM multi-register transfers always lay out the register list in ascending
    architectural order from the lowest memory address upward. Pairing each
    register with its exact slot prevents a single tainted register across a
    callee-save prologue/epilogue from cross-tainting every saved register.
    """
    if insn is None or capstone is None or len(mem_ops) < 2:
        return None
    mn = insn.mnemonic.lower()
    is_push_pop = mn.startswith(("push", "pop"))
    is_ldm_stm = mn.startswith(("ldm", "stm"))
    if not (is_push_pop or is_ldm_stm):
        return None
    ops = getattr(insn, "operands", None)
    if not ops:
        return None
    arm_op_reg = getattr(getattr(capstone, "arm", None), "ARM_OP_REG", None)
    if arm_op_reg is None:
        return None
    start_idx = 0 if is_push_pop else 1
    regs = [insn.reg_name(op.reg) for op in ops[start_idx:] if getattr(op, "type", None) == arm_op_reg]
    if len(regs) < 2:
        return None
    by_addr: dict[int, TraceRecord] = {}
    for m in mem_ops:
        if m.mem_addr:
            by_addr[m.mem_addr] = m
    sorted_mems = [by_addr[a] for a in sorted(by_addr)]
    if len(sorted_mems) != len(regs):
        return None
    return list(zip(regs, sorted_mems))


def _ranges_overlap(a_start: int, a_size: int, b_start: int, b_size: int) -> bool:
    if a_size <= 0 or b_size <= 0:
        return False
    return a_start < b_start + b_size and b_start < a_start + a_size


def _classify_op(insn, mem_ops: list[TraceRecord]) -> str:
    if insn is None:
        if any(m.mem_op == MEM_OP_WRITE for m in mem_ops):
            return "store"
        if any(m.mem_op == MEM_OP_READ for m in mem_ops):
            return "load"
        return "block"
    mn = insn.mnemonic.lower()
    if capstone is not None:
        groups = getattr(insn, "groups", ())
        if capstone.CS_GRP_RET in groups:
            return "ret"
        if capstone.CS_GRP_CALL in groups:
            return "call"
        if capstone.CS_GRP_JUMP in groups:
            return "branch"
    if mn.startswith(("str", "st", "push", "mov")) and any(m.mem_op == MEM_OP_WRITE for m in mem_ops):
        return "store"
    if mn.startswith(("ldr", "ld", "pop")) or any(m.mem_op == MEM_OP_READ for m in mem_ops):
        return "load"
    return mn


def _dedup_normalized(entries: list[tuple[str, str]]) -> list[list[str]]:
    out: list[list[str]] = []
    for mod, rva in entries:
        if not out or out[-1][0] != mod or out[-1][1] != rva:
            out.append([mod, rva])
    return out


def compute_root_cause_slice_hash(normalized_slice: list[list[str]]) -> str:
    """Compute SHA-256 hash over canonical normalized [(module, rva), ...] entries."""
    blob = json.dumps(normalized_slice, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return sha(blob)


def slice_execution(
    trace_records: list[TraceRecord],
    regions: list[MapRegion],
    *,
    target: dict | None = None,
    verdict: dict | None = None,
    fault_module: str | None = None,
    fault_rva: str | int | None = None,
    fault_addr: str | int | None = None,
    oracle: str | None = None,
    uvf_root: Path | None = None,
    base_dir: Path | None = None,
    raw_id: str = "raw_0001",
    finding_id: str = "FF-001",
    target_id: str | None = None,
    window_truncated: bool = False,
    total_event_count: int | None = None,
    max_trace_tail: int | None = None,
    max_slice_steps: int | None = None,
) -> dict:
    """Perform Capstone backward taint slicing and build normalized slice + hash."""
    tail_cap = resolve_trace_tail(max_trace_tail)
    step_cap = resolve_slice_steps(max_slice_steps)
    v = verdict or {}
    oracle_name = oracle or v.get("oracle")
    resolved_target_id = target_id or (target or {}).get("id") or "unknown"
    anchor_mod_raw = fault_module or v.get("fault_module")
    anchor_rva_int = normalize_rva(fault_rva if fault_rva is not None else v.get("fault_rva"))
    anchor_addr_int = normalize_rva(fault_addr if fault_addr is not None else v.get("fault_addr"))
    anchor_mod_norm = _normalize_module_id(anchor_mod_raw, target=target, uvf_root=uvf_root)

    order_valid = _records_order_valid(trace_records)
    records_valid = all(_record_semantics_valid(r.mem_op, r.mem_size, r.mem_addr) for r in trace_records)
    head_truncated = bool(trace_records) and trace_records[0].seq_id > 0
    tail_clipped = len(trace_records) > tail_cap
    count_clipped = total_event_count is not None and total_event_count > len(trace_records)
    ring_clipped = (total_event_count is not None and total_event_count >= RING_CAP_MAX) or len(trace_records) >= RING_CAP_MAX
    structural_truncated = bool(window_truncated) or not order_valid or not records_valid
    prefix_clipped = head_truncated or tail_clipped or count_clipped or ring_clipped

    elf_cache: dict[str, _ElfModule | None] = {}
    cs_cache: dict[tuple[str, str, bool], object] = {}

    def get_elf(mod_path: str | None) -> _ElfModule | None:
        key = mod_path or ""
        if key not in elf_cache:
            epath = _resolve_elf_path(mod_path, target=target, uvf_root=uvf_root, base_dir=base_dir)
            if epath is None:
                elf_cache[key] = None
            else:
                try:
                    elf_cache[key] = _ElfModule(epath)
                except OSError:
                    elf_cache[key] = None
        return elf_cache[key]

    def disasm_at(mod_path: str | None, rva: int, *, limit: int = 32, thumb: bool = False) -> list:
        elf = get_elf(mod_path)
        if elf is None:
            return []
        arch = elf.arch or (target or {}).get("arch", "arm")
        end = elf.endianness or (target or {}).get("endianness", "little")
        ck = (arch, end, thumb)
        if ck not in cs_cache:
            cs_cache[ck] = make_capstone(arch, end, thumb=thumb)
        cs = cs_cache[ck]
        if cs is None:
            return []
        code = elf.read_code_at_rva(rva & ~1 if thumb else rva, limit * 8)
        if not code:
            return []
        insns = list(cs.disasm(code, rva & ~1 if thumb else rva, count=limit))
        return insns

    tail = trace_records[-tail_cap:] if len(trace_records) > tail_cap else trace_records

    resolved: list[tuple[TraceRecord, MapRegion | None, str, int | None]] = []
    for rec in tail:
        reg, rva = resolve_pc_region(rec.pc, regions)
        mod_raw = reg.path or reg.module if reg else None
        mod_norm = _normalize_module_id(mod_raw, target=target, uvf_root=uvf_root)
        resolved.append((rec, reg, mod_norm, rva))

    steps: list[dict] = []
    seen_pc_slot: dict[tuple[str, int], int] = {}

    for idx, (rec, reg, mod_norm, rva) in enumerate(resolved):
        mod_raw = (reg.path or reg.module) if reg else anchor_mod_raw
        if rva is None or not _record_semantics_valid(rec.mem_op, rec.mem_size, rec.mem_addr):
            continue
        is_thumb = bool(rec.pc & 1) and ((target or {}).get("arch", "arm").lower() in ("arm", "armeb"))

        if rec.mem_op == MEM_OP_NONE:
            next_tb_mod = None
            next_tb_rva = None
            for look_idx in range(idx + 1, len(resolved)):
                if resolved[look_idx][0].mem_op == MEM_OP_NONE:
                    next_tb_mod = resolved[look_idx][2]
                    next_tb_rva = resolved[look_idx][3]
                    break
            block_insns = disasm_at(mod_raw, rva, limit=32, thumb=is_thumb)
            if block_insns:
                for insn_idx, insn in enumerate(block_insns):
                    insn_rva = insn.address
                    if insn_idx > 0 and next_tb_rva is not None and mod_norm == next_tb_mod and insn_rva == next_tb_rva:
                        break
                    if steps and steps[-1]["module"] == mod_norm and steps[-1]["rva_int"] == insn_rva:
                        continue
                    step_idx = len(steps)
                    steps.append({
                        "module": mod_norm,
                        "mod_raw": mod_raw,
                        "rva_int": insn_rva,
                        "insn": insn,
                        "mems": [],
                    })
                    seen_pc_slot[mod_norm, insn_rva] = step_idx
                    if anchor_rva_int is not None and mod_norm == anchor_mod_norm and insn_rva == anchor_rva_int:
                        break
                    if _is_cf_insn(insn):
                        break
            else:
                step_idx = len(steps)
                steps.append({
                    "module": mod_norm, "mod_raw": mod_raw, "rva_int": rva, "insn": None, "mems": [],
                })
                seen_pc_slot[mod_norm, rva] = step_idx
        else:
            key = (mod_norm, rva)
            slot = seen_pc_slot.get(key)
            if slot is None or (steps and slot < len(steps) - 48 and steps[-1]["rva_int"] != rva):
                insns = disasm_at(mod_raw, rva, limit=1, thumb=is_thumb)
                slot = len(steps)
                steps.append({
                    "module": mod_norm,
                    "mod_raw": mod_raw,
                    "rva_int": rva,
                    "insn": insns[0] if insns else None,
                    "mems": [],
                })
                seen_pc_slot[key] = slot
            steps[slot]["mems"].append(rec)

    anchor_insn = None
    if anchor_rva_int is not None:
        is_thumb_anchor = bool(anchor_rva_int & 1) and ((target or {}).get("arch", "arm").lower() in ("arm", "armeb"))
        anchor_insns = disasm_at(anchor_mod_raw, anchor_rva_int, limit=1, thumb=is_thumb_anchor)
        anchor_insn = anchor_insns[0] if anchor_insns else None
        if trace_records and (
            not steps or steps[-1]["module"] != anchor_mod_norm or steps[-1]["rva_int"] != anchor_rva_int
        ):
            steps.append({
                "module": anchor_mod_norm,
                "mod_raw": anchor_mod_raw,
                "rva_int": anchor_rva_int,
                "insn": anchor_insn,
                "mems": [],
            })

    ptr_size = 8 if ((target or {}).get("bits") == 64) else 4
    tainted_regs: set[str] = set()
    tainted_mem: set[tuple[int, int]] = set()
    seeded_invalid_free_arg0 = False
    if anchor_insn is not None:
        reads, _ = _reg_rw(anchor_insn)
        tainted_regs.update(r for r in reads if r not in ("pc", "rip", "eip") and r not in _SP_REGS)
        target_reg = next((r for r in ("pc", "rip", "eip", "lr", "ra") if r in reads), next(iter(sorted(reads)), "pc"))
        if not tainted_regs and oracle_name in _ALLOCATOR_ORACLES:
            arg0 = _abi_arg0_reg((target or {}).get("arch"))
            if arg0 is not None:
                tainted_regs.add(arg0)
                target_reg = arg0
                if oracle_name == "heap_invalid_free":
                    seeded_invalid_free_arg0 = True
    else:
        tainted_regs.update({"lr"})
        target_reg = "pc"
    if anchor_addr_int and not seeded_invalid_free_arg0:
        tainted_mem.add((anchor_addr_int, ptr_size))

    slice_reversed: list[dict] = []
    norm_reversed: list[tuple[str, str]] = []
    seen_states: set[tuple[str, int, frozenset[str], frozenset[tuple[int, int]]]] = set()
    step_cap_hit = False

    for idx in range(len(steps) - 1, -1, -1):
        step = steps[idx]
        insn = step["insn"]
        mems: list[TraceRecord] = step["mems"]
        rva_hex = f"0x{step['rva_int']:x}"
        is_anchor = idx == len(steps) - 1
        if not is_anchor and not tainted_regs and not tainted_mem:
            break

        reads, writes = _reg_rw(insn)
        mem_writes = [m for m in mems if m.mem_op == MEM_OP_WRITE]
        mem_reads = [m for m in mems if m.mem_op == MEM_OP_READ]

        reg_hit = bool(writes & tainted_regs)
        mem_hit = any(
            _ranges_overlap(m.mem_addr, max(1, m.mem_size), ta, ts)
            for m in mem_writes
            for ta, ts in tainted_mem
        )
        stack_hit = False

        if not (is_anchor or reg_hit or mem_hit or stack_hit):
            continue

        state_key = (step["module"], step["rva_int"], frozenset(tainted_regs), frozenset(tainted_mem))
        if not is_anchor and state_key in seen_states:
            continue
        seen_states.add(state_key)

        slice_reversed.append({
            "module": step["module"],
            "rva": rva_hex,
            "mnemonic": insn.mnemonic if insn is not None else _classify_op(None, mems),
            "op_str": insn.op_str if insn is not None else "",
            "op": _classify_op(insn, mems),
            "tainted_regs": sorted(tainted_regs),
            "mem_op": ("write" if mem_writes else "read") if mems else None,
            "mem_addr": hex(mems[-1].mem_addr) if mems else None,
        })
        norm_reversed.append((step["module"], rva_hex))
        if len(slice_reversed) >= step_cap:
            step_cap_hit = True
            break

        if reg_hit or is_anchor:
            load_pairs = _multi_reg_mem_pairs(insn, mem_reads) if reg_hit else None
            if load_pairs is not None:
                matched_regs = {r for r, _ in load_pairs if r in tainted_regs}
                for reg_name, mr in load_pairs:
                    if reg_name in matched_regs:
                        tainted_regs.discard(reg_name)
                        if mr.mem_addr:
                            tainted_mem.add((mr.mem_addr, max(1, mr.mem_size)))
                mn_low = insn.mnemonic.lower() if insn is not None else ""
                if mn_low.startswith("ldm") and getattr(insn, "operands", None):
                    base_reg = insn.reg_name(insn.operands[0].reg)
                    if base_reg not in ("pc", "rip", "eip") and base_reg not in _SP_REGS:
                        tainted_regs.add(base_reg)
            else:
                for w in writes:
                    if w not in reads:
                        tainted_regs.discard(w)
                tainted_regs.update(r for r in reads if r not in ("pc", "rip", "eip") and r not in _SP_REGS)
                tainted_regs -= _SP_REGS
                for mr in mem_reads:
                    if mr.mem_addr:
                        tainted_mem.add((mr.mem_addr, max(1, mr.mem_size)))
        if mem_hit:
            store_pairs = _multi_reg_mem_pairs(insn, mem_writes)
            if store_pairs is not None:
                for reg_name, mw in store_pairs:
                    if any(_ranges_overlap(mw.mem_addr, max(1, mw.mem_size), ta, ts) for ta, ts in tainted_mem):
                        if reg_name not in ("pc", "rip", "eip") and reg_name not in _SP_REGS:
                            tainted_regs.add(reg_name)
                mn_low = insn.mnemonic.lower() if insn is not None else ""
                if mn_low.startswith("stm") and getattr(insn, "operands", None):
                    base_reg = insn.reg_name(insn.operands[0].reg)
                    if base_reg not in ("pc", "rip", "eip") and base_reg not in _SP_REGS:
                        tainted_regs.add(base_reg)
            else:
                for mr in mem_reads:
                    if mr.mem_addr:
                        tainted_mem.add((mr.mem_addr, max(1, mr.mem_size)))
                tainted_regs.update(r for r in reads if r not in ("pc", "rip", "eip") and r not in _SP_REGS)
                tainted_regs -= _SP_REGS
            tainted_mem = {
                (ta, ts)
                for ta, ts in tainted_mem
                if not any(
                    mw.mem_addr <= ta and ta + ts <= mw.mem_addr + max(1, mw.mem_size)
                    for mw in mem_writes
                )
            }

    taint_still_live = bool(tainted_regs) or bool(tainted_mem)
    effective_truncated = structural_truncated or step_cap_hit or (prefix_clipped and taint_still_live)
    normalized_slice = _dedup_normalized(norm_reversed)
    if not normalized_slice and anchor_rva_int is not None and trace_records:
        normalized_slice = [[anchor_mod_norm, f"0x{anchor_rva_int:x}"]]
    has_real_deps = (
        bool(trace_records)
        and not effective_truncated
        and bool(normalized_slice)
        and len(slice_reversed) > 1
    )
    slice_hash = compute_root_cause_slice_hash(normalized_slice) if has_real_deps else None

    return {
        "schema_version": "1.0",
        "finding_id": finding_id,
        "raw_id": raw_id,
        "target_id": resolved_target_id,
        "oracle": oracle_name,
        "root_cause_slice_hash": slice_hash,
        "slice_hash": slice_hash,
        "anchor": {
            "module": anchor_mod_norm,
            "fault_rva": f"0x{anchor_rva_int:x}" if anchor_rva_int is not None else None,
            "fault_addr": hex(anchor_addr_int) if anchor_addr_int is not None else None,
            "target_reg": target_reg,
            "disassembly": f"{anchor_insn.mnemonic} {anchor_insn.op_str}".strip() if anchor_insn is not None else None,
        },
        "backward_slice": slice_reversed,
        "normalized_slice": normalized_slice,
        "trace_event_count": len(trace_records) if total_event_count is None else total_event_count,
        "window_truncated": effective_truncated,
    }


def _read_trace_tail_from_file(trace_file: Path, *, allow_partial: bool = True, max_trace_tail: int | None = None) -> tuple[list[TraceRecord], bool, int]:
    """Validate full trace ordering and op semantics, read the last tail_cap records, and detect clipping."""
    tail_cap = resolve_trace_tail(max_trace_tail)
    rec_size = TRACE_RECORD_STRUCT.size
    tpath = Path(trace_file)
    file_size = tpath.stat().st_size
    rem = file_size % rec_size
    if rem != 0 and not allow_partial:
        raise ValueError(f"trace byte length {file_size} is not a multiple of {rec_size}")
    usable = file_size - rem
    total_count = usable // rec_size
    tail_count = min(total_count, tail_cap)
    if total_count == 0:
        return [], bool(rem), 0

    first_seq: int | None = None
    prev_seq: int | None = None
    order_valid = True
    records_valid = True
    tail_offset = (total_count - tail_count) * rec_size
    with tpath.open("rb") as fh:
        remaining = usable
        chunk_bytes = 4096 * rec_size
        while remaining > 0:
            buf = fh.read(min(chunk_bytes, remaining))
            if not buf:
                break
            remaining -= len(buf)
            for seq_id, _pc, mem_addr, mem_op, mem_size in TRACE_RECORD_STRUCT.iter_unpack(buf):
                if first_seq is None:
                    first_seq = seq_id
                elif seq_id != prev_seq + 1:
                    order_valid = False
                    break
                if not _record_semantics_valid(mem_op, mem_size, mem_addr):
                    records_valid = False
                    break
                prev_seq = seq_id
            if not order_valid or not records_valid:
                break
        fh.seek(tail_offset)
        tail_bytes = fh.read(tail_count * rec_size)

    records = [
        TraceRecord(*TRACE_RECORD_STRUCT.unpack_from(tail_bytes, idx * rec_size))
        for idx in range(len(tail_bytes) // rec_size)
    ]
    if not _records_order_valid(records):
        order_valid = False
    if not all(_record_semantics_valid(r.mem_op, r.mem_size, r.mem_addr) for r in records):
        records_valid = False
    structural_truncated = bool(rem) or not order_valid or not records_valid
    return records, structural_truncated, total_count


def slice_from_files(
    trace_file: Path,
    maps_file: Path,
    *,
    target: dict | None = None,
    verdict: dict | None = None,
    fault_module: str | None = None,
    fault_rva: str | int | None = None,
    fault_addr: str | int | None = None,
    oracle: str | None = None,
    uvf_root: Path | None = None,
    base_dir: Path | None = None,
    raw_id: str = "raw_0001",
    finding_id: str = "FF-001",
    target_id: str | None = None,
    allow_partial: bool = True,
    max_trace_tail: int | None = None,
    max_slice_steps: int | None = None,
) -> dict:
    """Parse trace.bin and maps.json from disk and execute backward taint slicing."""
    records, truncated, total_count = _read_trace_tail_from_file(
        trace_file, allow_partial=allow_partial, max_trace_tail=max_trace_tail
    )
    regions = parse_maps(Path(maps_file).read_bytes())
    return slice_execution(
        records,
        regions,
        target=target,
        verdict=verdict,
        fault_module=fault_module,
        fault_rva=fault_rva,
        fault_addr=fault_addr,
        oracle=oracle,
        uvf_root=uvf_root,
        base_dir=base_dir,
        raw_id=raw_id,
        finding_id=finding_id,
        target_id=target_id,
        window_truncated=truncated,
        total_event_count=total_count,
        max_trace_tail=max_trace_tail,
        max_slice_steps=max_slice_steps,
    )
