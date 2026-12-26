"""
Capstone + readelf static disassembly helpers (no LIEF, pyelftools, or rizin).

Resolves:
1. PLT stub RVAs -> `allocator_hooks` and `nvram_hooks` for dynamic binaries.
2. Direct call xrefs to ingress functions (`recv`/`recvfrom`/`recvmsg`/`read`)
   enclosed within known symbol bounds -> conservative Mode A `candidate_seams`.
3. Direct PLT call xrefs to Mode B `.so` symbols -> `high`-confidence
   `elf_dt_needed_call` reachability edges.
"""
import bisect
import os

import capstone as cs
from capstone import arm, arm64, mips, ppc, x86

from . import elf_info

_ALLOCATOR_FIELDS = (
    ("malloc", "malloc_rva"),
    ("calloc", "calloc_rva"),
    ("realloc", "realloc_rva"),
    ("free", "free_rva"),
)

_NVRAM_FIELDS = (
    ("nvram_get", "nvram_get_rva"),
    ("nvram_safe_get", "nvram_safe_get_rva"),
    ("nvram_default_get", "nvram_default_get_rva"),
    ("nvram_get_int", "nvram_get_int_rva"),
    ("nvram_set", "nvram_set_rva"),
    ("nvram_match", "nvram_match_rva"),
    ("nvram_unset", "nvram_unset_rva"),
)

_INGRESS_FUNCS = ("recv", "recvfrom", "recvmsg", "read")
_CRT_BOILERPLATE = frozenset({
    "_start", "_init", "_fini",
    "deregister_tm_clones", "register_tm_clones",
    "__do_global_dtors_aux", "frame_dummy",
    "__libc_csu_init", "__libc_csu_fini",
    "__libc_start_main", "call_weak_fn",
})
_PLT_SECTION_ORDER = (".plt.sec", ".plt.got", ".plt")
_MAX_DISASM_SECTION_BYTES = 8 * 1024 * 1024


def _parse_static_base(static_base_str):
    if not static_base_str:
        return 0
    try:
        return int(static_base_str, 16)
    except ValueError:
        return 0


def _cs_arch_mode(elf_meta, thumb=False):
    arch = (elf_meta or {}).get("arch")
    endianness = (elf_meta or {}).get("endianness")
    bits = (elf_meta or {}).get("bits")
    endian = cs.CS_MODE_BIG_ENDIAN if endianness == "big" else cs.CS_MODE_LITTLE_ENDIAN

    if arch == "x86_64":
        return cs.CS_ARCH_X86, cs.CS_MODE_64
    if arch == "i386":
        return cs.CS_ARCH_X86, cs.CS_MODE_32
    if arch == "arm":
        return cs.CS_ARCH_ARM, (cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM) | endian
    if arch == "arm64":
        return cs.CS_ARCH_ARM64, cs.CS_MODE_ARM | endian
    if arch == "mips":
        mode = cs.CS_MODE_MIPS64 if bits == 64 else cs.CS_MODE_MIPS32
        return cs.CS_ARCH_MIPS, mode | endian
    if arch == "powerpc":
        return cs.CS_ARCH_PPC, cs.CS_MODE_32 | endian
    if arch == "powerpc64":
        return cs.CS_ARCH_PPC, cs.CS_MODE_64 | endian
    return None


def _read_slice(path, offset, size):
    if size <= 0 or size > _MAX_DISASM_SECTION_BYTES:
        return b""
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            return f.read(size)
    except OSError:
        return b""


def _ror32(val, rot):
    rot &= 31
    if rot == 0:
        return val & 0xFFFFFFFF
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF


def _arm_imm_from_add(ops):
    if len(ops) == 3 and ops[2].type == arm.ARM_OP_IMM:
        return ops[2].imm & 0xFFFFFFFF
    if len(ops) == 4 and ops[2].type == arm.ARM_OP_IMM and ops[3].type == arm.ARM_OP_IMM:
        return _ror32(ops[2].imm & 0xFFFFFFFF, ops[3].imm)
    return None


def _disasm_plt_x86(insns, arch, got_to_sym, got_plt_base):
    found = {}
    is_64 = arch == "x86_64"
    prev = None
    for insn in insns:
        if insn.id == x86.X86_INS_JMP and insn.operands:
            op = insn.operands[0]
            if op.type == x86.X86_OP_MEM:
                target = None
                if is_64 and op.mem.base == x86.X86_REG_RIP:
                    target = insn.address + insn.size + op.mem.disp
                elif not is_64 and op.mem.base == 0 and op.mem.index == 0:
                    target = op.mem.disp & 0xFFFFFFFF
                elif not is_64 and op.mem.base == x86.X86_REG_EBX and got_plt_base is not None:
                    target = (got_plt_base + op.mem.disp) & 0xFFFFFFFF
                if target is not None and target in got_to_sym:
                    stub_addr = (
                        prev.address
                        if prev is not None and prev.mnemonic.startswith("endbr")
                        else insn.address
                    )
                    found[stub_addr] = got_to_sym[target]
        prev = insn
    return found


def _disasm_plt_arm(insns, got_to_sym):
    found = {}
    ip_val = None
    stub_start = None
    for insn in insns:
        ops = insn.operands
        if insn.id == arm.ARM_INS_ADD and len(ops) >= 3 and ops[0].type == arm.ARM_OP_REG and ops[0].reg == arm.ARM_REG_R12:
            imm = _arm_imm_from_add(ops)
            if imm is not None and ops[1].type == arm.ARM_OP_REG:
                if ops[1].reg == arm.ARM_REG_PC:
                    ip_val = (insn.address + 8 + imm) & 0xFFFFFFFF
                    stub_start = insn.address
                    continue
                if ops[1].reg == arm.ARM_REG_R12 and ip_val is not None:
                    ip_val = (ip_val + imm) & 0xFFFFFFFF
                    continue
        if (
            insn.id == arm.ARM_INS_LDR
            and len(ops) >= 2
            and ops[0].type == arm.ARM_OP_REG
            and ops[0].reg == arm.ARM_REG_PC
            and ops[1].type == arm.ARM_OP_MEM
            and ops[1].mem.base == arm.ARM_REG_R12
            and ip_val is not None
            and stub_start is not None
        ):
            target = (ip_val + ops[1].mem.disp) & 0xFFFFFFFF
            if target in got_to_sym:
                found[stub_start] = got_to_sym[target]
        ip_val = None
        stub_start = None
    return found


def _disasm_plt_arm64(insns, got_to_sym):
    found = {}
    pages = {}
    stub_starts = {}
    for insn in insns:
        ops = insn.operands
        if insn.id == arm64.ARM64_INS_ADRP and len(ops) == 2 and ops[0].type == arm64.ARM64_OP_REG and ops[1].type == arm64.ARM64_OP_IMM:
            pages[ops[0].reg] = ops[1].imm
            stub_starts[ops[0].reg] = insn.address
            continue
        if insn.id == arm64.ARM64_INS_LDR and len(ops) == 2 and ops[1].type == arm64.ARM64_OP_MEM:
            base = ops[1].mem.base
            if base in pages:
                target = pages[base] + ops[1].mem.disp
                if target in got_to_sym:
                    found[stub_starts[base]] = got_to_sym[target]
                    pages.pop(base, None)
                    stub_starts.pop(base, None)
    return found


def _disasm_plt_mips(insns, got_to_sym):
    found = {}
    hi_regs = {}
    stub_starts = {}
    for insn in insns:
        ops = insn.operands
        if insn.id == mips.MIPS_INS_LUI and len(ops) == 2 and ops[0].type == mips.MIPS_OP_REG and ops[1].type == mips.MIPS_OP_IMM:
            hi_regs[ops[0].reg] = (ops[1].imm & 0xFFFF) << 16
            stub_starts[ops[0].reg] = insn.address
            continue
        if insn.id == mips.MIPS_INS_LW and len(ops) == 2 and ops[1].type == mips.MIPS_OP_MEM:
            base = ops[1].mem.base
            if base in hi_regs:
                target = (hi_regs[base] + ops[1].mem.disp) & 0xFFFFFFFF
                if target in got_to_sym:
                    found[stub_starts[base]] = got_to_sym[target]
                    hi_regs.pop(base, None)
                    stub_starts.pop(base, None)
    return found


def resolve_plt_stubs(path, elf_meta, sections=None, relocs=None, mips_got=None):
    """Return `(sym_to_plt_va, va_to_plt_sym, got_to_sym)` via readelf + capstone."""
    sections = sections if sections is not None else elf_info.read_sections(path)
    relocs = relocs if relocs is not None else elf_info.read_relocs(path)
    got_to_sym = {}
    for off, rtype, sym in relocs:
        if "JUMP_SLOT" in rtype or "JMP_SLOT" in rtype or "GLOB_DAT" in rtype:
            got_to_sym.setdefault(off, sym)

    arch = (elf_meta or {}).get("arch")
    sym_to_plt_va = {}
    va_to_plt_sym = {}
    if not got_to_sym and arch == "mips":
        m_got, _gp_off, stub_va_to_sym = (
            mips_got if mips_got is not None else elf_info.read_mips_got(path)
        )
        got_to_sym.update(m_got)
        for stub_va, sym in sorted(stub_va_to_sym.items()):
            va_to_plt_sym[stub_va] = sym
            sym_to_plt_va.setdefault(sym, stub_va)
        if sym_to_plt_va:
            return sym_to_plt_va, va_to_plt_sym, got_to_sym

    if not got_to_sym:
        return {}, {}, got_to_sym

    arch_mode = _cs_arch_mode(elf_meta)
    if not arch_mode:
        return {}, {}, got_to_sym
    got_plt_sec = sections.get(".got.plt") or sections.get(".got")
    got_plt_base = got_plt_sec["addr"] if got_plt_sec else None

    md = cs.Cs(*arch_mode)
    md.detail = True

    for sec_name in _PLT_SECTION_ORDER:
        sec = sections.get(sec_name)
        if not sec:
            continue
        code = _read_slice(path, sec["offset"], sec["size"])
        if not code:
            continue
        insns = list(_disasm_resume(md, code, sec["addr"], _min_insn_width(arch)))
        if arch in ("x86_64", "i386"):
            va_map = _disasm_plt_x86(insns, arch, got_to_sym, got_plt_base)
        elif arch == "arm":
            va_map = _disasm_plt_arm(insns, got_to_sym)
        elif arch == "arm64":
            va_map = _disasm_plt_arm64(insns, got_to_sym)
        elif arch == "mips":
            va_map = _disasm_plt_mips(insns, got_to_sym)
        else:
            va_map = {}

        for stub_va, sym in sorted(va_map.items()):
            va_to_plt_sym[stub_va] = sym
            sym_to_plt_va.setdefault(sym, stub_va)

    return sym_to_plt_va, va_to_plt_sym, got_to_sym


def build_allocator_hooks(dyn_meta, static_base_int, plt_vas, libc_path):
    """Return `AllocatorHooks` dict when dynamic PLT stubs for both malloc and free exist."""
    if dyn_meta.get("is_static"):
        return None
    if "malloc" not in plt_vas or "free" not in plt_vas:
        return None
    hooks = {
        "confidence": "high_plt",
        "hook_target": "binary_plt",
        "libc_path": libc_path,
        "module_path": None,
    }
    for sym, field in _ALLOCATOR_FIELDS:
        va = plt_vas.get(sym)
        hooks[field] = hex(va - static_base_int) if (va is not None and va >= static_base_int) else None
    return hooks


def _nvram_hooks_from_vas(va_map, static_base_int, resolves_in, module_path):
    rvas = {}
    found_any = False
    for sym, field in _NVRAM_FIELDS:
        va = va_map.get(sym)
        if va is not None and va >= static_base_int:
            rvas[field] = hex(va - static_base_int)
            found_any = True
        else:
            rvas[field] = None
    if not found_any:
        return None
    return {
        "module_path": module_path,
        "resolves_in": resolves_in,
        **rvas,
    }


def extract_library_nvram_hooks(so_path, rel_so_path, static_base_str):
    """Extract exported `nvram_*` hook RVAs from a vendor `libnvram*.so`."""
    base_int = _parse_static_base(static_base_str)
    exports = dict(elf_info.exported_text_symbols(so_path))
    return _nvram_hooks_from_vas(exports, base_int, "target_library", rel_so_path)


def _call_target_va(insn, arch, got_to_sym):
    ops = insn.operands
    if not ops:
        return None, None
    if arch in ("x86_64", "i386") and insn.id == x86.X86_INS_CALL:
        op = ops[0]
        if op.type == x86.X86_OP_IMM:
            return op.imm, None
        if arch == "x86_64" and op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            got_va = insn.address + insn.size + op.mem.disp
            return None, got_to_sym.get(got_va)
    elif arch == "arm" and insn.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX):
        if ops[0].type == arm.ARM_OP_IMM:
            return ops[0].imm & ~1, None
    elif arch == "arm64" and insn.id == arm64.ARM64_INS_BL:
        if ops[0].type == arm64.ARM64_OP_IMM:
            return ops[0].imm, None
    elif arch == "mips" and insn.id in (mips.MIPS_INS_JAL, mips.MIPS_INS_BAL):
        if ops[0].type == mips.MIPS_OP_IMM:
            return ops[0].imm, None
    elif arch in ("powerpc", "powerpc64") and insn.id == ppc.PPC_INS_BL:
        if ops[0].type == ppc.PPC_OP_IMM:
            return ops[0].imm, None
    return None, None


def _is_return(insn, arch):
    """True if `insn` is a function-return/epilogue (per-arch, used for boundary recovery)."""
    try:
        if cs.CS_GRP_RET in insn.groups:
            return True
    except Exception:
        pass
    ops = insn.operands
    if arch in ("x86_64", "i386"):
        return insn.id in (x86.X86_INS_RET, x86.X86_INS_RETF)
    if arch == "arm":
        if insn.id == arm.ARM_INS_BX and ops and ops[0].type == arm.ARM_OP_REG and ops[0].reg == arm.ARM_REG_LR:
            return True
        if insn.id in (arm.ARM_INS_POP, arm.ARM_INS_LDM) and any(
            o.type == arm.ARM_OP_REG and o.reg == arm.ARM_REG_PC for o in ops
        ):
            return True
        return (
            insn.id == arm.ARM_INS_MOV and len(ops) >= 2
            and ops[0].type == arm.ARM_OP_REG and ops[0].reg == arm.ARM_REG_PC
            and ops[1].type == arm.ARM_OP_REG and ops[1].reg == arm.ARM_REG_LR
        )
    if arch == "arm64":
        return insn.id == arm64.ARM64_INS_RET
    if arch == "mips":
        return insn.id == mips.MIPS_INS_JR and ops and ops[0].type == mips.MIPS_OP_REG and ops[0].reg == mips.MIPS_REG_RA
    if arch in ("powerpc", "powerpc64"):
        return insn.id == ppc.PPC_INS_BLR
    return False


_MAX_SYNTH_FN_BYTES = 0x8000


def _synth_enclosing_bounds(call_va, start_candidates_sorted, sec_lo, sec_hi):
    """Bracket `call_va` between the nearest candidate function-entry below it and the
    next entry above it (both derived from the Capstone sweep: symbol starts, internal
    direct-call targets, and post-return addresses), clamped to the containing section
    and to a sane max size. Returns `(start_va, end_va)` or None."""
    i = bisect.bisect_right(start_candidates_sorted, call_va) - 1
    start = start_candidates_sorted[i] if i >= 0 else sec_lo
    j = bisect.bisect_right(start_candidates_sorted, call_va)
    end = start_candidates_sorted[j] if j < len(start_candidates_sorted) else sec_hi
    start = max(start, sec_lo)
    end = min(end, sec_hi)
    if end - start > _MAX_SYNTH_FN_BYTES:
        end = start + _MAX_SYNTH_FN_BYTES
    if not (start <= call_va < end):
        start = max(sec_lo, call_va - 0x800)
        end = min(sec_hi, call_va + 0x1000)
    return (start, end) if start <= call_va < end else None


def _min_insn_width(arch, thumb=False):
    if arch == "arm":
        return 2 if thumb else 4
    if arch in ("arm64", "mips", "powerpc", "powerpc64"):
        return 4
    return 1


def _disasm_resume(md, code, base, min_width):
    """Linear sweep that skips undecodable bytes instead of stopping at them."""
    mv = memoryview(code)
    off = 0
    n = len(mv)
    while off < n:
        progressed = False
        for insn in md.disasm(mv[off:], base + off):
            progressed = True
            yield insn
            off = max(off + 1, insn.address - base + insn.size)
        if not progressed:
            off += min_width


def _disasm_code_regions(path, elf_meta, sections, func_symbols):
    """Yield instructions across executable code sections (honoring ARM Thumb bit on symbols)."""
    arch = (elf_meta or {}).get("arch")
    base_arch_mode = _cs_arch_mode(elf_meta, thumb=False)
    if not base_arch_mode:
        return

    md_main = cs.Cs(*base_arch_mode)
    md_main.detail = True
    md_thumb = None
    if arch == "arm":
        thumb_mode = _cs_arch_mode(elf_meta, thumb=True)
        md_thumb = cs.Cs(*thumb_mode)
        md_thumb.detail = True

    thumb_ranges = []
    if arch == "arm" and func_symbols:
        for _name, addr, size in func_symbols:
            if addr & 1:
                thumb_ranges.append((addr & ~1, (addr & ~1) + size))
        thumb_ranges.sort()

    for sec_name, sec in sorted(sections.items(), key=lambda kv: kv[1]["addr"]):
        if sec_name in _PLT_SECTION_ORDER or sec_name in (".init", ".fini", ".MIPS.stubs"):
            continue
        if "X" not in (sec.get("flags") or "") and sec_name != ".text":
            continue
        code = _read_slice(path, sec["offset"], sec["size"])
        if not code:
            continue
        mv = memoryview(code)
        sec_start = sec["addr"]
        sec_end = sec_start + len(code)
        arm_step = _min_insn_width(arch)

        if not thumb_ranges:
            yield from _disasm_resume(md_main, mv, sec_start, arm_step)
            continue

        thumb_step = _min_insn_width(arch, thumb=True)
        cursor = sec_start
        for t_start, t_end in thumb_ranges:
            if t_end <= sec_start or t_start >= sec_end:
                continue
            s = max(t_start, cursor)
            e = min(t_end, sec_end)
            if s > cursor:
                yield from _disasm_resume(md_main, mv[cursor - sec_start:s - sec_start], cursor, arm_step)
            if e > s:
                yield from _disasm_resume(md_thumb, mv[s - sec_start:e - sec_start], s, thumb_step)
            cursor = max(cursor, e)
        if cursor < sec_end:
            yield from _disasm_resume(md_main, mv[cursor - sec_start:], cursor, arm_step)


_CG_MAX_FUNCS = 4000
_CG_MAX_EDGES = 16000


def _assemble_call_graph(local_calls, import_calls, func_symbols,
                         start_candidates, code_ranges, base_int, arch):
    """Partition executable code into functions and resolve direct-call edges.

    `local_calls` are `(call_site_va, local_target_va)` direct intra-module calls;
    `import_calls` are `(call_site_va, symbol)` direct PLT calls into tracked `.so`
    exports. Returns function nodes (name -> module-relative RVA hex) plus
    `intra_edges` (caller_name, callee_name) and `import_edges` (caller_name, sym).

    Function names match the convention used elsewhere in this module: a defined
    FUNC symbol's name when one starts the function, otherwise a VA-based
    `fcn_<hex>` identical to the synthesized Mode-A seam naming, so call-graph
    nodes and seam nodes refer to the same function with the same id.
    """
    starts = sorted(start_candidates)
    ranges = sorted(code_ranges)
    if not starts or not ranges:
        return {"functions": {}, "intra_edges": [], "import_edges": []}

    def _section_of(va):
        for lo, hi in ranges:
            if lo <= va < hi:
                return lo, hi
        return None

    def _resolve(va):
        idx = bisect.bisect_right(starts, va) - 1
        if idx < 0:
            return None
        start = starts[idx]
        sec = _section_of(va)
        if sec is None or start < sec[0]:
            return None
        return start

    name_by_start = {}
    for name, addr, _sz in func_symbols:
        clean = (addr & ~1) if arch == "arm" else addr
        name_by_start.setdefault(clean, name)

    def _name(start):
        return name_by_start.get(start) or f"fcn_{start:x}"

    used = set()
    intra = set()
    for site, target in local_calls:
        c = _resolve(site)
        t = _resolve(target)
        if c is None or t is None or c == t:
            continue
        intra.add((c, t))
        used.add(c)
        used.add(t)
    imports = set()
    for site, sym in import_calls:
        c = _resolve(site)
        if c is None:
            continue
        imports.add((c, sym))
        used.add(c)

    kept = set(sorted(used)[:_CG_MAX_FUNCS])
    functions = {}
    for start in sorted(kept):
        rva = start - base_int if start >= base_int else start
        functions[_name(start)] = hex(rva)
    intra_edges = sorted(
        {(_name(a), _name(b)) for a, b in intra if a in kept and b in kept}
    )[:_CG_MAX_EDGES]
    import_edges = sorted(
        {(_name(a), s) for a, s in imports if a in kept}
    )
    return {
        "functions": functions,
        "intra_edges": intra_edges,
        "import_edges": import_edges,
    }


def analyze_binary(path, rel_path, elf_meta, dyn_meta, static_base_str,
                   is_library=False, libc_path=None, linked_nvram_hooks=None,
                   mode_b_syms=(), build_call_graph=False):
    """Analyze PLT hooks, NVRAM hooks, Mode A seams, and direct PLT call xrefs.

    When `build_call_graph` is set, also partition the code into functions and
    emit a direct-call graph (intra-module `intra_call` edges + inter-binary PLT
    call edges into tracked `.so` exports) under the returned `call_graph` key.
    """
    base_int = _parse_static_base(static_base_str)
    sections = elf_info.read_sections(path)
    relocs = elf_info.read_relocs(path)
    arch = elf_meta.get("arch")
    mips_got = elf_info.read_mips_got(path) if arch == "mips" else ({}, {}, {})
    gp_off_to_sym = mips_got[1]
    plt_vas, plt_va_to_sym, got_to_sym = resolve_plt_stubs(
        path, elf_meta, sections=sections, relocs=relocs, mips_got=mips_got
    )
    func_symbols = elf_info.read_defined_func_symbols(path)
    defined_func_vas = {name: addr & ~1 if elf_meta.get("arch") == "arm" else addr for name, addr, _sz in func_symbols}

    allocator_hooks = build_allocator_hooks(dyn_meta, base_int, plt_vas, libc_path)

    nvram_hooks = _nvram_hooks_from_vas(plt_vas, base_int, "binary_path", None)
    if nvram_hooks is None:
        nvram_hooks = _nvram_hooks_from_vas(defined_func_vas, base_int, "binary_path", None)
    if nvram_hooks is None and linked_nvram_hooks is not None:
        nvram_hooks = linked_nvram_hooks

    interesting_syms = (set() if is_library else set(_INGRESS_FUNCS)) | set(mode_b_syms or ())
    call_target_va_to_sym = {
        va: sym for va, sym in plt_va_to_sym.items() if sym in interesting_syms
    }
    if not is_library:
        for sym in _INGRESS_FUNCS:
            if sym in defined_func_vas:
                call_target_va_to_sym.setdefault(defined_func_vas[sym], sym)

    enclosing = []
    for name, addr, size in func_symbols:
        if name in _CRT_BOILERPLATE:
            continue
        clean_addr = (addr & ~1) if arch == "arm" else addr
        enclosing.append((clean_addr, clean_addr + size, name))
    enclosing.sort()
    starts = [item[0] for item in enclosing]

    def _enclosing_func(call_va):
        idx = bisect.bisect_right(starts, call_va) - 1
        steps = 0
        while idx >= 0 and steps < 8:
            s_va, e_va, fn_name = enclosing[idx]
            if s_va <= call_va < e_va:
                return s_va, e_va, fn_name
            idx -= 1
            steps += 1
        return None

    code_ranges = sorted(
        (sec["addr"], sec["addr"] + sec["size"])
        for sec_name, sec in sections.items()
        if sec_name not in _PLT_SECTION_ORDER
        and sec_name not in (".init", ".fini", ".MIPS.stubs")
        and ("X" in (sec.get("flags") or "") or sec_name == ".text")
    )

    def _containing_code_section(va):
        for lo, hi in code_ranges:
            if lo <= va < hi:
                return lo, hi
        return None

    func_start_candidates = {
        ((addr & ~1) if arch == "arm" else addr) for _name, addr, _sz in func_symbols
    }
    pending_uncovered = []

    called_syms = set()
    called_syms_by_func = {}
    seam_funcs = {}
    cg_local_calls = []
    cg_import_calls = []

    run_sweep = build_call_graph or call_target_va_to_sym or (
        interesting_syms and (gp_off_to_sym or (got_to_sym and arch == "x86_64"))
    )
    if run_sweep:
        mips_t9_sym = None
        for insn in _disasm_code_regions(path, elf_meta, sections, func_symbols):
            target_va, got_sym = _call_target_va(insn, arch, got_to_sym)
            if target_va is not None:
                cand = (target_va & ~1) if arch == "arm" else target_va
                if _containing_code_section(cand) is not None:
                    func_start_candidates.add(cand)
                    if build_call_graph:
                        cg_local_calls.append((insn.address, cand))
            if _is_return(insn, arch):
                func_start_candidates.add(insn.address + insn.size)
            if arch == "mips" and gp_off_to_sym:
                ops = insn.operands
                if (
                    insn.id in (mips.MIPS_INS_LW, mips.MIPS_INS_LD)
                    and len(ops) == 2
                    and ops[0].type == mips.MIPS_OP_REG
                    and ops[0].reg == mips.MIPS_REG_T9
                    and ops[1].type == mips.MIPS_OP_MEM
                    and ops[1].mem.base == mips.MIPS_REG_GP
                ):
                    mips_t9_sym = gp_off_to_sym.get(ops[1].mem.disp)
                    continue
                if insn.id == mips.MIPS_INS_JALR and ops and ops[-1].type == mips.MIPS_OP_REG and ops[-1].reg == mips.MIPS_REG_T9:
                    got_sym = mips_t9_sym
                    mips_t9_sym = None
                elif mips_t9_sym is not None and (
                    (ops and ops[0].type == mips.MIPS_OP_REG and ops[0].reg == mips.MIPS_REG_T9)
                    or insn.id in (mips.MIPS_INS_J, mips.MIPS_INS_JR, mips.MIPS_INS_JAL, mips.MIPS_INS_BAL)
                ):
                    mips_t9_sym = None
            callee_sym = got_sym or (call_target_va_to_sym.get(target_va) if target_va is not None else None)
            if not callee_sym or callee_sym not in interesting_syms:
                continue
            called_syms.add(callee_sym)
            if build_call_graph and callee_sym in (mode_b_syms or ()):
                cg_import_calls.append((insn.address, callee_sym))
            enc = _enclosing_func(insn.address)
            if enc is not None:
                s_va, e_va, fn_name = enc
                called_syms_by_func.setdefault(fn_name, set()).add(callee_sym)
                if not is_library and callee_sym in _INGRESS_FUNCS:
                    seam_funcs.setdefault(fn_name, (s_va, e_va))
            else:
                pending_uncovered.append((insn.address, callee_sym))

    if pending_uncovered:
        cand_sorted = sorted(func_start_candidates)
        for call_va, callee_sym in pending_uncovered:
            sec = _containing_code_section(call_va)
            if sec is None:
                continue
            bounds = _synth_enclosing_bounds(call_va, cand_sorted, sec[0], sec[1])
            if bounds is None:
                continue
            s_va, e_va = bounds
            fn_name = f"fcn_{s_va:x}"
            called_syms_by_func.setdefault(fn_name, set()).add(callee_sym)
            if not is_library and callee_sym in _INGRESS_FUNCS:
                seam_funcs.setdefault(fn_name, (s_va, e_va))

    call_graph = None
    if build_call_graph:
        call_graph = _assemble_call_graph(
            cg_local_calls, cg_import_calls, func_symbols,
            func_start_candidates, code_ranges, base_int, arch,
        )

    candidate_seams = []
    if not is_library:
        for fn_name, (s_va, e_va) in sorted(seam_funcs.items(), key=lambda kv: (kv[1][0], kv[0])):
            if s_va < base_int:
                continue
            candidate_seams.append({
                "symbol": fn_name,
                "start_rva": hex(s_va - base_int),
                "end_rva": hex(e_va - base_int),
                "module_path": None,
                "resolves_in": "binary_path",
                "reachability_node_id": f"bin:{rel_path}!{fn_name}",
                "input_ptr_reg": None,
                "input_len_reg": None,
                "input_stack_offset": None,
                "max_input_len": 4096,
            })

    return {
        "allocator_hooks": allocator_hooks,
        "nvram_hooks": nvram_hooks,
        "candidate_seams": candidate_seams,
        "called_syms": called_syms,
        "called_syms_by_func": called_syms_by_func,
        "plt_vas": plt_vas,
        "call_graph": call_graph,
    }
