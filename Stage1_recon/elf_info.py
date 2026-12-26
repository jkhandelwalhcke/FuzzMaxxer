"""
ELF introspection using the host's binutils (`readelf`/`nm`/`strings`) via
subprocess. Intentionally avoids LIEF/pyelftools/rizin.
"""
import functools
import os
import posixpath
import re
import subprocess
import sys


def _run(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return out.stdout
    except FileNotFoundError:
        raise RuntimeError(
            f"required tool not found: {cmd[0]!r} -- install binutils before running Stage 1"
        )
    except Exception as e:
        print(f"[stage1][warn] {cmd[0]} failed on {cmd[-1]!r}: {e}", file=sys.stderr)
        return ""


@functools.lru_cache(maxsize=4096)
def _run_cached(cmd_tuple, path, mtime_ns, size, runner):
    return runner(list(cmd_tuple))


def run_tool(cmd):
    """Run a binutils/strings command, memoized per `(cmd, path, mtime_ns, size)`."""
    path = cmd[-1]
    try:
        st = os.stat(path)
        return _run_cached(tuple(cmd), path, st.st_mtime_ns, st.st_size, _run)
    except OSError:
        return _run(cmd)


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except Exception:
        return False


_MACHINE_MAP = {
    "Advanced Micro Devices X86-64": "x86_64",
    "Intel 80386": "i386",
    "ARM": "arm",
    "AArch64": "arm64",
    "MIPS R3000": "mips",
    "MIPS R4000": "mips",
    "MIPS R10000": "mips",
    "MIPS": "mips",
    "MIPS64": "mips",
    "PowerPC": "powerpc",
    "PowerPC64": "powerpc64",
    "Renesas / SuperH SH": "superh",
    "Tensilica Xtensa Processor": "xtensa",
    "RISC-V": "riscv",
    "Hitachi SH": "superh",
}


def _normalize_machine(machine_str):
    if machine_str in _MACHINE_MAP:
        return _MACHINE_MAP[machine_str]
    up = machine_str.upper()
    if up.startswith("MIPS"):
        return "mips"
    if up.startswith("POWERPC64"):
        return "powerpc64"
    if up.startswith("POWERPC"):
        return "powerpc"
    if up.startswith("ARM"):
        return "arm"
    return machine_str.lower().replace(" ", "_")


def parse_header(path):
    """Returns dict: arch, endianness, bits, elf_type ('EXEC'|'DYN'|'REL'|'CORE'|None)."""
    out = run_tool(["readelf", "-h", path])
    info = {"arch": "unknown", "endianness": "unknown", "bits": None, "elf_type": None}

    m = re.search(r"Class:\s*ELF(\d+)", out)
    if m:
        info["bits"] = int(m.group(1))

    m = re.search(r"Data:.*?(little|big) endian", out, re.IGNORECASE)
    if m:
        info["endianness"] = m.group(1).lower()

    m = re.search(r"Type:\s*(\S+)", out)
    if m:
        t = m.group(1)
        if "EXEC" in t:
            info["elf_type"] = "EXEC"
        elif "DYN" in t:
            info["elf_type"] = "DYN"
        else:
            info["elf_type"] = t

    m = re.search(r"Machine:\s*(.+)", out)
    if m:
        info["arch"] = _normalize_machine(m.group(1).strip())

    return info


def parse_interp(path):
    """Returns the PT_INTERP path string, or None if statically linked / not found."""
    out = run_tool(["readelf", "-p", ".interp", path])
    chunks = []
    for line in out.splitlines():
        m = re.search(r"\]\s+(\S.*\S|\S)\s*$", line)
        if m:
            chunks.append(m.group(1))
    value = "".join(chunks).strip().rstrip("\x00")
    return value if "/" in value else None


def parse_dynamic(path):
    """Returns dict: is_static (bool), needed (list[str]), ld_paths (list[str]), soname (str|None), is_pie_flag (bool)."""
    out = run_tool(["readelf", "-d", "-W", path])
    if not out.strip() or "there is no dynamic section" in out.lower():
        return {"is_static": True, "needed": [], "ld_paths": [], "soname": None, "is_pie_flag": False}

    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[(.+?)\]", out)
    soname_match = re.search(r"\(SONAME\)\s+Library soname:\s+\[(.+?)\]", out)
    soname = soname_match.group(1) if soname_match else None
    ld_paths = []
    for tag in ("RPATH", "RUNPATH"):
        for raw in re.findall(rf"\({tag}\)\s+Library {tag.lower()}:\s+\[(.+?)\]", out):
            ld_paths.extend(p for p in raw.split(":") if p)

    flags_1_match = re.search(r"\(FLAGS_1\)\s+Flags:\s+(.+)", out)
    is_pie_flag = bool(flags_1_match and re.search(r"\bPIE\b", flags_1_match.group(1)))

    base = os.path.basename(path)
    looks_like_so = (soname is not None) or base.endswith(".so") or ".so." in base
    is_static = False
    if not needed and (is_pie_flag or not looks_like_so):
        if parse_interp(path) is None:
            is_static = True

    return {
        "is_static": is_static,
        "needed": needed,
        "ld_paths": ld_paths,
        "soname": soname,
        "is_pie_flag": is_pie_flag,
    }


def expand_ld_paths(raw_ld_paths, binary_path, is_static=False):
    """Expand `$ORIGIN` / `${ORIGIN}` in RPATH/RUNPATH relative to `binary_path`
    and append default loader dirs when dynamically linked."""
    bin_dir = posixpath.dirname(binary_path or "/") or "/"
    out = []
    seen = set()

    def _add(p):
        if p and p not in seen:
            seen.add(p)
            out.append(p)

    for raw in raw_ld_paths or ():
        if not raw:
            continue
        expanded = raw.replace("${ORIGIN}", bin_dir).replace("$ORIGIN", bin_dir)
        if not expanded.startswith("/"):
            expanded = posixpath.join(bin_dir, expanded)
        norm = posixpath.normpath(expanded)
        if norm.startswith("/"):
            _add(norm)

    if not is_static:
        _add("/lib")
        _add("/usr/lib")
    return out


def dynamic_symbol_names(path):
    """Best-effort list of imported/exported dynamic symbol names. Empty for static/stripped binaries.

    Reads `.dynsym` via `readelf -s -W` (same cached call `all_symbol_names`/
    `read_defined_func_symbols` already make) instead of a separate `nm -D` --
    readelf is ~4-6x faster per binary and avoids a third binutils tool.
    """
    return [name for _v, _sz, _t, _b, _ndx, name in _iter_dynsym_symbols(path) if name]


def exported_text_symbols(path):
    """Return sorted list of `(symbol_name, addr_int)` for defined global dynamic `FUNC`
    symbols (the `readelf` equivalent of `nm -D` type `T`)."""
    seen = set()
    results = []
    for val, _sz, sym_type, bind, ndx, name in _iter_dynsym_symbols(path):
        if sym_type != "FUNC" or bind != "GLOBAL" or ndx in ("UND", "ABS", "COM"):
            continue
        if not name or (name, val) in seen:
            continue
        seen.add((name, val))
        results.append((name, val))
    results.sort(key=lambda item: (item[1], item[0]))
    return results


def imported_undefined_symbols(path):
    """Return set of undefined global dynamic symbol names (the `readelf` equivalent of
    `nm -D -u` type `U`) imported by `path`."""
    names = set()
    for _v, _sz, _t, bind, ndx, name in _iter_dynsym_symbols(path):
        if ndx == "UND" and bind == "GLOBAL" and name:
            names.add(name)
    return names


_SYM_LINE_RE = re.compile(
    r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)

_SYMTAB_HEADER_RE = re.compile(r"Symbol table '(\S+)'")


def _iter_dynsym_symbols(path):
    """Yield `(value_int, size_int, sym_type, bind, ndx, name)` for `.dynsym` entries only,
    parsed from the (cached) `readelf -s -W` dump. `.dynsym` is the dynamic symbol table
    `nm -D` reads; tracking the per-table header lets us reuse the same readelf call the
    rest of this module already makes rather than spawning `nm`."""
    out = run_tool(["readelf", "-s", "-W", path])
    current = None
    for line in out.splitlines():
        hdr = _SYMTAB_HEADER_RE.search(line)
        if hdr:
            current = hdr.group(1)
            continue
        if current != ".dynsym":
            continue
        m = _SYM_LINE_RE.match(line)
        if not m:
            continue
        val_hex, size_str, sym_type, bind, _vis, ndx, raw_name = m.groups()
        yield int(val_hex, 16), int(size_str, 0), sym_type, bind, ndx, raw_name.split("@", 1)[0]


def read_defined_func_symbols(path):
    """Return sorted list of `(name, addr_int, size_int)` for defined `FUNC` symbols in .symtab/.dynsym."""
    out = run_tool(["readelf", "-s", "-W", path])
    seen = set()
    funcs = []
    for line in out.splitlines():
        m = _SYM_LINE_RE.match(line)
        if not m:
            continue
        val_hex, size_str, sym_type, _bind, _vis, ndx, raw_name = m.groups()
        if sym_type != "FUNC" or ndx == "UND":
            continue
        addr = int(val_hex, 16)
        size = int(size_str, 0)
        name = raw_name.split("@", 1)[0]
        if not name or addr == 0 or size <= 0:
            continue
        key = (name, addr, size)
        if key not in seen:
            seen.add(key)
            funcs.append(key)
    funcs.sort(key=lambda item: (item[1], -item[2], item[0]))
    return funcs


def all_symbol_names(path):
    """Return set of symbol names from `.dynsym` and `.symtab` (version suffixes stripped)."""
    out = run_tool(["readelf", "-s", "-W", path])
    names = set()
    for line in out.splitlines():
        m = _SYM_LINE_RE.match(line)
        if not m:
            continue
        raw_name = m.group(7)
        name = raw_name.split("@", 1)[0]
        if name:
            names.add(name)
    return names


_SEC_LINE_RE = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+(?:\s+([A-Za-z]+))?(?=\s+\d)"
)


def read_sections(path):
    """Return dict mapping section name -> `{addr, offset, size, flags}`."""
    out = run_tool(["readelf", "-S", "-W", path])
    sections = {}
    for line in out.splitlines():
        m = _SEC_LINE_RE.match(line)
        if not m:
            continue
        name, addr_h, off_h, size_h, flags = m.groups()
        sections[name] = {
            "addr": int(addr_h, 16),
            "offset": int(off_h, 16),
            "size": int(size_h, 16),
            "flags": flags or "",
        }
    return sections


_RELOC_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+(\S+)\s+[0-9a-fA-F]+\s+(\S+)"
)


def read_relocs(path):
    """Return list of `(offset_int, reloc_type, sym_name)` from `readelf -r -W`."""
    out = run_tool(["readelf", "-r", "-W", path])
    relocs = []
    for line in out.splitlines():
        m = _RELOC_LINE_RE.match(line)
        if not m:
            continue
        off_h, rtype, raw_sym = m.groups()
        sym = raw_sym.split("@", 1)[0]
        if sym:
            relocs.append((int(off_h, 16), rtype, sym))
    return relocs


_MIPS_GOT_ENTRY_RE = re.compile(
    r"^\s*([0-9a-fA-F]+)\s+(-?\d+)\(gp\)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+(\S+)\s+(\S+)\s+(\S+)"
)


def read_mips_got(path):
    """Parse `readelf -A` Primary GOT Global entries for MIPS o32 lazy stubs.

    Returns `(got_to_sym, gp_off_to_sym, stub_va_to_sym)`.
    """
    out = run_tool(["readelf", "-A", path])
    got_to_sym = {}
    gp_off_to_sym = {}
    stub_va_to_sym = {}
    in_global = False
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("Global entries:"):
            in_global = True
            continue
        if in_global and not stripped:
            in_global = False
            continue
        if not in_global:
            continue
        m = _MIPS_GOT_ENTRY_RE.match(line)
        if not m:
            continue
        got_hex, gp_off_s, init_hex, sym_val_hex, sym_type, ndx, raw_name = m.groups()
        sym = raw_name.split("@", 1)[0]
        if not sym:
            continue
        got_addr = int(got_hex, 16)
        gp_off = int(gp_off_s)
        got_to_sym.setdefault(got_addr, sym)
        gp_off_to_sym.setdefault(gp_off, sym)
        if ndx == "UND" and sym_type == "FUNC":
            stub_va = int(init_hex, 16) or int(sym_val_hex, 16)
            if stub_va:
                stub_va_to_sym.setdefault(stub_va, sym)
    return got_to_sym, gp_off_to_sym, stub_va_to_sym


def is_multithreaded(path, dyn_meta=None, symbols=None):
    """Return True if `libpthread` is in DT_NEEDED or `pthread_create` is present."""
    for lib in (dyn_meta or {}).get("needed") or ():
        if os.path.basename(lib).startswith("libpthread"):
            return True
    if symbols is None:
        symbols = all_symbol_names(path)
    return "pthread_create" in symbols


def printable_strings(path, min_len=5):
    out = run_tool(["strings", "-n", str(min_len), path])
    return out.splitlines()


_QEMU_CPU_MAP = {
    "arm": "cortex-a9",
    "arm64": "cortex-a57",
    "mips": "24Kc",
    "i386": "pentium2",
    "x86_64": "qemu64",
    "powerpc": "ppc32",
}


def guess_qemu_cpu(arch):
    """Static arch -> default qemu -cpu model lookup."""
    return _QEMU_CPU_MAP.get(arch)


def parse_abi(path, elf_meta):
    """Return ABI string ('eabi_soft', 'eabi_hard', 'o32', 'n32', 'n64', 'sysv', etc.) or None."""
    arch = (elf_meta or {}).get("arch")
    elf_type = (elf_meta or {}).get("elf_type")
    if not arch or arch == "unknown" or not elf_type:
        return None

    hdr = run_tool(["readelf", "-h", path])
    flags_val = 0
    flags_line = ""
    m = re.search(r"Flags:\s*0x([0-9a-fA-F]+)(.*)", hdr)
    if m:
        flags_val = int(m.group(1), 16)
        flags_line = m.group(2)

    if arch == "arm":
        attrs = run_tool(["readelf", "-A", path])
        if (flags_val & 0x400) or re.search(r"Tag_ABI_VFP_args:\s*VFP registers", attrs):
            return "eabi_hard"
        if (flags_val & 0x200) or "Version5 EABI" in flags_line or "Attribute Section: aeabi" in attrs:
            return "eabi_soft"
        return None

    if arch == "mips":
        if (flags_val & 0x20) or "N32" in flags_line:
            return "n32"
        if (flags_val & 0x1000) or "O32" in flags_line or (elf_meta or {}).get("bits") == 32:
            return "o32"
        if (elf_meta or {}).get("bits") == 64:
            return "n64"
        return None

    if arch == "arm64":
        return "aapcs64"
    if arch in ("i386", "x86_64", "powerpc", "powerpc64", "riscv"):
        return "sysv"
    return None


def guess_libc_flavor(interp, needed=None, binary_path=None):
    """Best-effort libc flavor from PT_INTERP, DT_NEEDED loader/libc, or library path."""
    candidates = []
    if interp:
        candidates.append(interp)
    for lib in needed or ():
        candidates.append(lib)
    if binary_path:
        candidates.append(binary_path)
    for cand in candidates:
        name = os.path.basename(str(cand)).lower()
        if "uclibc" in name:
            return "uclibc"
        if "musl" in name:
            return "musl"
        if "ld-linux" in name or "ld.so" in name or "glibc" in name:
            return "glibc"
    return "unknown"


def parse_static_base(path):
    """Returns the lowest PT_LOAD segment's virtual address (hex string),
    i.e. the image's static load base -- or None if unavailable."""
    out = run_tool(["readelf", "-l", "-W", path])
    addrs = []
    for line in out.splitlines():
        if re.match(r"\s*LOAD\b", line):
            m = re.search(r"0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)", line)
            if m:
                addrs.append(int(m.group(2), 16))
    if not addrs:
        return None
    return hex(min(addrs))
