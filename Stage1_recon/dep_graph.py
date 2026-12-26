"""
Static DT_NEEDED / DT_SONAME dependency graph resolution across extracted ELF targets.

Pure-function helpers over manifest target dicts + auxiliary dynamic-section
metadata (`needed`, `soname`), kept outside `manifest.json` target objects
because the frozen schema (`contracts/schemas/manifest.schema.json`) uses
`additionalProperties: false`.
"""
import os
import posixpath
import re

from . import elf_info

_RUNTIME_LIB_PATTERNS = (
    re.compile(r"^ld(?:[-.]|$)"),
    re.compile(r"^libc(?:[-.]|$)"),
    re.compile(r"^libm(?:[-.]|$)"),
    re.compile(r"^libpthread(?:[-.]|$)"),
    re.compile(r"^libdl(?:[-.]|$)"),
    re.compile(r"^librt(?:[-.]|$)"),
    re.compile(r"^libgcc_s(?:[-.]|$)"),
    re.compile(r"^libstdc\+\+(?:[-.]|$)"),
    re.compile(r"^libcrypt(?:[-.]|$)"),
    re.compile(r"^libnsl(?:[-.]|$)"),
    re.compile(r"^libutil(?:[-.]|$)"),
    re.compile(r"^libresolv(?:[-.]|$)"),
    re.compile(r"^libanl(?:[-.]|$)"),
)


def is_library_path(binary_path):
    """Return True if `binary_path` looks like a shared object (.so)."""
    return binary_path.endswith(".so") or ".so." in binary_path


def is_standard_runtime_lib(name_or_path):
    """Return True for standard C/toolchain runtime libraries (libc, libm, ld-*, etc.)."""
    base = os.path.basename(name_or_path)
    return any(pat.match(base) for pat in _RUNTIME_LIB_PATTERNS)


def build_soname_index(targets, dyn_by_path):
    """Map SONAME, canonical basename, and symlink aliases -> sorted list of .so binary_paths."""
    index = {}
    for t in targets:
        bpath = t["binary_path"]
        if not is_library_path(bpath):
            continue
        names = {os.path.basename(bpath)}
        for alias in t.get("argv0_aliases") or ():
            if alias:
                names.add(alias)
        soname = (dyn_by_path.get(bpath) or {}).get("soname")
        if soname:
            names.add(os.path.basename(soname))
        for name in names:
            index.setdefault(name, set()).add(bpath)
    return {name: sorted(paths) for name, paths in index.items()}


def resolve_needed_lib(lib_name, importer_ld_paths, soname_index, importer_path=None):
    """Resolve a DT_NEEDED library name to a single .so binary_path, or None if absent."""
    candidates = soname_index.get(os.path.basename(lib_name))
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    search_order = elf_info.expand_ld_paths(importer_ld_paths, importer_path, is_static=False)

    by_dir = {posixpath.normpath(posixpath.dirname(c)): c for c in candidates}
    for d in search_order:
        norm = posixpath.normpath(d)
        if norm in by_dir:
            return by_dir[norm]
    return candidates[0]


def resolve_dependencies(targets, dyn_by_path, include_runtime=False):
    """Resolve DT_NEEDED edges and reverse importer lists across all targets.

    Returns `(needed_by, dep_edges)`:
    - `needed_by`: dict mapping `so_binary_path -> sorted list[importer_binary_path]`
    - `dep_edges`: sorted list of `(importer_binary_path, so_binary_path, needed_name)`
      excluding self-dependencies (and excluding standard runtime libs when
      `include_runtime` is False).
    """
    soname_index = build_soname_index(targets, dyn_by_path)
    needed_by = {}
    seen_pairs = set()
    dep_edges = []

    for t in sorted(targets, key=lambda item: item["binary_path"]):
        importer = t["binary_path"]
        dyn = dyn_by_path.get(importer) or {}
        ld_paths = t.get("resolved_ld_paths") or ()
        for lib_name in dyn.get("needed") or ():
            so_path = resolve_needed_lib(lib_name, ld_paths, soname_index, importer_path=importer)
            if not so_path or so_path == importer:
                continue
            needed_by.setdefault(so_path, set()).add(importer)
            if not include_runtime and (
                is_standard_runtime_lib(lib_name) or is_standard_runtime_lib(so_path)
            ):
                continue
            pair = (importer, so_path)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            dep_edges.append((importer, so_path, lib_name))

    needed_by_sorted = {so: sorted(imps) for so, imps in sorted(needed_by.items())}
    dep_edges.sort()
    return needed_by_sorted, dep_edges


_ACTIVE_IMPORTER_MODES = ("daemon_boundary_snapshot", "cgi")


def select_mode_b_libraries(targets, needed_by):
    """Return set of .so binary_paths eligible for Mode B dlopen_trampoline.

    A .so is eligible iff it is not a standard runtime library and is imported
    by at least one active network/CGI target.
    """
    active_importers = {
        t["binary_path"]
        for t in targets
        if t.get("harness_mode") in _ACTIVE_IMPORTER_MODES
    }
    selected = set()
    for t in targets:
        bpath = t["binary_path"]
        if not is_library_path(bpath) or is_standard_runtime_lib(bpath):
            continue
        importers = needed_by.get(bpath) or ()
        if any(imp in active_importers for imp in importers):
            selected.add(bpath)
    return selected


_PARSER_KEYWORDS = (
    "parse", "decode", "unpack", "unmarshal", "json", "xml",
    "tlv", "http", "cgi", "handle", "process", "dispatch", "msg",
)
_LOW_VALUE_PREFIXES = ("_init", "_fini", "__", "init_", "free_", "destroy_", "cleanup_", "close_", "exit_")
_LOW_VALUE_EXACT = {"init", "fini", "free", "close", "exit", "version", "get_version"}

_STRONG_PARSE_RE = re.compile(
    r"(?:^|_)(?:parse|decode|tokener|unmarshal|unpack|loads|loadstring|readmemory|read_memory)",
    re.IGNORECASE,
)
_MULTIARG_PARSE_RE = re.compile(r"(?:withopts|_opts|buffered|unformatted)", re.IGNORECASE)
_NON_BUFFER_ENTRY_RE = re.compile(
    r"(?:create|additem|add_item|addnull|addtrue|addfalse|addbool|addnumber|"
    r"addstring|addraw|addarray|addobject|getobjectitem|getarrayitem|getarraysize|"
    r"geterrorptr|hasobjectitem|detach|delete|replaceitem|insertitem|free|"
    r"duplicate|minify|print|inithooks|object_new|object_object_get|object_get|object_add)",
    re.IGNORECASE,
)


def _seam_rank(sym, daemon_imports):
    low = sym.lower()
    is_imported = sym in daemon_imports
    is_low_val = low in _LOW_VALUE_EXACT or any(low.startswith(p) for p in _LOW_VALUE_PREFIXES)
    non_buffer = bool(_NON_BUFFER_ENTRY_RE.search(low))
    strong = bool(_STRONG_PARSE_RE.search(low)) and not non_buffer
    weak = any(kw in low for kw in _PARSER_KEYWORDS) and not non_buffer
    if strong and not _MULTIARG_PARSE_RE.search(low):
        tier = 0
    elif strong:
        tier = 1
    elif weak:
        tier = 2
    elif not non_buffer:
        tier = 3
    else:
        tier = 4
    return (
        tier,
        0 if is_imported else 1,
        1 if is_low_val else 0,
        sym,
    )


def select_library_seams(so_target, exports, daemon_imports, max_seams=10):
    """Build ranked Mode B `candidate_seams` entries for a shared library target."""
    if not exports:
        return []
    static_base_str = so_target.get("static_base")
    try:
        static_base = int(static_base_str, 16) if static_base_str else 0
    except ValueError:
        static_base = 0

    ranked = sorted(exports, key=lambda item: _seam_rank(item[0], daemon_imports))
    so_path = so_target["binary_path"]
    seams = []
    seen_syms = set()
    for sym, addr in ranked:
        if sym in seen_syms:
            continue
        seen_syms.add(sym)
        rva = addr - static_base if addr >= static_base else addr
        seams.append({
            "symbol": sym,
            "start_rva": hex(rva),
            "end_rva": None,
            "module_path": None,
            "resolves_in": "target_library",
            "reachability_node_id": f"lib:{so_path}!{sym}",
            "input_ptr_reg": None,
            "input_len_reg": None,
            "input_stack_offset": None,
            "max_input_len": 4096,
        })
        if len(seams) >= max_seams:
            break
    return seams


_NVRAM_WRITERS = frozenset({
    "nvram_set", "nvram_unset", "nvram_commit",
    "bcm_nvram_set", "bcm_nvram_commit", "envram_set_value",
})
_NVRAM_READERS = frozenset({
    "nvram_get", "nvram_safe_get", "nvram_default_get", "nvram_get_int", "nvram_match",
    "bcm_nvram_get", "bcm_nvram_match", "envram_get_value",
})
_UNIX_SOCK_RE = re.compile(r"(/(?:var/run|run|tmp)/[A-Za-z0-9_.-]+\.sock)")


def find_ipc_nvram_edges(targets, imports_by_bin, symbols_by_bin, strings_by_bin, nvram_defaults):
    """Build conservative `ipc_nvram_flow` edges between producer and consumer binaries."""
    from . import dict_gen

    nvram_default_keys = set((nvram_defaults or {}).keys())
    all_known_syms = set()
    for b_syms in (imports_by_bin or {}).values():
        all_known_syms.update(b_syms)
    for b_syms in (symbols_by_bin or {}).values():
        all_known_syms.update(b_syms)

    writers = {}
    readers = {}
    nvram_keys_by_bin = {}
    sock_connectors = set()
    sock_binders = set()
    socks_by_bin = {}

    for t in targets:
        bpath = t["binary_path"]
        if is_library_path(bpath):
            continue
        syms = set(imports_by_bin.get(bpath) or ()) | set(symbols_by_bin.get(bpath) or ())
        strs = strings_by_bin.get(bpath) or ()

        if syms & _NVRAM_WRITERS:
            writers[bpath] = syms & _NVRAM_WRITERS
        if syms & _NVRAM_READERS:
            readers[bpath] = syms & _NVRAM_READERS
        if (syms & _NVRAM_WRITERS) or (syms & _NVRAM_READERS):
            keys = set()
            for s in strs:
                if s in all_known_syms or ".so." in s:
                    continue
                if s in nvram_default_keys:
                    keys.add(s)
                elif len(s) >= 4 and dict_gen._NVRAM_KEY_RE.match(s) and dict_gen._nvram_key_allowed(s):
                    keys.add(s)
            if keys:
                nvram_keys_by_bin[bpath] = keys

        if "connect" in syms:
            sock_connectors.add(bpath)
        if syms & {"bind", "listen", "accept"}:
            sock_binders.add(bpath)
        if ("connect" in syms) or (syms & {"bind", "listen", "accept"}):
            socks = {m.group(1) for s in strs for m in _UNIX_SOCK_RE.finditer(s)}
            if socks:
                socks_by_bin[bpath] = socks

    edges = []
    for prod in sorted(writers):
        p_keys = nvram_keys_by_bin.get(prod)
        if not p_keys:
            continue
        for cons in sorted(readers):
            if cons == prod:
                continue
            c_keys = nvram_keys_by_bin.get(cons)
            if not c_keys:
                continue
            shared_known = sorted(p_keys & c_keys & nvram_default_keys)
            shared_all = sorted(p_keys & c_keys)
            if shared_known:
                edges.append((
                    f"bin:{prod}",
                    f"bin:{cons}",
                    f"nvram_set -> nvram_get shared default key(s): {', '.join(shared_known[:5])}",
                    "medium",
                ))
            elif shared_all:
                edges.append((
                    f"bin:{prod}",
                    f"bin:{cons}",
                    f"nvram_set -> nvram_get shared key(s): {', '.join(shared_all[:5])}",
                    "low",
                ))

    for conn in sorted(sock_connectors):
        c_socks = socks_by_bin.get(conn)
        if not c_socks:
            continue
        for bind_bin in sorted(sock_binders):
            if bind_bin == conn:
                continue
            b_socks = socks_by_bin.get(bind_bin)
            if not b_socks:
                continue
            shared_socks = sorted(c_socks & b_socks)
            if shared_socks:
                edges.append((
                    f"bin:{conn}",
                    f"bin:{bind_bin}",
                    f"unix socket connect -> bind via {', '.join(shared_socks[:3])}",
                    "medium",
                ))

    return edges

