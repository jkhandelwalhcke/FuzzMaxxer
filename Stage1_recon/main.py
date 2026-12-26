#!/usr/bin/env python3
"""
Recon: SafeUVF extraction, zero-exec ELF cataloging, PLT/seam
disassembly via capstone+readelf, dependency/reachability graphing, and
schema-validated contract emission.
"""
import argparse
import hashlib
import json
import os
import posixpath
import resource
import shutil
import stat
import sys

import jsonschema

from . import (
    auth_surface,
    call_graph,
    daemon_id,
    dep_graph,
    dict_gen,
    disasm_info,
    elf_info,
    extract,
    init_scripts,
    manifest,
    nvram,
    port_scan,
    safe_path,
    seed_gen,
    surface_scan,
)

LIB_DIR_HINTS = ("/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/")
NO_EXEC_BIT_REQUIRED_HINTS = LIB_DIR_HINTS + (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/cgi-bin/",
    "/www/", "/opt/", "/app/",
)

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schemas", "manifest.schema.json")
_VALID_EVIDENCE_TYPES = frozenset({
    "socket_bind_accept", "elf_dt_needed_call", "intra_call",
    "ipc_nvram_flow", "string_cooccurrence",
})
_VALID_CONFIDENCES = frozenset({"high", "medium", "low"})
_LIBC_PREFIXES = ("libc.", "libc-", "libuClibc", "libmusl", "ld-")
_DEFAULT_DAEMON_ARGV = {
    "miniupnpd": ["-d", "-i", "eth0", "-a", "192.168.0.1", "-p", "5000"],
    "minidlna": ["-d", "-f", "/etc/minidlna.conf"],
    "pppoecd": ["eth0", "-d", "-k"],
    "dhcpcd": ["eth0"],
    "dhcps": ["-d", "-p", "0", "-i", "br0", "-F", "192.168.1.100,192.168.1.200"],
    "telnetd": ["-F"],
    "httpd": ["-f"],
    "tftpd": ["-l"],
}
_MULTICALL_DAEMON_APPLETS = frozenset({
    "telnetd",
    "httpd",
    "udhcpd",
    "tftpd",
    "ftpd",
    "ntpd",
    "dnsd",
    "inetd",
})
MANIFEST_ROOT = os.environ.get("STAGE1_MANIFEST_ROOT", "/workspace")


def _telnetd_rejects_foreground_flag(abs_path):
    """True for the D-Link/Realtek standalone telnetd (NOT busybox), identified by
    its distinctive usage string. That build rejects busybox's `-F`
    ("invalid option -- F") and already runs in the foreground, so the default
    `-F` argv must be skipped for it. Everything else keeps `-F`."""
    if not abs_path:
        return False
    try:
        with open(os.path.realpath(abs_path), "rb") as f:
            data = f.read()
    except OSError:
        return False
    return b"[-u user:password] [-t timeout] [-l loginpath]" in data


def _to_manifest_path(abs_path, out_dir, manifest_root=None, fallback_rel=None):
    """Rewrite a host path under `out_dir` to the logical `manifest_root`."""
    root = (manifest_root if manifest_root is not None else os.environ.get("STAGE1_MANIFEST_ROOT", MANIFEST_ROOT)).rstrip("/") or "/"
    real_abs = os.path.realpath(abs_path)
    real_out = os.path.realpath(out_dir)
    try:
        inside = os.path.commonpath([real_abs, real_out]) == real_out
    except ValueError:
        inside = False
    if inside:
        rel = os.path.relpath(real_abs, real_out)
        joined = root if rel == "." else posixpath.join(root, rel.replace(os.sep, "/"))
    elif fallback_rel:
        joined = posixpath.join(root, fallback_rel.lstrip("/"))
    else:
        return abs_path
    if str(abs_path).endswith(("/", os.sep)) and not joined.endswith("/"):
        joined += "/"
    return joined


def _preflight_input(firmware_image):
    """Verify `firmware_image` exists and is a readable regular file or directory."""
    if not os.path.lexists(firmware_image) or not os.path.exists(firmware_image):
        raise FileNotFoundError(f"Firmware path does not exist: {firmware_image}")
    if os.path.isdir(firmware_image):
        os.listdir(firmware_image)
        return "directory"
    if os.path.isfile(firmware_image):
        with open(firmware_image, "rb") as f:
            f.read(1)
        return "file"
    raise ValueError(f"Unsupported firmware input type (expected file or directory): {firmware_image}")


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_dir(root_dir):
    """Deterministic SHA-256 over a pre-extracted rootfs directory tree."""
    root = os.path.abspath(root_dir)
    h = hashlib.sha256()
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for d in dirnames:
            full = os.path.join(dirpath, d)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            tag = "L" if os.path.islink(full) else "D"
            entries.append((rel, tag, full))
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            tag = "L" if os.path.islink(full) else "F"
            entries.append((rel, tag, full))

    entries.sort(key=lambda item: (item[0], item[1]))
    for rel, tag, full in entries:
        if tag == "D":
            h.update(f"D\0{rel}\0".encode("utf-8", errors="surrogateescape"))
        elif tag == "L":
            try:
                target = os.readlink(full)
            except OSError:
                target = ""
            h.update(f"L\0{rel}\0{target}\0".encode("utf-8", errors="surrogateescape"))
        else:
            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    continue
                h.update(f"F\0{rel}\0{st.st_size}\0".encode("utf-8", errors="surrogateescape"))
                with open(full, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
            except OSError:
                continue
    return h.hexdigest()


def _validate_contracts(manifest_doc, reachability_doc):
    with open(_SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = json.load(f)
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(instance=manifest_doc, schema=schema)

    for edge in reachability_doc.get("edges") or ():
        if edge.get("evidence_type") not in _VALID_EVIDENCE_TYPES:
            raise ValueError(f"Invalid reachability evidence_type: {edge.get('evidence_type')!r}")
        if edge.get("confidence") not in _VALID_CONFIDENCES:
            raise ValueError(f"Invalid reachability confidence: {edge.get('confidence')!r}")


def resolve_output_dir(firmware_image):
    firmware_name = os.path.basename(os.path.abspath(firmware_image)) or "firmware"
    return os.path.abspath(os.path.join(".", "output", firmware_name))


def _resolve_libc_path(dyn_meta, ld_paths, soname_index):
    for lib_name in dyn_meta.get("needed") or ():
        base = os.path.basename(lib_name)
        if base.startswith(_LIBC_PREFIXES) and not base.startswith("ld-"):
            resolved = dep_graph.resolve_needed_lib(lib_name, ld_paths, soname_index)
            if resolved:
                return resolved
    return None


def _log(msg):
    """Emit an unbuffered Recon progress line to stderr for live TUI monitoring."""
    print(f"[stage1] {msg}", file=sys.stderr, flush=True)


def run(firmware_image):
    input_type = _preflight_input(firmware_image)

    out_dir = resolve_output_dir(firmware_image)
    os.makedirs(out_dir, exist_ok=True)
    work_dir = os.path.join(out_dir, "work", "uvf")
    if os.path.isdir(work_dir):
        safe_path.make_tree_writable(work_dir)
        shutil.rmtree(work_dir)
    os.makedirs(work_dir, exist_ok=True)

    firmware_id = os.path.basename(os.path.normpath(firmware_image))
    firmware_sha256 = (
        _sha256_file(firmware_image) if input_type == "file" else _sha256_dir(firmware_image)
    )

    print(f"[stage1] extracting {firmware_image} ...", file=sys.stderr, flush=True)
    rootfs_root = extract.extract_firmware(firmware_image, work_dir)
    print(f"[stage1] rootfs root: {rootfs_root}", file=sys.stderr, flush=True)

    diag_dir = os.path.join(out_dir, "_diag")
    os.makedirs(diag_dir, exist_ok=True)

    _log("walking rootfs & indexing init commands ...")
    walked_entries = list(safe_path.walk_safe(rootfs_root))
    all_rel_paths = [rel for _abs, rel in walked_entries]
    init_cmd_paths, init_cmd_basenames = init_scripts.collect_invoked_commands(
        rootfs_root, all_rel_paths
    )

    by_inode = {}
    for abs_path, rel_path in walked_entries:
        has_exec_bit = os.access(abs_path, os.X_OK)
        in_exec_hint_dir = any(h in rel_path for h in NO_EXEC_BIT_REQUIRED_HINTS)
        is_cgi_name = rel_path.endswith(".cgi")
        is_init_cmd = (
            rel_path in init_cmd_paths
            or os.path.basename(rel_path) in init_cmd_basenames
        )
        if not (has_exec_bit or in_exec_hint_dir or is_cgi_name or is_init_cmd):
            continue
        if not elf_info.is_elf(abs_path):
            continue
        try:
            st = os.stat(abs_path)
            inode_key = (st.st_dev, st.st_ino)
        except OSError:
            inode_key = abs_path
        by_inode.setdefault(inode_key, []).append(rel_path)

    _log(f"scanned {len(walked_entries)} rootfs entry(s); cataloging {len(by_inode)} ELF inode(s) ...")
    targets = []
    skipped_targets = []
    dict_entries_by_target = {}
    dyn_by_path = {}
    elf_by_path = {}
    abs_by_path = {}
    is_lib_by_path = {}

    for rel_paths in sorted(by_inode.values(), key=lambda rs: sorted(rs)[0]):
        rel_paths = sorted(rel_paths)
        rel_paths.sort(key=lambda r: (safe_path.is_uvf_symlink(rootfs_root, r), len(r)))
        rel_path = rel_paths[0]
        split_applet_paths = []
        if len(rel_paths) > 1:
            seen_applets = set()
            for r in rel_paths[1:]:
                base = os.path.basename(r)
                if base in _MULTICALL_DAEMON_APPLETS and base not in seen_applets:
                    seen_applets.add(base)
                    split_applet_paths.append(r)
        split_applet_names = {os.path.basename(r) for r in split_applet_paths}
        aliases = sorted(
            set(os.path.basename(r) for r in rel_paths) - split_applet_names
        ) or [os.path.basename(rel_path)]
        abs_path = safe_path.resolve_uvf_path(rootfs_root, rel_path, must_exist=True)
        if not abs_path:
            continue

        elf_meta = elf_info.parse_header(abs_path)
        if elf_meta.get("elf_type") in ("REL", "CORE"):
            continue
        if (
            elf_meta.get("endianness") not in ("little", "big")
            or elf_meta.get("bits") not in (32, 64)
            or elf_meta.get("elf_type") is None
            or elf_meta.get("arch") in (None, "unknown")
        ):
            skipped_targets.append({
                "binary_path": rel_path,
                "reason": "malformed_or_incomplete_elf",
                "header": elf_meta,
            })
            continue

        is_library = dep_graph.is_library_path(rel_path)
        dyn_meta = elf_info.parse_dynamic(abs_path)
        interp = elf_info.parse_interp(abs_path)
        surfaces = surface_scan.classify_surfaces(abs_path)
        qemu_cpu = elf_info.guess_qemu_cpu(elf_meta.get("arch"))
        libc_flavor = elf_info.guess_libc_flavor(
            interp,
            needed=dyn_meta.get("needed"),
            binary_path=rel_path if is_library else None,
        )
        static_base = elf_info.parse_static_base(abs_path)
        abi = elf_info.parse_abi(abs_path, elf_meta)
        binary_sha256 = _sha256_file(abs_path)
        multithreaded = elf_info.is_multithreaded(abs_path, dyn_meta=dyn_meta)

        entry = manifest.build_target_entry(
            rel_path, elf_meta, dyn_meta, interp, surfaces, is_library,
            qemu_cpu=qemu_cpu, libc_flavor=libc_flavor, static_base=static_base, abi=abi,
            binary_sha256=binary_sha256, is_multithreaded=multithreaded,
            target_library=rel_path if is_library else None,
            priority_score=None,
        )
        entry["argv0_aliases"] = aliases
        targets.append(entry)
        dyn_by_path[rel_path] = dyn_meta
        elf_by_path[rel_path] = elf_meta
        abs_by_path[rel_path] = abs_path
        is_lib_by_path[rel_path] = is_library
        dict_entries = dict_gen.generate_dict_entries(abs_path, surfaces)
        dict_entries_by_target[id(entry)] = dict_entries

        for applet_rel in split_applet_paths:
            applet_name = os.path.basename(applet_rel)
            applet_entry = manifest.build_target_entry(
                applet_rel, elf_meta, dyn_meta, interp, surfaces, is_library,
                qemu_cpu=qemu_cpu, libc_flavor=libc_flavor, static_base=static_base, abi=abi,
                binary_sha256=binary_sha256, is_multithreaded=multithreaded,
                target_library=applet_rel if is_library else None,
                priority_score=None,
            )
            applet_entry["argv0_aliases"] = [applet_name]
            targets.append(applet_entry)
            dyn_by_path[applet_rel] = dyn_meta
            elf_by_path[applet_rel] = elf_meta
            abs_by_path[applet_rel] = abs_path
            is_lib_by_path[applet_rel] = is_library
            dict_entries_by_target[id(applet_entry)] = dict_entries

    targets = manifest.disambiguate_ids(targets)
    targets.sort(key=lambda t: t["id"])

    manifest_root = os.environ.get("STAGE1_MANIFEST_ROOT", MANIFEST_ROOT).rstrip("/") or "/"
    real_dict_paths = {}
    real_seeds_dirs = {}
    for entry in targets:
        real_dict_path = os.path.join(out_dir, "recon", "dicts", f"{entry['id']}.dict")
        real_seeds_dir = os.path.join(out_dir, "recon", "seeds", entry["id"]) + "/"
        real_dict_paths[entry["id"]] = real_dict_path
        real_seeds_dirs[entry["id"]] = real_seeds_dir
        entry["dict_path"] = _to_manifest_path(real_dict_path, out_dir, manifest_root)
        entry["seeds_dir"] = _to_manifest_path(real_seeds_dir, out_dir, manifest_root)
        print(f"[stage1]   found target: {entry['id']} ({entry['binary_path']}) surfaces={entry['surfaces']}", file=sys.stderr, flush=True)

    _log(f"scanning NVRAM defaults & init scripts ({len(targets)} target(s)) ...")
    nvram_defaults = nvram.find_nvram_defaults(rootfs_root, all_rel_paths)
    nvram_defaults_path = os.path.join(out_dir, "nvram_defaults.json")
    bare_metal = os.path.realpath(manifest_root) == os.path.realpath(out_dir)
    manifest_uvf_root = _to_manifest_path(
        rootfs_root,
        out_dir,
        manifest_root,
        fallback_rel=None if bare_metal else "uvf_root",
    )
    manifest_nvram_defaults_path = _to_manifest_path(
        nvram_defaults_path, out_dir, manifest_root
    )
    rootfs_setup_ops = init_scripts.parse_startup(rootfs_root, all_rel_paths, targets)
    for t in targets:
        if not t["argv"]:
            base = daemon_id.canonical_daemon_name(
                os.path.basename(t["binary_path"]),
                abs_by_path.get(t["binary_path"], ""),
            )
            default_argv = _DEFAULT_DAEMON_ARGV.get(base)
            if default_argv:
                if base == "telnetd" and _telnetd_rejects_foreground_flag(
                    abs_by_path.get(t["binary_path"])
                ):
                    continue
                t["argv"] = list(default_argv)

    _log("resolving dependencies & Mode-B library seams ...")
    soname_index = dep_graph.build_soname_index(targets, dyn_by_path)
    flavor_by_path = {t["binary_path"]: t["libc_flavor"] for t in targets}
    for t in targets:
        if t["libc_flavor"] != "unknown":
            continue
        libc_path = _resolve_libc_path(
            dyn_by_path[t["binary_path"]], t["resolved_ld_paths"], soname_index
        )
        if libc_path:
            inferred = flavor_by_path.get(libc_path, "unknown")
            if inferred == "unknown":
                inferred = elf_info.guess_libc_flavor(
                    None, binary_path=os.path.realpath(abs_by_path[libc_path])
                )
            if inferred != "unknown":
                t["libc_flavor"] = inferred
    needed_by, dep_edges = dep_graph.resolve_dependencies(targets, dyn_by_path)
    mode_b_libs = dep_graph.select_mode_b_libraries(targets, needed_by)

    imports_by_bin = {}
    for t in targets:
        bpath = t["binary_path"]
        if t.get("harness_mode") in ("daemon_boundary_snapshot", "cgi") or not is_lib_by_path.get(bpath):
            imports_by_bin[bpath] = elf_info.imported_undefined_symbols(abs_by_path[bpath])

    daemon_imports = set()
    for t in targets:
        if t.get("harness_mode") in ("daemon_boundary_snapshot", "cgi"):
            daemon_imports.update(imports_by_bin.get(t["binary_path"], ()))

    mode_b_seams_by_so = {}
    for t in targets:
        bpath = t["binary_path"]
        if bpath in mode_b_libs:
            exports = elf_info.exported_text_symbols(abs_by_path[bpath])
            seams = dep_graph.select_library_seams(t, exports, daemon_imports)
            if seams:
                t["harness_mode"] = "library_dlopen_trampoline"
                t["snapshot_trigger"] = "dlopen_trampoline"
                t["candidate_seams"] = seams
                mode_b_seams_by_so[bpath] = seams

    disasm_count = sum(1 for t in targets if not dep_graph.is_standard_runtime_lib(t["binary_path"]))
    _log(
        f"disassembling binaries for seams & allocators "
        f"({disasm_count}/{len(targets)} target(s), {len(mode_b_seams_by_so)} Mode-B lib(s)) ..."
    )
    libnvram_hooks_by_so = {}
    for t in targets:
        bpath = t["binary_path"]
        if is_lib_by_path.get(bpath) and "nvram" in os.path.basename(bpath).lower():
            hooks = disasm_info.extract_library_nvram_hooks(
                abs_by_path[bpath], bpath, t.get("static_base")
            )
            if hooks:
                libnvram_hooks_by_so[bpath] = hooks

    dep_libs_by_importer = {}
    for imp_path, so_path, _needed_name in dep_edges:
        dep_libs_by_importer.setdefault(imp_path, []).append(so_path)

    called_syms_by_bin = {}
    called_by_func_by_bin = {}
    call_graph_by_bin = {}
    disasm_idx = 0
    for t in targets:
        bpath = t["binary_path"]
        is_lib = is_lib_by_path.get(bpath, False)
        if dep_graph.is_standard_runtime_lib(bpath):
            continue
        disasm_idx += 1
        _log(f"  [{disasm_idx}/{disasm_count}] disassembling {t['id']} ({bpath})")
        linked_sos = dep_libs_by_importer.get(bpath, ())
        linked_nvram = next(
            (libnvram_hooks_by_so[so] for so in linked_sos if so in libnvram_hooks_by_so),
            None,
        )
        linked_mode_b_syms = set()
        for so in linked_sos:
            for seam in mode_b_seams_by_so.get(so, ()):
                if seam["symbol"] in imports_by_bin.get(bpath, ()):
                    linked_mode_b_syms.add(seam["symbol"])

        build_cg = (t.get("harness_mode") is not None) or (bpath in mode_b_libs)
        libc_path = _resolve_libc_path(dyn_by_path[bpath], t["resolved_ld_paths"], soname_index)
        try:
            analysis = disasm_info.analyze_binary(
                abs_by_path[bpath],
                bpath,
                elf_by_path[bpath],
                dyn_by_path[bpath],
                t.get("static_base"),
                is_library=is_lib,
                libc_path=libc_path,
                linked_nvram_hooks=linked_nvram,
                mode_b_syms=linked_mode_b_syms,
                build_call_graph=build_cg,
            )
        except Exception as exc:
            print(f"[stage1][warn] disasm_info.analyze_binary failed for {bpath}: {exc}", file=sys.stderr, flush=True)
            analysis = {
                "allocator_hooks": None,
                "nvram_hooks": None,
                "candidate_seams": [],
                "called_syms": set(),
                "called_syms_by_func": {},
                "plt_vas": {},
                "call_graph": None,
            }
        t["allocator_hooks"] = analysis["allocator_hooks"]
        t["nvram_hooks"] = analysis["nvram_hooks"]
        if not is_lib and analysis["candidate_seams"]:
            t["candidate_seams"] = analysis["candidate_seams"]
        called_syms_by_bin[bpath] = analysis["called_syms"]
        called_by_func_by_bin[bpath] = analysis["called_syms_by_func"]
        if analysis.get("call_graph"):
            call_graph_by_bin[bpath] = analysis["call_graph"]

    _log(
        f"building reachability graph & validating contracts "
        f"(dt_needed={len(dep_edges)}, mode_b_libs={len(mode_b_seams_by_so)}) ..."
    )
    mode_b_edges = []
    for imp_path, so_path, _needed_name in dep_edges:
        imp_syms = imports_by_bin.get(imp_path, ())
        called_by_func = called_by_func_by_bin.get(imp_path, {})
        called_syms = called_syms_by_bin.get(imp_path, ())
        imp_target = next((t for t in targets if t["binary_path"] == imp_path), None)
        mode_a_funcs = {
            s["symbol"] for s in ((imp_target or {}).get("candidate_seams") or ())
            if s.get("resolves_in") == "binary_path"
        }
        for seam in mode_b_seams_by_so.get(so_path, ()):
            sym = seam["symbol"]
            if sym not in imp_syms:
                continue
            dst_node = seam["reachability_node_id"]
            seam_callers = sorted(fn for fn in mode_a_funcs if sym in called_by_func.get(fn, ()))
            if seam_callers:
                for fn in seam_callers:
                    mode_b_edges.append((
                        f"bin:{imp_path}!{fn}",
                        dst_node,
                        f"direct PLT call xref to {sym} in {fn}",
                        "high",
                    ))
            elif sym in called_syms:
                mode_b_edges.append((
                    f"bin:{imp_path}",
                    dst_node,
                    f"direct PLT call xref to {sym}",
                    "high",
                ))
            else:
                mode_b_edges.append((
                    f"bin:{imp_path}",
                    dst_node,
                    f"imported undefined symbol {sym} resolved to {so_path}",
                    "medium",
                ))

    seam_funcs_by_bin = {}
    for t in targets:
        mode_a = {
            s["symbol"] for s in (t.get("candidate_seams") or ())
            if s.get("resolves_in") == "binary_path" and s.get("symbol")
        }
        if mode_a:
            seam_funcs_by_bin[t["binary_path"]] = mode_a
    mode_b_node_by_bin_sym = {}
    for imp_path, so_path, _needed_name in dep_edges:
        for seam in mode_b_seams_by_so.get(so_path, ()):
            node_id = seam.get("reachability_node_id")
            if node_id and seam["symbol"] in imports_by_bin.get(imp_path, ()):
                mode_b_node_by_bin_sym.setdefault(imp_path, {})[seam["symbol"]] = node_id
    cg_func_nodes, cg_intra_edges, cg_inter_edges = call_graph.build_reachable_subgraphs(
        call_graph_by_bin, seam_funcs_by_bin, mode_b_node_by_bin_sym
    )

    symbols_by_bin = {}
    strings_by_bin = {}
    for t in targets:
        bpath = t["binary_path"]
        if is_lib_by_path.get(bpath):
            continue
        abs_p = abs_by_path[bpath]
        symbols_by_bin[bpath] = elf_info.all_symbol_names(abs_p)
        strings_by_bin[bpath] = elf_info.printable_strings(abs_p)

    ipc_edges = dep_graph.find_ipc_nvram_edges(
        targets, imports_by_bin, symbols_by_bin, strings_by_bin, nvram_defaults
    )

    manifest_doc = manifest.build_manifest(
        firmware_id=firmware_id,
        firmware_sha256=firmware_sha256,
        uvf_root=manifest_uvf_root,
        nvram_defaults_path=manifest_nvram_defaults_path,
        targets=targets,
        rootfs_setup_ops=rootfs_setup_ops,
    )
    ports_by_target = port_scan.resolve_ports(rootfs_root, all_rel_paths, targets, nvram_defaults)
    # Pre-auth surface classification per target (stage1 is the only stage that
    # can observe the evidence; stage3 carries unauthenticated/auth_evidence from
    # the ingress node into the pre-auth argument). See auth_surface.
    preauth_by_target = {}
    for t in targets:
        bp = t["binary_path"]
        # Libraries are not network entry points; a .so embedding a daemon's
        # marker string must not inherit that daemon's pre-auth verdict.
        if bp.endswith(".so") or ".so." in bp:
            continue
        ap = abs_by_path.get(t["binary_path"])
        canonical = daemon_id.canonical_daemon_name(
            os.path.basename(t["binary_path"]), ap or ""
        )
        data = b""
        if ap:
            try:
                with open(ap, "rb") as fh:
                    data = fh.read(auth_surface._MAX_SCAN)
            except OSError:
                data = b""
        preauth_by_target[t["id"]] = auth_surface.classify_preauth(
            canonical, t.get("surfaces") or (), data
        )

    reachability_doc = manifest.build_reachability(
        firmware_id,
        targets,
        dep_edges=dep_edges,
        preauth_by_target=preauth_by_target,
        ports_by_target=ports_by_target,
        mode_b_edges=mode_b_edges,
        ipc_edges=ipc_edges,
        cg_func_nodes=cg_func_nodes,
        cg_intra_edges=cg_intra_edges,
        cg_inter_edges=cg_inter_edges,
    )

    _validate_contracts(manifest_doc, reachability_doc)

    _log(
        f"writing manifest, reachability ({len(reachability_doc.get('edges') or ())} edge(s)), "
        f"& generating dicts/seeds ({len(targets)} target(s)) ..."
    )
    _write_json(os.path.join(out_dir, "manifest.json"), manifest_doc)
    _write_json(os.path.join(out_dir, "reachability.json"), reachability_doc)
    _write_json(nvram_defaults_path, nvram_defaults)
    _write_json(os.path.join(diag_dir, "dep_graph.json"), {
        "needed_by": needed_by,
        "dt_needed_edge_count": len(dep_edges),
        "mode_b_edge_count": len(mode_b_edges),
        "ipc_nvram_edge_count": len(ipc_edges),
    })

    web_hints = seed_gen.extract_webroot_hints(rootfs_root)
    for t in targets:
        dict_file = real_dict_paths[t["id"]]
        seeds_dir = real_seeds_dirs[t["id"]]
        os.makedirs(os.path.dirname(dict_file), exist_ok=True)
        os.makedirs(seeds_dir, exist_ok=True)
        entries = dict_entries_by_target.get(id(t), [])
        dict_gen.write_dict_file(dict_file, entries)
        seeds = seed_gen.generate_seeds(
            t["harness_mode"], t["surfaces"], entries, target_id=t["id"], web_hints=web_hints
        )
        seed_gen.write_seed_files(seeds_dir, seeds)

    self_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    child_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    path_mapping = {manifest_root: out_dir}
    if manifest_uvf_root == posixpath.join(manifest_root, "uvf_root"):
        path_mapping[manifest_uvf_root] = rootfs_root
    _write_json(os.path.join(diag_dir, "stage1_summary.json"), {
        "status": "ok_no_rootfs" if not targets else "ok",
        "input_type": input_type,
        "manifest_root": manifest_root,
        "output_dir": out_dir,
        "path_mapping": path_mapping,
        "rootfs_root": rootfs_root,
        "target_count": len(targets),
        "skipped_targets": skipped_targets,
        "peak_rss_kb": self_rss,
        "peak_child_rss_kb": child_rss,
        "reason": (
            None if targets else
            "No ELF binaries with a plausible rootfs layout (etc+bin/sbin/usr/www) "
            "were found after extraction. This could be a legitimately empty/"
            "kernel-only image (rootfs on a separate flash partition not present "
            "here) -- OR it could mean unblob/binwalk failed to parse this "
            "firmware's container format. Check the extraction logs before "
            "treating this as a benign empty result."
        ),
    })

    print(f"[stage1] done. {len(targets)} target(s) -> {out_dir}", file=sys.stderr, flush=True)
    return manifest_doc, reachability_doc, nvram_defaults


def _write_json(path, doc):
    with open(path, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


def clean_output(firmware_image):
    """Restore permissions on read-only carved files and remove the output directory."""
    out_dir = resolve_output_dir(firmware_image)
    if os.path.exists(out_dir):
        safe_path.make_tree_writable(out_dir)
        shutil.rmtree(out_dir)
    return out_dir


def main():
    parser = argparse.ArgumentParser(description="Firmware recon -- basic firmware ingestion")
    parser.add_argument("firmware_image", help="Firmware image file, or an already-extracted rootfs directory")
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove the output directory for this firmware image (handling read-only carve files) and exit",
    )
    args = parser.parse_args()
    try:
        if args.clean:
            removed = clean_output(args.firmware_image)
            print(f"[stage1] cleaned {removed}", file=sys.stderr, flush=True)
            return
        run(args.firmware_image)
    except (FileNotFoundError, PermissionError, OSError, ValueError) as exc:
        print(f"[stage1][error] {exc}", file=sys.stderr, flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
