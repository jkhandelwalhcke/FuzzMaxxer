"""
Builds manifest.json and reachability.json matching the frozen stage1-recon
contract schemas. Deliberately shallow in a few spots --
see README "Left as TODO for juniors" for the exact list.
"""
import os
import re

from . import elf_info


def _target_id(rel_path):
    base = os.path.basename(rel_path)
    return re.sub(r"[^a-zA-Z0-9_]+", "_", base).strip("_") or "target"


def disambiguate_ids(targets):
    """Given target entries whose 'id' was set from basename alone, rewrite
    any colliding ids by appending a sanitized parent-directory fragment, so
    IDs stay stable across runs instead of depending on dict/list order."""
    from collections import defaultdict

    by_id = defaultdict(list)
    for t in targets:
        by_id[t["id"]].append(t)

    for base_id, group in by_id.items():
        if len(group) <= 1:
            continue
        group.sort(key=lambda t: t["binary_path"])
        for t in group:
            parent = os.path.dirname(t["binary_path"]).strip("/") or "root"
            parent = re.sub(r"[^a-zA-Z0-9_]+", "_", parent).strip("_") or "dir"
            t["id"] = f"{base_id}__{parent}"
    return targets


_DAEMON_SURFACES = ("socket_tcp", "socket_udp", "snmp", "dhcp", "ipc")

_NEVER_DAEMON_NAMES = frozenset({
    "init", "linuxrc", "preinit", "rc", "rcS", "rc.common", "rc.local",
    "dumpleases", "dumpkmap", "dumpmeminfo",
    "halt", "reboot", "poweroff", "shutdown",
})


def build_target_entry(rel_path, elf_meta, dyn_meta, interp, surfaces, is_library,
                        qemu_cpu=None, libc_flavor="unknown", static_base=None, abi=None,
                        binary_sha256=None, is_multithreaded=False, target_library=None,
                        priority_score=None, candidate_seams=None, allocator_hooks=None,
                        nvram_hooks=None):
    is_pie = (not is_library) and elf_meta.get("elf_type") == "DYN" and (
        interp is not None or bool(dyn_meta.get("is_static"))
    )

    target_id = _target_id(rel_path)

    harness_mode = None
    snapshot_trigger = None
    if surfaces and not is_library and any(s in _DAEMON_SURFACES for s in surfaces):
        harness_mode = "daemon_boundary_snapshot"
        snapshot_trigger = "first_recv_return"
    elif "cgi" in surfaces:
        harness_mode = "cgi"
        snapshot_trigger = "main_entry"

    if harness_mode is not None and os.path.basename(rel_path) in _NEVER_DAEMON_NAMES:
        harness_mode = None
        snapshot_trigger = None

    is_static = dyn_meta.get("is_static", True)
    resolved_ld_paths = elf_info.expand_ld_paths(
        dyn_meta.get("ld_paths"), rel_path, is_static=is_static
    )
    resolved_target_lib = target_library if target_library is not None else (rel_path if is_library else None)

    entry = {
        "id": target_id,
        "binary_path": rel_path,
        "binary_sha256": binary_sha256,
        "argv": [],
        "argv0_aliases": [os.path.basename(rel_path)],
        "target_library": resolved_target_lib,
        "arch": elf_meta.get("arch", "unknown"),
        "endianness": elf_meta.get("endianness", "unknown"),
        "bits": elf_meta.get("bits"),
        "abi": abi,
        "qemu_cpu": qemu_cpu,
        "is_pie": is_pie,
        "static_base": static_base,
        "is_static": is_static,
        "libc_flavor": libc_flavor,
        "pt_interp": interp,
        "resolved_ld_paths": resolved_ld_paths,
        "is_multithreaded": bool(is_multithreaded),
        "surfaces": surfaces,
        "harness_mode": harness_mode,
        "snapshot_trigger": snapshot_trigger,
        "candidate_seams": list(candidate_seams) if candidate_seams else [],
        "allocator_hooks": allocator_hooks,
        "nvram_hooks": nvram_hooks,
        "dict_path": f"/output/work/recon/dicts/{target_id}.dict",
        "seeds_dir": f"/output/work/recon/seeds/{target_id}/",
        "diff_priority_rvas": [],
        "priority_score": priority_score,
    }
    if "cgi" in surfaces:
        entry["cgi_config"] = {
            "entry_argv0": os.path.basename(rel_path),
            "fuzzable_envp_keys": ["REQUEST_METHOD", "QUERY_STRING", "HTTP_COOKIE", "CONTENT_LENGTH"],
            "max_envp_value_len": 4096,
            "stdin_fuzzable": True,
            "max_stdin_len": 8192,
        }
    return entry


def build_manifest(firmware_id, firmware_sha256, uvf_root, nvram_defaults_path, targets, rootfs_setup_ops=None):
    return {
        "schema_version": "1.0",
        "rva_convention": "elf_image_base_relative",
        "firmware_id": firmware_id,
        "sha256": firmware_sha256,
        "uvf_root": uvf_root,
        "nvram_defaults_path": nvram_defaults_path,
        "rootfs_setup_ops": rootfs_setup_ops or [],
        "targets": targets,
    }


def _module_node_id(binary_path):
    prefix = "lib" if (binary_path.endswith(".so") or ".so." in binary_path) else "bin"
    return f"{prefix}:{binary_path}"


_NETWORK_INGRESS_PROTOS = {
    "socket_tcp": "TCP",
    "socket_udp": "UDP",
    "snmp": "UDP",
    "dhcp": "UDP",
    "smb": "TCP",
}

_WELL_KNOWN_SURFACE_PORTS = {
    "smb": (445, 139),
}


def build_reachability(firmware_id, targets, dep_edges=None, ports_by_target=None,
                       mode_b_edges=None, ipc_edges=None,
                       cg_func_nodes=None, cg_intra_edges=None, cg_inter_edges=None,
                       preauth_by_target=None):
    nodes = []
    edges = []
    seen_nodes = set()
    seen_ingress = set()
    seen_edges = set()

    def _ensure_func_node(node_id, rva=None):
        if node_id not in seen_nodes:
            seen_nodes.add(node_id)
            nodes.append({"id": node_id, "kind": "function", "rva": rva})

    def _add_edge(src, dst, evidence_type, detail, confidence):
        key = (src, dst, evidence_type, detail)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({
            "src": src,
            "dst": dst,
            "evidence_type": evidence_type,
            "detail": detail,
            "confidence": confidence,
        })

    for t in targets:
        mod_node_id = _module_node_id(t["binary_path"])
        _ensure_func_node(mod_node_id)
        mode_a_seam_ids = []
        for seam in t.get("candidate_seams") or ():
            rnode_id = seam.get("reachability_node_id")
            if rnode_id:
                _ensure_func_node(rnode_id, rva=seam.get("start_rva"))
                if seam.get("resolves_in") == "binary_path":
                    mode_a_seam_ids.append(rnode_id)

        ingress_dsts = mode_a_seam_ids or [mod_node_id]
        resolved_ports = (ports_by_target or {}).get(t["id"]) or ()
        surfaces = t["surfaces"]
        _unauth, _auth_ev = (preauth_by_target or {}).get(t["id"]) or (None, None)
        has_dual_tcp_udp = "socket_tcp" in surfaces and "socket_udp" in surfaces
        seen_protos = set()
        for surface in surfaces:
            proto = _NETWORK_INGRESS_PROTOS.get(surface)
            if not proto or proto in seen_protos:
                continue
            seen_protos.add(proto)
            proto_ports = (
                [
                    (port, detail)
                    for port, detail in resolved_ports
                    if not detail.startswith(("argv flag -p", "argv flag --port"))
                ]
                if proto == "UDP" and has_dual_tcp_udp
                else resolved_ports
            )
            if not proto_ports:
                wk_ports = _WELL_KNOWN_SURFACE_PORTS.get(surface)
                if wk_ports:
                    proto_ports = [
                        (p, f"well-known {surface} default port (no per-target argv/config evidence)")
                        for p in wk_ports
                    ]
            if proto_ports:
                for port, detail in proto_ports:
                    ingress_id = f"net:{proto.lower()}:{port}"
                    if ingress_id not in seen_ingress:
                        seen_ingress.add(ingress_id)
                        nodes.append({
                            "id": ingress_id,
                            "kind": "network_ingress",
                            "proto": proto,
                            "port": port,
                            "unauthenticated": _unauth,
                            "auth_evidence": _auth_ev,
                        })
                    for dst in ingress_dsts:
                        _add_edge(ingress_id, dst, "socket_bind_accept", detail, "medium")
            else:
                ingress_id = f"net:{proto.lower()}:unknown:{t['id']}"
                if ingress_id not in seen_ingress:
                    seen_ingress.add(ingress_id)
                    nodes.append({
                        "id": ingress_id,
                        "kind": "network_ingress",
                        "proto": proto,
                        "port": None,
                        "unauthenticated": _unauth,
                        "auth_evidence": _auth_ev,
                    })
                for dst in ingress_dsts:
                    _add_edge(
                        ingress_id,
                        dst,
                        "string_cooccurrence",
                        f"{surface} keyword match in binary/symbols, exact handler unresolved",
                        "low",
                    )

    for importer_path, so_path, needed_name in dep_edges or ():
        src_node = _module_node_id(importer_path)
        dst_node = _module_node_id(so_path)
        _ensure_func_node(src_node)
        _ensure_func_node(dst_node)
        _add_edge(
            src_node,
            dst_node,
            "elf_dt_needed_call",
            f"DT_NEEDED {needed_name} resolved to {so_path}",
            "medium",
        )

    for src_node, dst_node, detail, confidence in mode_b_edges or ():
        _ensure_func_node(src_node)
        _ensure_func_node(dst_node)
        _add_edge(src_node, dst_node, "elf_dt_needed_call", detail, confidence)

    for src_node, dst_node, detail, confidence in ipc_edges or ():
        _ensure_func_node(src_node)
        _ensure_func_node(dst_node)
        _add_edge(src_node, dst_node, "ipc_nvram_flow", detail, confidence)

    for node_id, rva in cg_func_nodes or ():
        _ensure_func_node(node_id, rva=rva)
    for src_node, dst_node, detail in cg_intra_edges or ():
        _ensure_func_node(src_node)
        _ensure_func_node(dst_node)
        _add_edge(src_node, dst_node, "intra_call", detail, "high")
    for src_node, dst_node, detail in cg_inter_edges or ():
        _ensure_func_node(src_node)
        _ensure_func_node(dst_node)
        _add_edge(src_node, dst_node, "elf_dt_needed_call", detail, "high")

    return {
        "schema_version": "1.0",
        "rva_convention": "elf_image_base_relative",
        "firmware_id": firmware_id,
        "nodes": nodes,
        "edges": edges,
    }
