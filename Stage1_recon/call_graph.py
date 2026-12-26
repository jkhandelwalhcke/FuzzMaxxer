"""
Attacker-reachable call-graph extraction for inter-binary reachability evidence.

Stage 1's `disasm_info.analyze_binary(build_call_graph=True)` emits a per-binary
direct-call graph (intra-module `intra_call` edges + direct PLT calls into tracked
`.so` exports). This module prunes each binary's full call graph down to the subset
of functions reachable from that binary's network-ingress handlers (Mode-A seams),
so the emitted reachability graph stays an *attacker-reachability* graph -- a
bounded argument rooted at the network edge -- rather than a whole-program dump.

The output node/edge tuples are consumed by `manifest.build_reachability`, which
stitches them in alongside the existing `net:<port> -> seam` and
`importer -> .so` edges. Stage 3 then runs a least-cost path search over the merged
graph to connect a network entry point to the faulting function of a finding.
"""
from collections import defaultdict


def _node_prefix(binary_path):
    return "lib" if (binary_path.endswith(".so") or ".so." in binary_path) else "bin"


def _func_node_id(binary_path, func_name):
    return f"{_node_prefix(binary_path)}:{binary_path}!{func_name}"


_MAX_REACHABLE_PER_BIN = 600


def _forward_reachable(seeds, adjacency, limit):
    """Breadth-first forward closure of `seeds` over `adjacency`, capped at `limit`."""
    reachable = set()
    frontier = sorted(seeds)
    while frontier and len(reachable) < limit:
        nxt = []
        for name in frontier:
            if name in reachable:
                continue
            reachable.add(name)
            if len(reachable) >= limit:
                break
            for callee in sorted(adjacency.get(name, ())):
                if callee not in reachable:
                    nxt.append(callee)
        frontier = nxt
    return reachable


def build_reachable_subgraphs(call_graph_by_bin, seam_funcs_by_bin,
                              mode_b_node_by_bin_sym, max_per_bin=_MAX_REACHABLE_PER_BIN):
    """Build function nodes + call edges for the attacker-reachable subgraphs.

    Args:
      call_graph_by_bin: {binary_path: call_graph dict from disasm_info}.
      seam_funcs_by_bin: {binary_path: set(Mode-A ingress handler function names)}.
      mode_b_node_by_bin_sym: {binary_path: {imported_symbol: lib_seam_node_id}}.

    Returns `(func_nodes, intra_edges, inter_edges)`:
      func_nodes: sorted list of (node_id, rva_hex).
      intra_edges: sorted list of (src_id, dst_id, detail) -- `intra_call`.
      inter_edges: sorted list of (src_id, dst_id, detail) -- function-level
        `elf_dt_needed_call` into a tracked `.so` export seam.
    """
    func_nodes = {}
    intra_edges = set()
    inter_edges = set()

    for bpath in sorted(call_graph_by_bin):
        cg = call_graph_by_bin.get(bpath)
        if not cg or not cg.get("functions"):
            continue
        functions = cg["functions"]
        intra = cg.get("intra_edges") or ()
        imports = cg.get("import_edges") or ()

        adjacency = defaultdict(set)
        for caller, callee in intra:
            adjacency[caller].add(callee)

        seams = {s for s in (seam_funcs_by_bin.get(bpath) or ()) if s in functions}
        if seams:
            seeds = seams
        else:
            seeds = {caller for caller, _sym in imports if caller in functions}
        if not seeds:
            continue

        reachable = _forward_reachable(seeds, adjacency, max_per_bin)

        for name in reachable:
            rva = functions.get(name)
            if rva is not None:
                func_nodes[_func_node_id(bpath, name)] = rva

        for caller, callee in intra:
            if caller in reachable and callee in reachable:
                intra_edges.add((
                    _func_node_id(bpath, caller),
                    _func_node_id(bpath, callee),
                    f"direct call {caller} -> {callee}",
                ))

        sym_to_node = mode_b_node_by_bin_sym.get(bpath) or {}
        for caller, sym in imports:
            if caller not in reachable:
                continue
            dst = sym_to_node.get(sym)
            if dst is None:
                continue
            inter_edges.add((
                _func_node_id(bpath, caller),
                dst,
                f"direct PLT call to {sym} in {caller}",
            ))

    nodes_sorted = sorted(func_nodes.items())
    return nodes_sorted, sorted(intra_edges), sorted(inter_edges)
