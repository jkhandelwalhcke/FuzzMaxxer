"""Evidence-qualified CWE, reachability, and CVSS v3.1 assessments."""
import bisect
from collections import defaultdict
import heapq
from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP, localcontext

from .intelligence import assess
from .team_ingestion import observed

RULES = {
    "stack_buffer_overflow": "CWE-121", "heap_buffer_overflow": "CWE-122",
    "oob_read": "CWE-125", "oob_write": "CWE-787", "use_after_free": "CWE-416",
    "double_free": "CWE-415", "proven_no_exit": "CWE-835", "algorithmic_amplification": "CWE-407",
    "unbounded_resources": "CWE-400", "uncontrolled_allocation": "CWE-789",
    "unauthorized_disclosure": "CWE-200", "divide_by_zero": "CWE-369",
}
COMPATIBLE = {
    "shadow_call_stack_mismatch": {"stack_buffer_overflow"},
    "allocator_shadow_table": {"heap_buffer_overflow", "oob_read", "oob_write", "use_after_free", "double_free"},
    "cpu_loop_amplification": {"proven_no_exit", "algorithmic_amplification"},
    "memory_exhaustion": {"unbounded_resources", "uncontrolled_allocation"},
    "information_disclosure": {"unauthorized_disclosure"},
    "guest_signal": set(RULES),
    "worksheet_check": {"divide_by_zero"},
}


def classification(row, trace, db):
    oracle = row["oracle"]
    detail = (trace or {}).get("weakness")
    kind = observed(trace, "weakness")
    provisional = RULES.get(detail["value"]) if detail else None
    compatible = kind in COMPATIBLE.get(oracle, ())
    version = None
    entry = None
    if db is not None:
        versions = db.execute("SELECT version FROM cwe WHERE version IS NOT NULL LIMIT 1").fetchone()
        version = versions[0] if versions else None
        if provisional:
            entry = db.execute("SELECT version FROM cwe WHERE id=?", (provisional,)).fetchone()
            version = entry[0] if entry else version

    status, rationale, missing, primary = "unknown", "Weakness mechanism is unresolved.", [], None
    if row["outcome"]["fault_origin"] != "guest":
        status, rationale = "unknown", "Guest fault attribution is unavailable."
        missing.append("guest outcome")
    elif detail and detail["quality"] == "conflicting":
        status, rationale = "contradictory", detail["note"]
        missing.append("reconciled weakness evidence")
    elif not compatible:
        missing.append("observed mechanism consistent with the oracle context")
    elif not row["oracle_evidence"] and "weakness" not in (trace or {}).get("capabilities", ()):
        missing.append("supporting oracle evidence or declared weakness capability")
    elif not entry:
        status, rationale = "candidate", f"Observed {kind} maps to {provisional}."
        missing.append("local catalog entry")
    else:
        status, rationale, primary = "supported", f"Observed {kind}. {detail['note']}", provisional
    candidates = [provisional] if provisional and primary is None and row["outcome"]["fault_origin"] == "guest" else []
    return {"cwe": primary, "cwe_candidates": candidates, "cwe_status": status,
            "cwe_justification": rationale, "cwe_missing_evidence": missing, "cwe_catalog_version": version,
            "cwe_evidence": [row["diagnostic_trace"]] if detail and row["diagnostic_trace"] else []}


def correlation(target, manifest, db, review, weakness=None):
    evidence = {}
    for key in ("vendor", "product", "version"):
        if value := target.get(key) or manifest.get(key):
            evidence[key] = {"value": value, "quality": "observed"}
    _, known = assess(db, {"outcome": {"kind": "unknown"}, "evidence": evidence})
    statuses = {"insufficient_product_or_version": "insufficient_information",
                "strong_requires_verification": "potential_correlation", "weak_candidate": "potential_correlation"}
    result = statuses.get(known["status"], known["status"])
    records = []
    for record in known["records"]:
        item = {k: record[k] for k in ("id", "description", "basis", "status", "source")}
        if record["nvd"]:
            item["nvd_weaknesses"] = record["nvd"][1]
            item["nvd_source"] = "https://nvd.nist.gov/vuln/data-feeds"
            if weakness and any(d.get("value") == weakness for w in item["nvd_weaknesses"]
                                for d in w.get("description", ())):
                item["basis"].append(f"NVD weakness agrees with {weakness}")
        records.append(item)
    if review and review["cve_id"]:
        match = next((x for x in records if x["id"] == review["cve_id"]), None)
        if not match or not (review["cve_basis"] or "").strip():
            raise ValueError("CVE review requires a local candidate and independent evidence")
        match["status"] = result = "independently_verified_correlation"
        match["basis"].append(review["cve_basis"])
    return result, records


_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
_EVIDENCE_RANK = {
    "socket_bind_accept": 0,
    "intra_call": 1,
    "elf_dt_needed_call": 2,
    "ipc_nvram_flow": 3,
}
_RAW_NODE_KEYS = ("id", "kind", "proto", "port", "rva", "unauthenticated", "auth_evidence")


def _parse_int(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def _clean_rva_str(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return hex(value)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _observed_fault_module(row, replay, verdict):
    for obs in (
        verdict,
        ((replay or {}).get("preliminary") or {}).get("response", {}).get("observation"),
    ):
        if isinstance(obs, dict):
            mod = obs.get("fault_module")
            if isinstance(mod, str) and mod.strip():
                return mod.strip()
    for att in (replay or {}).get("attempts") or ():
        if att.get("state") == "match":
            obs = (att.get("response") or {}).get("observation") or {}
            mod = obs.get("fault_module")
            if isinstance(mod, str) and mod.strip():
                return mod.strip()
    mod = (row.get("team_source") or {}).get("fault_module")
    return mod.strip() if isinstance(mod, str) and mod.strip() else None


def resolve_call_chain_rvas(row, *, verdict=None):
    """Resolve runtime call_stack_pcs against mapped_modules into module-relative RVAs."""
    team_source = row.get("team_source") or {}
    rt_ctx = row.get("runtime_context") or {}
    pcs = team_source.get("call_stack_pcs")
    if pcs is None:
        pcs = rt_ctx.get("call_stack_pcs")
    mods = team_source.get("mapped_modules")
    if mods is None:
        mods = rt_ctx.get("mapped_modules")

    segments = []
    mod_bases = {}
    for entry in mods if isinstance(mods, list) else ():
        if not isinstance(entry, dict):
            continue
        start = _parse_int(entry.get("base_addr"))
        end = _parse_int(entry.get("end_addr"))
        path = entry.get("path")
        if not isinstance(path, str) or not path.strip():
            path = None
        if start is None or end is None or end <= start:
            continue
        if path is not None:
            segments.append((path, start, end))
            prev = mod_bases.get(path)
            if prev is None or start < prev:
                mod_bases[path] = start

    resolved = []
    for raw_pc in pcs if isinstance(pcs, list) else ():
        pc = _parse_int(raw_pc)
        if pc is None:
            continue
        for path, start, end in segments:
            if start <= pc < end:
                rva = pc - mod_bases[path]
                resolved.append({"module": path, "rva": f"0x{rva:x}"})
                break

    if resolved:
        return resolved

    for mod_val, off_val in (
        (team_source.get("fault_module"), team_source.get("fault_module_offset")),
        ((verdict or {}).get("fault_module"), (verdict or {}).get("fault_rva")),
    ):
        rva_str = _clean_rva_str(off_val)
        if isinstance(mod_val, str) and mod_val.strip() and rva_str is not None:
            return [{"module": mod_val.strip(), "rva": rva_str}]
    return []


class Reachability:
    def __init__(self, graph, *, raw_nodes=None, raw_edges=None):
        self.nodes = {node["id"]: node for node in (graph or {}).get("nodes", ())}
        self.edges = defaultdict(list)
        self.outgoing = defaultdict(set)
        self.parents = {}
        self._best_cost = {}
        self.raw_nodes = {}
        self.raw_edges = []
        self.raw_edges_by_pair = defaultdict(list)
        for edge in (graph or {}).get("relationships", ()):
            source, dest = edge["source"], edge["destination"]
            self.edges[source, dest].append(edge)
            if edge["state"] == "static_possible":
                self.outgoing[source].add(dest)
        self.targets = defaultdict(list)
        for key, node in self.nodes.items():
            self.targets[node["target_id"]].append(key)
        self.attach_raw_metadata(raw_nodes, raw_edges)

    def attach_raw_metadata(self, raw_nodes=None, raw_edges=None):
        self.raw_nodes = dict(raw_nodes or {})
        self.raw_edges = list(raw_edges or ())
        self.raw_edges_by_pair = defaultdict(list)
        for edge in self.raw_edges:
            src, dst = edge.get("src"), edge.get("dst")
            if src is not None and dst is not None:
                self.raw_edges_by_pair[src, dst].append(edge)
        self._index_function_nodes()
        self._rebuild_paths()

    def _index_function_nodes(self):
        """Index call-graph function nodes by module, sorted by RVA, so a faulting
        PC can be mapped to its enclosing function node (largest start RVA <= PC)."""
        self._func_rvas_by_module = defaultdict(list)
        self._func_nodes_by_module = defaultdict(list)
        by_base = defaultdict(list)
        for nid, node in self.raw_nodes.items():
            if node.get("kind") != "function" or "!" not in nid:
                continue
            rva = _parse_int(node.get("rva"))
            if rva is None:
                continue
            path = nid.partition(":")[2].partition("!")[0]
            by_base[path].append((rva, nid))
        for path, entries in by_base.items():
            entries.sort()
            self._func_rvas_by_module[path] = [rva for rva, _ in entries]
            self._func_nodes_by_module[path] = [nid for _, nid in entries]

    def _crash_function_node(self, module, rva):
        """Map a faulting (module path, RVA int) to its enclosing function node id."""
        if not isinstance(module, str) or rva is None:
            return None
        rvas = self._func_rvas_by_module.get(module)
        nodes = self._func_nodes_by_module.get(module)
        if not rvas:
            base = module.rsplit("/", 1)[-1]
            for path in sorted(self._func_rvas_by_module):
                if path.rsplit("/", 1)[-1] == base:
                    rvas = self._func_rvas_by_module[path]
                    nodes = self._func_nodes_by_module[path]
                    break
        if not rvas:
            return None
        idx = bisect.bisect_right(rvas, rva) - 1
        if idx < 0:
            return None
        return nodes[idx]

    def _crash_reachability(self, row, replay=None, verdict=None):
        """Resolve the faulting function node and the attacker path that reaches it.

        Returns `(crash_node_id, path_node_records)`: the enclosing function node of
        the fault PC, and the least-cost ingress->...->crash chain over the static
        call graph (None when the fault PC maps to no graph node or is unreachable)."""
        chain = resolve_call_chain_rvas(row, verdict=verdict)
        if not chain:
            return None, None
        site = chain[0]
        crash_node = self._crash_function_node(site.get("module"), _parse_int(site.get("rva")))
        if crash_node is None or crash_node not in self.parents:
            return crash_node, None
        path, node = [], crash_node
        while node is not None:
            path.append(node)
            node = self.parents.get(node)
        path.reverse()
        return crash_node, [self._node_record(nid) for nid in path]

    def _ingress_priority(self, node_id):
        raw = self.raw_nodes.get(node_id) or {}
        port = raw.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or port < 0:
            port = None
        if port is None and isinstance(node_id, str) and node_id.startswith("net:"):
            parts = node_id.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                port = int(parts[2])
        admin_band = 1 if port in (21, 22, 23) else 0
        if port is not None and 1 <= port <= 65535:
            port_key = (0, admin_band, port)
        elif port is not None:
            port_key = (1, 0, port)
        else:
            port_key = (2, 0, 0)
        proto = (raw.get("proto") or "").upper()
        if proto == "TCP" or node_id.startswith("net:tcp:"):
            proto_rank = 0
        elif proto == "UDP" or node_id.startswith("net:udp:"):
            proto_rank = 1
        else:
            proto_rank = 2
        return port_key, proto_rank

    def _edge_priority(self, source, dest):
        candidates = self.raw_edges_by_pair.get((source, dest))
        if not candidates:
            return (1, 4)
        best = None
        for edge in candidates:
            conf_rank = _CONFIDENCE_RANK.get(edge.get("confidence"), 2)
            ev_rank = _EVIDENCE_RANK.get(edge.get("evidence_type"), 4)
            rank = (conf_rank, ev_rank)
            if best is None or rank < best:
                best = rank
        return best if best is not None else (1, 4)

    def _rebuild_paths(self):
        external = sorted(k for k, node in self.nodes.items() if node["kind"] == "external_service")
        self.parents = {}
        self._best_cost = {}
        heap = []
        for key in external:
            port_key, proto_rank = self._ingress_priority(key)
            cost = (0, 0, 0, port_key, proto_rank, 0, 0, (key,))
            self.parents[key] = None
            self._best_cost[key] = cost
            heapq.heappush(heap, (cost, key))
        while heap:
            cost, node = heapq.heappop(heap)
            if cost > self._best_cost.get(node, cost):
                continue
            hops, worst_conf, worst_ev, port_key, proto_rank, sum_conf, sum_ev, path_tuple = cost
            for dest in sorted(self.outgoing[node]):
                if dest in path_tuple:
                    continue
                conf_r, ev_r = self._edge_priority(node, dest)
                next_cost = (
                    hops + 1,
                    max(worst_conf, conf_r) if hops > 0 else conf_r,
                    max(worst_ev, ev_r) if hops > 0 else ev_r,
                    port_key,
                    proto_rank,
                    sum_conf + conf_r,
                    sum_ev + ev_r,
                    (*path_tuple, dest),
                )
                prev_best = self._best_cost.get(dest)
                if prev_best is None or next_cost < prev_best:
                    self._best_cost[dest] = next_cost
                    self.parents[dest] = node
                    heapq.heappush(heap, (next_cost, dest))

    def _node_record(self, node_id):
        raw = self.raw_nodes.get(node_id)
        if raw:
            return {k: raw[k] for k in _RAW_NODE_KEYS if k in raw}
        norm = self.nodes.get(node_id) or {}
        kind = norm.get("kind") or "component"
        return {"id": node_id, "kind": kind}

    def assess(
        self,
        row,
        trace,
        target,
        *,
        node_id=None,
        unresolved_seam=False,
        replay=None,
        verdict=None,
        include_v2=None,
    ):
        route = observed(trace, "route")
        target_nodes = {key for key in self.targets[row["target_id"]]
                        if self.nodes[key]["binary_sha256"] == row["binary_sha256"]}
        if node_id is not None:
            target_nodes.intersection_update({node_id})
        if unresolved_seam:
            target_nodes.clear()
        end = min((key for key in target_nodes if key in self.parents), key=lambda k: (self._best_cost[k], k), default=None)
        static_path = []
        while end is not None:
            static_path.append(end)
            end = self.parents[end]
        static_path.reverse()
        observations = []
        status = "static_possible" if len(static_path) > 1 else "unknown"
        if target.get("harness_mode") in ("function_only", "library_harness", "worksheet") and not route:
            status = "harness_only"
        if route:
            nodes = route["node_ids"]
            consistent = (self.nodes.get(nodes[0], {}).get("kind") == "external_service" and nodes[-1] in target_nodes
                          and all(node in self.nodes for node in nodes))
            for pair in zip(nodes, nodes[1:]):
                observations += self.edges.get(pair, ())
            contradictory = any(e["state"] == "contradictory" or
                                (e["authentication"] == "required" and route["authentication"] == "none")
                                for e in observations)
            corroborated = all(any(e["state"] == "static_possible" for e in self.edges.get(pair, ()))
                               for pair in zip(nodes, nodes[1:]))
            status = "runtime_observed"
            if contradictory:
                status = "contradictory"
            elif consistent and corroborated and route["input_influence"]:
                status = "service_level_supported" if row["origin"] == "recorded" else "synthetic_service_path"
        if (trace or {}).get("route") and trace["route"]["quality"] == "conflicting":
            status = "contradictory"
        supported = status in ("service_level_supported", "synthetic_service_path")
        static_edges = [edge for pair in zip(static_path, static_path[1:]) for edge in self.edges.get(pair, ())]

        network_ingress = route["service"] if supported else None
        call_chain = route["node_ids"] if supported else None
        dynamic_trace_verified = True if status == "service_level_supported" else None

        observed_mod = _observed_fault_module(row, replay, verdict)
        live_repro_ok = bool(
            replay
            and replay.get("status") == "stable"
            and replay.get("matches") == 3
            and observed_mod is not None
        )
        if live_repro_ok:
            dynamic_trace_verified = True
            if static_path and static_path[0].startswith("net:") and not supported:
                network_ingress = static_path[0]
                call_chain = list(static_path)
            if status in ("static_possible", "unknown"):
                status = "runtime_observed"

        result = {
            "status": status,
            "network_ingress": network_ingress,
            "call_chain": call_chain,
            "dynamic_trace_verified": dynamic_trace_verified,
            "static_possible_path": static_path or None,
            "static_relationships": static_edges,
            "runtime_relationships": observations,
            "runtime_route": route,
            "authentication": route["authentication"] if route else None,
            "configuration": route["configuration"] if route else None,
            "limitations": [
                "Static relationships do not establish external input influence.",
                "Service assessments apply to the supplied configuration and authentication context.",
            ],
        }
        emit_v2 = (
            bool(self.raw_nodes or self.raw_edges or "team_source" in row or replay is not None or verdict is not None)
            if include_v2 is None
            else bool(include_v2)
        )
        if emit_v2:
            static_path_nodes = [self._node_record(nid) for nid in static_path]
            ingress_node = static_path_nodes[0] if static_path_nodes else None
            raw_unauth = ingress_node.get("unauthenticated") if ingress_node else None
            unauthenticated = raw_unauth if isinstance(raw_unauth, bool) else None
            raw_auth_ev = ingress_node.get("auth_evidence") if ingress_node else None
            auth_evidence = raw_auth_ev if isinstance(raw_auth_ev, str) and raw_auth_ev else None
            has_static_ingress = bool(
                static_path_nodes
                and (
                    static_path_nodes[0]["id"].startswith("net:")
                    or self.nodes.get(static_path_nodes[0]["id"], {}).get("kind") == "external_service"
                )
            )
            confidence = (
                "high"
                if (dynamic_trace_verified is True and has_static_ingress)
                else ("medium" if has_static_ingress else "low")
            )
            crash_node, crash_path = self._crash_reachability(row, replay=replay, verdict=verdict)
            result.update(
                static_path=static_path_nodes,
                dynamic_call_chain_rvas=resolve_call_chain_rvas(row, verdict=verdict),
                unauthenticated=unauthenticated,
                auth_evidence=auth_evidence,
                confidence=confidence,
                crash_function=crash_node,
                attacker_path_to_crash=crash_path,
            )
            if crash_path:
                result["limitations"].append(
                    "Attacker path to the faulting function is a static call-graph "
                    "chain; direct-call edges only (indirect/virtual calls excluded)."
                )
        return result


VALUES = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
          "C": "HLN", "I": "HLN", "A": "HLN"}
D = Decimal


def cvss_base(values):
    """FIRST CVSS 3.1 base equations, sections 7.1 and 7.4."""
    if set(values) != set(VALUES) or any(v not in VALUES[k] or len(v) != 1 for k, v in values.items()):
        raise ValueError("invalid CVSS v3.1 base metrics")
    av, ac, pr, ui, scope, c, i, a = (values[k] for k in VALUES)
    changed = scope == "C"
    impacts = {"H": D(".56"), "L": D(".22"), "N": D(0)}
    with localcontext() as ctx:
        ctx.prec = 48
        iss = 1 - (1 - impacts[c]) * (1 - impacts[i]) * (1 - impacts[a])
        impact = (D("7.52") * (iss - D(".029")) - D("3.25") * (iss - D(".02")) ** 15
                  if changed else D("6.42") * iss)
        if impact <= 0:
            return 0.0
        pr_values = ("0.85", "0.68", "0.50") if changed else ("0.85", "0.62", "0.27")
        exploitability = D("8.22") * D(dict(zip("NALP", (".85", ".62", ".55", ".2")))[av])
        exploitability *= D(".77" if ac == "L" else ".44") * D(dict(zip("NLH", pr_values))[pr])
        exploitability *= D(".85" if ui == "N" else ".62")
        score = min((impact + exploitability) * (D("1.08") if changed else 1), D(10))
        normalized = score.quantize(D(".00001"), rounding=ROUND_HALF_UP)
        return float(normalized.quantize(D(".1"), rounding=ROUND_CEILING))


def severity(trace, reach=None):
    provided = observed(trace, "severity") or {}
    reach = reach or {}
    authentication = reach.get("authentication")
    metrics = {}
    for k, choices in VALUES.items():
        item = provided.get(k)
        if item and len(item["value"]) == 1 and item["value"] in choices and item["basis"].strip():
            metrics[k] = item
        else:
            metrics[k] = None
    privilege = metrics["PR"]
    if privilege and (reach.get("status") == "contradictory"
                      or (authentication == "required" and privilege["value"] == "N")
                      or (authentication == "none" and privilege["value"] != "N")):
        metrics["PR"] = None
    attack_vector = metrics["AV"]
    if attack_vector and attack_vector["value"] == "N" and reach.get("status") in ("harness_only", "contradictory"):
        metrics["AV"] = None
    missing = [k for k, v in metrics.items() if v is None]
    result = {"version": "3.1", "status": "pending", "score": None, "vector": None,
              "metrics": metrics, "missing": missing, "derivation_basis": [],
              "source": ((trace or {}).get("severity") or {}).get("source")}
    if not missing:
        values = {k: metrics[k]["value"] for k in VALUES}
        result.update(status="provisional", score=cvss_base(values),
                      vector="CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in values.items()),
                      derivation_basis=[f"{k}:{v} {metrics[k]['basis']}" for k, v in values.items()])
    return result


def compute_factual_primitives(row, trace, replay, reach, *, verdict=None):
    """Derive factual primitive indicators consistently for pipeline and verifier."""
    weakness = observed(trace, "weakness")
    unauthenticated = None
    if reach["status"] == "service_level_supported" and reach["authentication"] is not None:
        unauthenticated = reach["authentication"] == "none"
    v_oracle = (verdict or {}).get("oracle")
    pc_tainted = verdict.get("pc_tainted") if verdict else None
    shadow_hit = (
        True
        if (
            (row["oracle"] == "shadow_call_stack_mismatch" and row["outcome"]["fault_origin"] == "guest" and row["oracle_evidence"])
            or v_oracle in ("shadow_call_stack_mismatch", "shadow_stack_mismatch")
        )
        else None
    )
    heap_oob = True if v_oracle == "heap_oob_write" else None
    uaf_rw = True if ((weakness == "use_after_free" and row["outcome"]["fault_origin"] == "guest") or v_oracle == "heap_uaf") else None
    dos_ratio = (verdict or {}).get("dos_amp_ratio")
    raw_oom = (verdict or {}).get("oom_delta_bytes")
    oom_delta = (
        None
        if (raw_oom is None or (raw_oom == 0 and v_oracle not in ("memory_exhaustion_oom", "oom_watchdog")))
        else raw_oom
    )
    return {
        "pc_tainted": pc_tainted,
        "shadow_stack_mismatch": shadow_hit,
        "heap_oob_write": heap_oob,
        "arbitrary_write": None,
        "uaf_read_write": uaf_rw,
        "dos_amplification_ratio": dos_ratio,
        "oom_delta_bytes": oom_delta,
        "unauthenticated_network_entry": unauthenticated,
        "repro_determinism": f"{replay['matches']}/3" if replay["comparable"] == 3 else None,
        "resources": row["resources"], "guest_signal": row["outcome"]["guest_signal"],
    }
