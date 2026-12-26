"""Read the team handoff in place and retain the producer evidence for review."""
import json
import os
from collections import defaultdict
from pathlib import Path

from .component_identity import identify
from .contract import HASH, N, S, array, dump, validate
from .direct_contract import DIRECT_EDGE, DIRECT_RAW, TEAM_SOURCE_METADATA
from .direct_replay import resolve_target_binary_path, sha256_file
from .storage import MAX_BLOB, MAX_CAMPAIGN_RECORDS, MAX_RECORD, artifact_bytes, parse, read_beneath, records, sha
from .team_contract import ORACLES, PATH
from .team_ingestion import MAX_GRAPH, Campaign, read_json

OUTCOMES = {"clean": "normal", "normal": "normal", "crashed": "abnormal", "hung": "abnormal",
            "oom_killed": "abnormal", "timeout": "abnormal", "abnormal": "abnormal",
            "error": "failed", "failed": "failed"}
ORACLE_ALIASES = {
    "shadow_stack_mismatch": "shadow_call_stack_mismatch",
    "heap_oob_write": "allocator_shadow_table", "heap_uaf": "allocator_shadow_table",
    "heap_double_free": "allocator_shadow_table", "heap_invalid_free": "allocator_shadow_table",
    "uaf_read_write": "allocator_shadow_table", "double_free": "allocator_shadow_table",
    "loop_watchdog": "cpu_loop_amplification", "oom_watchdog": "memory_exhaustion",
    "memory_exhaustion_oom": "memory_exhaustion", "outbound_info_leak": "information_disclosure",
    "info_leak": "information_disclosure", "os_signal_crash": "guest_signal",
}
STATIC_EDGE_TYPES = {"socket_bind_accept", "elf_dt_needed_call", "intra_call", "ipc_nvram_flow"}


def _clean_raw_node(node):
    out = {}
    for key in ("id", "kind", "proto", "port", "rva", "unauthenticated", "auth_evidence"):
        if key not in node:
            continue
        val = node[key]
        if key in ("proto", "auth_evidence") and val == "":
            val = None
        elif key == "rva":
            if isinstance(val, int) and not isinstance(val, bool):
                val = hex(val)
            elif val == "":
                val = None
        elif key == "port" and (isinstance(val, bool) or not isinstance(val, int) or val < 0):
            val = None
        out[key] = val
    return out


def _clean_raw_edge(edge):
    return {
        key: edge[key]
        for key in ("src", "dst", "evidence_type", "detail", "confidence")
        if key in edge
    }


def object_field(record, name):
    item = record.get(name)
    return item if isinstance(item, dict) else {}


def optional_string(value):
    return value if isinstance(value, str) and value else None


def check_version(record, label, *supported):
    if "schema_version" in record and record["schema_version"] not in supported:
        raise ValueError(f"unsupported {label} schema_version")


def check_convention(record, field, expected):
    if field in record and record[field] != expected:
        raise ValueError(f"unsupported {field}")


def producer_value(value, schema, field, issues):
    if value is not None:
        try:
            validate(value, schema)
        except ValueError:
            issues.append(f"Stage 2 field {field} was invalid.")
        else:
            return value
    return None


class DirectCampaign(Campaign):
    def __init__(self, root, output, recon, replay_paths=None, *, resolve_binary_hashes=False):
        self.recon = Path(recon)
        self.resolve_binary_hashes = bool(resolve_binary_hashes)
        super().__init__(root, output)
        self.replays = self.read_replays(*map(Path, replay_paths)) if replay_paths else {}

    def read_recon(self):
        raw, self.manifest = read_json(self.recon / "manifest.json")
        validate(self.manifest, {"type": "object"})
        check_version(self.manifest, "Stage 1 manifest", "1.0")
        check_convention(self.manifest, "rva_convention", "elf_image_base_relative")
        if self.manifest.get("sha256") is not None:
            validate(self.manifest["sha256"], HASH)
        targets = self.manifest.get("targets")
        validate(targets, {"type": "array", "items": {"type": "object"}})
        self.targets = {}
        for target in targets:
            target_id = target.get("id")
            validate(target_id, S)
            for name, schema in (("binary_path", S), ("binary_sha256", HASH)):
                if target.get(name) is not None:
                    validate(target[name], schema)
            if target_id in self.targets:
                raise ValueError("duplicate manifest target id")
            entry = dict(target)
            if self.resolve_binary_hashes and entry.get("binary_sha256") is None:
                resolved_bin = resolve_target_binary_path(self.manifest, entry, self.recon)
                entry["binary_sha256"] = sha256_file(resolved_bin)
            # Prior-art identity: derive vendor/product/version so the CVE
            # correlation (intelligence.assess) has something to match on. The
            # version comes from the daemon's own embedded banner; manifest values
            # win if Stage 1 ever supplies them. Best-effort and never fatal -- an
            # unmapped component or a missing binary just leaves the fields unset.
            canonical = os.path.basename(entry.get("binary_path") or "")
            vendor, product, version = identify(canonical)
            if vendor and not entry.get("vendor"):
                entry["vendor"] = vendor
            if product and not entry.get("product"):
                entry["product"] = product
            if product and not entry.get("version"):
                try:
                    bin_path = resolve_target_binary_path(self.manifest, entry, self.recon)
                    with open(bin_path, "rb") as fh:
                        _, _, version = identify(canonical, fh.read(8 << 20))
                except (OSError, ValueError):
                    version = None
                if version:
                    entry["version"] = version
            self.targets[target_id] = entry
        self.manifest_hash = self.keep(raw)
        self.graph = None
        self.graph_hash = None
        self.nodes = {}
        self.raw_nodes = {}
        self.raw_edges = []
        self.graph_issue = None
        path = self.recon / "reachability.json"
        if path.exists() or path.is_symlink():
            try:
                data, graph = read_json(path, MAX_GRAPH)
                validate(graph, {"type": "object"})
                check_version(graph, "Stage 1 reachability", "1.0")
                check_convention(graph, "rva_convention", "elf_image_base_relative")
                firmware_id = optional_string(self.manifest.get("firmware_id"))
                if firmware_id and graph.get("firmware_id") not in (None, firmware_id):
                    raise ValueError("reachability firmware_id differs from the manifest")
                firmware_hash = graph.get("firmware_sha256")
                if firmware_hash is not None:
                    validate(firmware_hash, HASH)
                    if self.manifest.get("sha256") not in (None, firmware_hash):
                        raise ValueError("reachability firmware_sha256 differs from the manifest")
                nodes = graph.get("nodes")
                if nodes is None:
                    nodes = []
                validate(nodes, {"type": "array", "items": {"type": "object"}})
                node_ids = set()
                for node in nodes:
                    node_id = node.get("id")
                    validate(node_id, S)
                    if node_id in node_ids:
                        raise ValueError("duplicate reachability node id")
                    node_ids.add(node_id)
                assessment_graph = self.normalize_graph(graph, nodes, node_ids)
                self.graph_hash = self.keep(data)
                self.nodes = {node["id"]: node for node in assessment_graph["nodes"]}
                self.graph = assessment_graph
                self.raw_nodes = {node["id"]: _clean_raw_node(node) for node in nodes}
                if isinstance(graph.get("edges"), list):
                    self.raw_edges = [_clean_raw_edge(edge) for edge in graph["edges"] if isinstance(edge, dict)]
                else:
                    self.raw_edges = [
                        {
                            "src": rel.get("source"),
                            "dst": rel.get("destination"),
                            **({"evidence_type": rel["evidence_type"]} if "evidence_type" in rel else {}),
                            **({"detail": rel["detail"]} if "detail" in rel else {}),
                            **({"confidence": rel["confidence"]} if "confidence" in rel else {}),
                        }
                        for rel in assessment_graph["relationships"]
                    ]
            except (ValueError, OSError, RecursionError) as exc:
                self.graph_issue = f"Stage 1 reachability was unavailable: {exc}"

    def normalize_graph(self, graph, nodes, node_ids):
        by_path, by_seam = defaultdict(set), defaultdict(set)
        for target_id, target in self.targets.items():
            if path := optional_string(target.get("binary_path")):
                by_path[path].add(target_id)
            seams = target.get("candidate_seams")
            for seam in seams if isinstance(seams, list) else []:
                if isinstance(seam, dict) and (node_id := optional_string(seam.get("reachability_node_id"))):
                    by_seam[node_id].add(target_id)

        normalized = []
        for node in nodes:
            node_id = node["id"]
            kind = optional_string(node.get("kind")) or "component"
            kind = {"network_ingress": "external_service", "function": "component"}.get(kind, kind)
            target_id = node.get("target_id")
            if target_id is None and kind in ("component", "entry"):
                candidates = by_seam.get(node_id)
                prefix, _, module = node_id.partition(":")
                if not candidates and prefix in ("bin", "lib"):
                    candidates = by_path.get(module.partition("!")[0])
                if candidates and len(candidates) == 1:
                    target_id = next(iter(candidates))
            binary_hash = node.get("binary_sha256")
            if binary_hash is not None:
                validate(binary_hash, HASH)
            if target_id is not None:
                validate(target_id, S)
                if target_id not in self.targets:
                    raise ValueError("reachability node refers to an unknown target")
                target_hash = self.targets[target_id].get("binary_sha256")
                if target_hash is not None and binary_hash not in (None, target_hash):
                    raise ValueError("reachability node binary_sha256 differs from the manifest")
                binary_hash = binary_hash or target_hash
            normalized.append({"id": node_id, "kind": kind, "target_id": target_id, "binary_sha256": binary_hash})

        relationships = graph.get("relationships")
        if relationships is None:
            edges = graph.get("edges", [])
            validate(edges, {"type": "array", "items": {"type": "object"}})
            relationships = []
            for edge in edges:
                ev_type = optional_string(edge.get("evidence_type"))
                conf = edge.get("confidence")
                supported = ev_type in STATIC_EDGE_TYPES and conf in ("high", "medium")
                relationships.append({"source": edge.get("src"), "destination": edge.get("dst"),
                                      "state": "static_possible" if supported else "unresolved",
                                      "evidence_refs": [], "authentication": None, "configuration": None})
        validate(relationships, array(DIRECT_EDGE))
        for edge in relationships:
            if edge["source"] not in node_ids or edge["destination"] not in node_ids:
                raise ValueError("unknown reachability endpoint")
            for ref in edge["evidence_refs"]:
                self.keep(artifact_bytes(self.recon, ref))
        return {"nodes": normalized, "relationships": relationships}

    def replay_records(self, path):
        if path.is_symlink() or not path.is_file():
            raise ValueError("team replay input must be a regular file")
        indexed = {}
        byte_count = 0
        for raw in records(path):
            byte_count += len(raw)
            if byte_count > 64 << 20:
                raise ValueError("team replay input exceeds 64 MiB")
            value = parse(raw)
            for record in value if isinstance(value, list) else [value]:
                validate(record, {"type": "object"})
                key = (record.get("raw_id"), record.get("request_id"))
                for part in key:
                    validate(part, S)
                if key in indexed or len(indexed) >= MAX_CAMPAIGN_RECORDS * 5:
                    raise ValueError("duplicate team replay key or record limit exceeded")
                indexed[key] = (record, self.keep(raw))
        return indexed

    def read_replays(self, request_path, response_path):
        requests = self.replay_records(request_path)
        responses = self.replay_records(response_path)
        matches = defaultdict(list)
        for raw_id, request_id in sorted(requests.keys() & responses.keys()):
            request, request_hash = requests[raw_id, request_id]
            response, response_hash = responses[raw_id, request_id]
            matches[raw_id].append((request, response, request_id, request_hash, response_hash))
        return matches

    def read_file(self, relative, limit):
        validate(relative, PATH)
        data = read_beneath(self.root, relative, limit)
        if len(data) > limit:
            raise ValueError("referenced team file exceeds its size limit")
        return data

    def read_observation(self, source, bundle_name, source_hash):
        validate(source, {"type": "object"})
        check_version(source, "Stage 2 observation", "1.0", "1.1")
        check_convention(source, "address_convention", "runtime_absolute_va")
        origin = source.get("origin", "recorded")
        if origin not in ("recorded", "synthetic"):
            raise ValueError("invalid Stage 2 observation origin")
        outcome = source.get("execution_outcome")
        if outcome is not None:
            validate(outcome, S)
        fault_origin = source.get("fault_origin")
        if fault_origin not in (None, "guest", "emulator", "harness", "host"):
            raise ValueError("invalid Stage 2 observation fault_origin")
        event_id = source.get("raw_id")
        target_id = source.get("target_id")
        validate(event_id, S)
        validate(target_id, S)
        if event_id != bundle_name:
            raise ValueError("raw_id must match the observation directory name")
        if target_id not in self.targets:
            raise ValueError("target_id is absent from the Stage 1 manifest")
        inputs = object_field(source, "inputs")
        payload_file = inputs.get("payload_file")
        validate(payload_file, PATH)
        payload_path = f"findings_raw/{bundle_name}/{payload_file}"
        data = self.read_file(payload_path, MAX_BLOB)
        digest = sha(data)
        for key, actual, schema in (("payload_sha256", digest, HASH), ("payload_len", len(data), N)):
            expected = inputs.get(key)
            if expected is not None:
                validate(expected, schema)
                if expected != actual:
                    raise ValueError(f"{key} does not match the saved input bytes")

        issues = [self.graph_issue] if self.graph_issue else []
        requested_node = object_field(source, "seam").get("reachability_node_id")
        if requested_node is not None:
            validate(requested_node, S)
        node_id = requested_node
        if node_id and self.nodes.get(node_id, {}).get("target_id") != target_id:
            issues.append("Requested seam has no matching target node in the Stage 1 graph.")
            node_id = None
        trace_hash = None
        if trace_path := source.get("diagnostic_trace_ref"):
            try:
                trace_bytes = self.read_file(trace_path, MAX_RECORD)
                trace = parse(trace_bytes)
                if (not isinstance(trace, dict) or trace.get("raw_id") != event_id
                        or trace.get("target_id") != target_id):
                    raise ValueError("diagnostic trace does not match raw_id and target_id")
                check_version(trace, "Stage 2 diagnostic trace", "1.0")
                check_convention(trace, "address_convention", "runtime_absolute_va")
                trace_hash = self.keep(trace_bytes)
            except (ValueError, OSError, RecursionError) as exc:
                issues.append(f"Stage 2 diagnostic trace was unavailable: {exc}")
        replay = []
        for request, response, request_id, request_hash, response_hash in self.replays.get(event_id, ()):
            if request.get("target_id") not in (None, target_id) or response.get("target_id") not in (None, target_id):
                issues.append("A replay pair referred to a different target.")
                continue
            requested_hash, response_hash_claim = request.get("input_sha256"), response.get("input_sha256")
            if (requested_hash not in (None, digest) or response_hash_claim not in (None, digest)):
                issues.append("A replay pair had an input SHA-256 mismatch.")
                continue
            replay.append({"request_id": request_id, "request_sha256": request_hash, "response_sha256": response_hash})
        source_oracle = object_field(source, "oracle")
        raw_oracle = source_oracle.get("type")
        oracle = optional_string(raw_oracle)
        oracle = ORACLE_ALIASES.get(oracle, oracle)
        rt_ctx = object_field(source, "runtime_context")
        team_source = {"raw_sha256": source_hash, "trace_sha256": trace_hash, "reachability_node_id": node_id,
                       "replay": replay, "limitations": issues}
        for field, schema in TEAM_SOURCE_METADATA.items():
            if field == "stage2_oracle":
                value = raw_oracle
            elif field == "requested_reachability_node_id":
                value = requested_node
            elif field in ("fault_module", "fault_module_offset", "fault_addr", "access_type"):
                value = source_oracle.get(field)
            elif field == "loop_backedge_pc":
                anchor = source_oracle.get("slice_anchor")
                value = anchor.get("loop_backedge_pc") if isinstance(anchor, dict) else None
            elif field == "oracle_detail":
                value = source_oracle.get("detail") if source_oracle.get("detail") is not None else source.get("detail")
            elif field == "call_stack_pcs":
                value = rt_ctx.get("call_stack_pcs")
            elif field == "mapped_modules":
                raw_mods = rt_ctx.get("mapped_modules")
                if isinstance(raw_mods, list):
                    value = [
                        {
                            "path": optional_string(m.get("path")),
                            "base_addr": m.get("base_addr"),
                            "end_addr": m.get("end_addr"),
                        } if isinstance(m, dict) else m
                        for m in raw_mods
                    ]
                else:
                    value = raw_mods
            else:
                value = source.get(field)
            if (value := producer_value(value, schema, field, issues)) is not None:
                team_source[field] = value
        instructions = producer_value(object_field(source_oracle, "metrics").get("insn_count"), N,
                                      "oracle.metrics.insn_count", issues)
        row = {
            "schema_version": "1.0", "event_id": event_id, "execution_id": event_id,
            "campaign_id": None, "target_id": target_id, "origin": origin, "producer": "Stage 2 team finding",
            "firmware_sha256": self.manifest.get("sha256"),
            "binary_sha256": self.targets[target_id].get("binary_sha256"),
            "environment": None, "input": {"path": payload_path, "sha256": digest, "size": len(data)},
            "oracle": oracle if oracle in ORACLES["enum"] else None,
            "outcome": {"kind": OUTCOMES.get(outcome, "unknown"),
                        "fault_origin": fault_origin,
                        "guest_signal": None, "duration_ms": None, "detail": outcome},
            "resources": {"guest_peak_bytes": None, "host_peak_bytes": None, "guest_instructions": instructions,
                          "progress_delta": None},
            "oracle_evidence": [], "diagnostic_trace": None,
            "team_source": team_source,
        }
        validate(row, DIRECT_RAW)
        self.keep(data)
        return row

    def load(self):
        directory = self.root / "findings_raw"
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("findings_raw must be a directory")
        rows, receipts, inputs = [], [], set()
        for bundle in sorted(directory.iterdir()):
            if len(receipts) >= MAX_CAMPAIGN_RECORDS:
                raise ValueError("campaign exceeds record limit")
            receipt = {"bundle": bundle.name, "status": "rejected", "raw_sha256": None}
            receipts.append(receipt)
            try:
                raw = self.read_file(f"findings_raw/{bundle.name}/raw_finding.json", MAX_RECORD)
                source_hash = self.keep(raw)
                receipt["raw_sha256"] = source_hash
                row = self.read_observation(parse(raw), bundle.name, source_hash)
                normalized_hash = self.keep(json.dumps(row, sort_keys=True).encode())
                key = row["target_id"], row["origin"], row["input"]["sha256"]
                receipt.update(status="accepted", raw_sha256=normalized_hash, event_id=row["event_id"],
                               duplicate_input=key in inputs)
                inputs.add(key)
                rows.append(row)
                self.traces[row["event_id"]] = None
            except (ValueError, OSError, RecursionError) as exc:
                receipt["reason"] = str(exc)
        dump(self.blobs.parent / "ingestion.json", receipts)
        return rows, receipts
