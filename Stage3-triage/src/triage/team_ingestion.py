"""Validate and retain producer records before they are eligible for assessment."""
import json
from pathlib import Path

from .contract import dump, validate
from .storage import MAX_CAMPAIGN_RECORDS, MAX_RECORD, artifact_bytes, parse, preserve, sha
from .team_contract import GRAPH, MANIFEST, RAW, SUMMARY, TRACE

MAX_GRAPH = 8 << 20
MAX_RETAINED = 512 << 20


def read_json(path: Path, limit: int = MAX_RECORD):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name} must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{path.name} exceeds {limit} bytes")
    return raw, parse(raw)


def observed(trace, key):
    item = (trace or {}).get(key)
    return item["value"] if item and item["quality"] == "observed" else None


def location(trace):
    if not trace:
        return None
    if trace["fault_location"]:
        item = trace["fault_location"]
        return item["module_sha256"], item["file_offset"]
    pc = trace["raw_pc"]
    matches = [m for m in trace["mappings"] or () if pc is not None and m["start"] <= pc < m["end"]]
    if len(matches) == 1:
        match = matches[0]
        return match["module_sha256"], match["file_offset"] + pc - match["start"]
    return None


class Campaign:
    def __init__(self, root: Path, output: Path):
        self.root = root
        self.blobs = output / "blobs"
        self.blobs.mkdir()
        self.total = 0
        self.traces = {}
        self.read_recon()

    def read_recon(self):
        raw, self.manifest = read_json(self.root / "manifest.json")
        validate(self.manifest, MANIFEST)
        self.manifest_hash = self.keep(raw)
        self.targets = {t["id"]: t for t in self.manifest["targets"]}
        if len(self.targets) != len(self.manifest["targets"]):
            raise ValueError("duplicate target id")
        self.graph = None
        self.graph_hash = None
        graph_path = self.root / "reachability.json"
        if graph_path.exists():
            raw, self.graph = read_json(graph_path, MAX_GRAPH)
            validate(self.graph, GRAPH)
            if self.graph["firmware_sha256"] != self.manifest["sha256"]:
                raise ValueError("reachability firmware mismatch")
            nodes = {n["id"]: n for n in self.graph["nodes"]}
            if len(nodes) != len(self.graph["nodes"]):
                raise ValueError("duplicate reachability node")
            for node in nodes.values():
                tid = node["target_id"]
                if tid is not None:
                    target = self.targets.get(tid)
                    if target is None or (target.get("binary_sha256") and node["binary_sha256"]
                                          and target["binary_sha256"] != node["binary_sha256"]):
                        raise ValueError("reachability target identity mismatch")
            for edge in self.graph["relationships"]:
                if edge["source"] not in nodes or edge["destination"] not in nodes:
                    raise ValueError("unknown reachability endpoint")
                for ref in edge["evidence_refs"]:
                    self.artifact(ref)
            self.graph_hash = self.keep(raw)

    def keep(self, data):
        digest = sha(data)
        if not (self.blobs / digest).exists():
            if self.total + len(data) > MAX_RETAINED:
                raise ValueError("campaign retention limit exceeded")
            self.total += len(data)
        return preserve(self.blobs, data)

    def artifact(self, ref):
        data = artifact_bytes(self.root, ref)
        self.keep(data)
        return data

    def assess_record(self, row):
        validate(row, RAW)
        target = self.targets.get(row["target_id"])
        if target is None or self.manifest["sha256"] != row["firmware_sha256"]:
            raise ValueError("unknown target or firmware mismatch")
        if target.get("binary_sha256") and target["binary_sha256"] != row["binary_sha256"]:
            raise ValueError("binary hash mismatch")
        data = self.artifact(row["input"])
        for ref in row["oracle_evidence"]:
            self.artifact(ref)
        trace = None
        if row["diagnostic_trace"]:
            if row["diagnostic_trace"]["size"] > MAX_RECORD:
                raise ValueError("diagnostic trace exceeds 1 MiB")
            trace = parse(self.artifact(row["diagnostic_trace"]))
            validate(trace, TRACE)
            if any(trace[k] != row[k] for k in ("event_id", "execution_id", "binary_sha256")):
                raise ValueError("diagnostic identity mismatch")
            if trace["input_sha256"] != row["input"]["sha256"]:
                raise ValueError("diagnostic input mismatch")
            for mapping in trace["mappings"] or ():
                if mapping["end"] <= mapping["start"]:
                    raise ValueError("mapping interval is empty or reversed")
            for field in ("identity", "coverage", "weakness", "route", "severity"):
                item = trace[field]
                if item and ((item["value"] is None) != (item["quality"] == "unavailable")):
                    raise ValueError(f"invalid diagnostic evidence nullability for {field}")
            if trace["causal_summary"]:
                if trace["causal_summary"]["size"] > MAX_RECORD:
                    raise ValueError("causal summary exceeds 1 MiB")
                self.artifact(trace["causal_summary"])
        return data, trace

    def causal(self, row, trace):
        ref = (trace or {}).get("causal_summary")
        if ref is None:
            return None, "summary_unavailable"
        blob = self.blobs / ref["sha256"]
        summary = parse(blob.read_bytes() if blob.is_file() else self.artifact(ref))
        validate(summary, SUMMARY)
        if summary["binary_sha256"] != row["binary_sha256"] or summary["input_sha256"] != row["input"]["sha256"]:
            raise ValueError("causal summary identity mismatch")
        if (summary["observed_events"] > summary["window_events"]
                or summary["window_events"] > row["environment"]["limits"]["diagnostic_events"]):
            raise ValueError("causal summary exceeds declared window")
        if summary["quality"] == "conflicting":
            return summary, "conflicting"
        if ("causal_summary" not in trace["capabilities"] or trace["completeness"] != "complete"
                or summary["quality"] != "supported" or summary["complete"] is not True
                or not summary["normalized_digest"] or not summary["observed_events"]):
            return summary, "insufficient"
        return summary, "supported"

    def load(self):
        directory = self.root / "findings_raw"
        rows, receipts, ids, executions, inputs, environments = [], [], {}, {}, set(), {}
        campaign_id = None
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("findings_raw must be a directory")
        for bundle in sorted(directory.iterdir()):
            if len(receipts) >= MAX_CAMPAIGN_RECORDS:
                raise ValueError("campaign exceeds record limit")
            path = bundle / "raw_finding.json"
            receipt = {"bundle": bundle.name, "status": "rejected", "raw_sha256": None}
            receipts.append(receipt)
            try:
                if bundle.is_symlink() or not bundle.is_dir() or path.is_symlink() or not path.is_file():
                    raise ValueError("expected a regular raw_finding.json inside a bundle directory")
                with path.open("rb") as stream:
                    raw = stream.read(MAX_RECORD + 1)
                if len(raw) > MAX_RECORD:
                    raise ValueError("raw record exceeds 1 MiB")
                receipt["raw_sha256"] = self.keep(raw)
                row = parse(raw)
                validate(row, RAW)
                eid = row["event_id"]
                receipt["event_id"] = eid
                canonical = sha(json.dumps(row, sort_keys=True).encode())
                if eid in ids:
                    if canonical != ids[eid]:
                        raise ValueError("event ID collision")
                    receipt["status"] = "duplicate"
                    continue
                if row["execution_id"] in executions:
                    raise ValueError("execution ID already assigned to another event")
                if campaign_id is not None and row["campaign_id"] != campaign_id:
                    raise ValueError("multiple campaigns in one input")
                key = row["environment"]["environment_id"]
                if key in environments and environments[key] != row["environment"]:
                    raise ValueError("environment identity reused with different configuration")
                _, trace = self.assess_record(row)
                digest = row["input"]["sha256"]
                dupe_key = (row["origin"], row["target_id"], key, digest)
                receipt.update(status="accepted", duplicate_input=dupe_key in inputs)
                inputs.add(dupe_key)
                environments[key] = row["environment"]
                campaign_id = row["campaign_id"]
                ids[eid] = canonical
                executions[row["execution_id"]] = eid
                rows.append(row)
                self.traces[eid] = trace
            except (ValueError, OSError, RecursionError) as exc:
                receipt["reason"] = str(exc)
        dump(self.blobs.parent / "ingestion.json", receipts)
        return sorted(rows, key=lambda r: r["event_id"]), receipts
