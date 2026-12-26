"""Write confidential Stage 4 bundles and machine-readable campaign reports."""
import json
import os
import re
from collections import Counter
from pathlib import Path

from .contract import dump, validate
from .direct_contract import DIRECT_FINDING, DIRECT_RAW, DIRECT_REPORT_SCHEMAS, DIRECT_TAINT_SLICE, DIRECT_TARGET_METRICS
from .direct_replay import build_repro_script, sha256_file
from .storage import parse, sha
from .taint_slicer import compute_root_cause_slice_hash
from .team_assessment import compute_factual_primitives
from .team_replay import infrastructure
from .team_contract import CLASSIFICATION_FIELDS, FINDING, METRICS, REPORT_SCHEMAS, SARIF_SCHEMA, TARGET_METRICS, TARGET_METRICS_PATH


class TargetMetrics:
    def __init__(self):
        self.targets = {}

    def observe(self, row):
        key = row["target_id"], row["origin"]
        if key not in self.targets:
            self.targets[key] = {
                "target_id": key[0], "origin": key[1], "accepted_observations": 0,
                "raw_triggers_total": 0, "infrastructure": 0, "findings": 0,
                "confirmed_defects": 0, "reviewer_confirmed_vulnerabilities": 0,
                "unresolved_candidates_total": 0, "flaky_candidates_total": 0, "findings_by_cwe": Counter(),
            }
        counts = self.targets[key]
        counts["accepted_observations"] += 1
        if infrastructure(row):
            counts["infrastructure"] += 1
        elif row["outcome"]["kind"] != "normal":
            counts["raw_triggers_total"] += 1

    def finding(self, finding):
        counts = self.targets[finding["target_id"], finding["origin"]]
        counts["findings"] += 1
        counts["confirmed_defects"] += finding["status"] == "confirmed_defect"
        counts["reviewer_confirmed_vulnerabilities"] += (
            finding["security_status"] == "reviewer_confirmed_vulnerability")
        counts["unresolved_candidates_total"] += finding["root_cause_status"] == "unresolved_group"
        counts["flaky_candidates_total"] += finding["reproduction"]["status"] == "intermittent"
        if finding["cwe"] is not None:
            counts["findings_by_cwe"][finding["cwe"]] += 1

    def report(self):
        return {"schema_version": "1.0", "targets": [self.targets[key] for key in sorted(self.targets)]}


def format_disclosure_md(finding: dict, target: dict | None, staged: dict) -> str:
    """Format a confidential coordinated disclosure report for a verified finding."""
    fid = finding["finding_id"]
    cvss = finding["provisional_cvss_v31"]
    repro = finding["reproduction"]
    reach = finding["reachability_evidence"]
    verdict = staged.get("trace_verdict") or staged.get("preliminary_verdict") or {}
    taint_slice = staged.get("taint_slice") or {}
    anchor = taint_slice.get("anchor") or {}
    files = finding["artifacts"]
    reduction = repro.get("reduction")

    orig_size = staged.get("original_size")
    min_size = files.get("minimal_input_bytes")
    size_line = f"{orig_size} bytes -> {min_size} bytes (`crash_input.bin`)" if min_size is not None else "Not minimized"
    slice_hash = finding.get("root_cause_slice_hash") or "Unavailable"
    target_bin = (target or {}).get("binary_path") or "Unknown"
    arch_str = f"{(target or {}).get('arch', 'unknown')}/{(target or {}).get('endianness', 'unknown')}"
    repro_cmd = f"./{files['repro_script']}" if files.get("repro_script") else "Unavailable"

    basis_lines = "\n".join(f"- `{item}`" for item in cvss.get("derivation_basis") or ()) or "- Pending metric evidence"
    slice_lines = "\n".join(
        f"- `{step['module']}+{step['rva']}`: `{step['mnemonic']} {step['op_str']}`".rstrip()
        for step in (taint_slice.get("backward_slice") or ())[:10]
    ) or "- No Capstone slice steps recorded."
    limit_lines = "\n".join(f"- {item}" for item in finding.get("limitations") or ()) or "- None recorded."

    return (
        f"# Confidential Coordinated Disclosure — {fid}\n\n"
        "## Tracking\n"
        f"- **Finding ID:** `{fid}`\n"
        f"- **Target ID:** `{finding['target_id']}`\n"
        f"- **Status:** `{finding['status']}` (`{finding['security_status']}`)\n"
        f"- **Root-Cause Group Status:** `{finding['root_cause_status']}` (Events: {', '.join(f'`{e}`' for e in finding['event_ids'])})\n\n"
        "## Affected Component\n"
        f"- **Binary:** `{target_bin}` (`{arch_str}`)\n"
        f"- **Firmware SHA-256:** `{finding.get('firmware_sha256') or 'null'}`\n"
        f"- **Binary SHA-256:** `{finding.get('binary_sha256') or 'null'}`\n\n"
        "## Validated Defect & Severity\n"
        f"- **Oracle Triggered:** `{verdict.get('oracle') or finding.get('oracle_triggered')}`\n"
        f"- **CWE:** `{finding.get('cwe')}` (Status: `{finding.get('cwe_status')}`, Candidates: {', '.join(finding.get('cwe_candidates') or ()) or 'none'})\n"
        f"- **CWE Justification:** {finding.get('cwe_justification')}\n"
        f"- **Provisional CVSS v3.1:** `{cvss.get('score')}` — `{cvss.get('vector')}` (Status: `{cvss.get('status')}`)\n"
        f"- **Fault Location:** `{anchor.get('module') or verdict.get('fault_module') or 'unknown'}` @ `{anchor.get('fault_rva') or verdict.get('fault_rva') or 'unknown'}` (`pc_tainted={verdict.get('pc_tainted')}`)\n\n"
        "### CVSS Derivation Basis\n"
        f"{basis_lines}\n\n"
        "## Reproducibility & Minimization\n"
        f"- **Cold-Boot Determinism:** `{repro['matches']}/3` (`{repro['status']}`)\n"
        f"- **Input Minimization:** {size_line}\n"
        f"- **Original Blob:** `{files.get('original_blob')}`\n"
        f"- **Minimal Input SHA-256:** `{(reduction or {}).get('sha256') or 'null'}`\n"
        f"- **Root-Cause Slice Hash:** `{slice_hash}`\n\n"
        "## Backward Taint Slice Preview\n"
        f"{slice_lines}\n\n"
        "## Reachability Context\n"
        f"- **Reachability Status:** `{reach.get('status')}`\n"
        f"- **Network Ingress:** `{reach.get('network_ingress')}`\n"
        f"- **Static Path:** `{' -> '.join(reach.get('static_possible_path') or ()) or 'unavailable'}`\n"
        f"- **Authentication:** `{reach.get('authentication')}`\n\n"
        "## How to Reproduce\n"
        "Run the generated standalone script from the bundle root:\n"
        "```sh\n"
        f"{repro_cmd}\n"
        "```\n\n"
        "## Limitations\n"
        f"{limit_lines}\n"
    )


def write_finding(work, finding, members, staged=None, target=None):
    fid = finding["finding_id"]
    folder = work / "findings" / fid
    folder.mkdir(parents=True)
    prefix = f"findings/{fid}/"
    files = finding["artifacts"]
    if staged:
        minimal_bytes = staged.get("minimal_bytes")
        if minimal_bytes is not None and finding["reproduction"].get("reduction") is not None:
            (folder / "crash_input.bin").write_bytes(minimal_bytes)
            files["minimal_input"] = prefix + "crash_input.bin"
            files["minimal_input_bytes"] = len(minimal_bytes)
        repro_script = staged.get("repro_script")
        if repro_script:
            script_path = folder / "repro.sh"
            script_path.write_text(repro_script, encoding="utf-8")
            script_path.chmod(0o755)
            files["repro_script"] = prefix + "repro.sh"
        taint_slice = staged.get("taint_slice")
        if taint_slice is not None and taint_slice.get("root_cause_slice_hash"):
            slice_doc = {**taint_slice, "finding_id": fid}
            slice_path = folder / "taint_slice.json"
            dump(slice_path, slice_doc)
            files["taint_slice"] = prefix + "taint_slice.json"
            if finding.get("cwe") is not None:
                slice_bytes = slice_path.read_bytes()
                slice_ref = {"path": prefix + "taint_slice.json", "sha256": sha(slice_bytes), "size": len(slice_bytes)}
                if not any(e.get("path") == slice_ref["path"] for e in finding["cwe_evidence"]):
                    finding["cwe_evidence"].append(slice_ref)
                    rep_id = finding["provenance"]["representative"]
                    for m in members:
                        if m["row"]["event_id"] == rep_id:
                            m["classification"]["cwe_evidence"] = list(finding["cwe_evidence"])
                            break
    files["reproduction"] = prefix + "reproduction.json"
    files["environment"] = prefix + "environment.json"
    files["fault_evidence"] = prefix + "fault_evidence.json"
    files["reachability"] = prefix + "reachability.json"
    unavailable = {
        "minimal_input": "No verified reduced input was supplied.",
        "repro_script": "No independently verified execution workflow was supplied.",
        "original_input": "Original retained in the campaign evidence store.",
        "taint_slice": "No supported producer slice artifact is exported. Any qualified digest refers to a producer summary.",
    }
    files["unavailable"] = {key: note for key, note in unavailable.items() if files[key] is None}
    dump(folder / "reproduction.json", {m["row"]["event_id"]: m["replay"] for m in members})
    dump(folder / "environment.json", {m["row"]["event_id"]: m["row"]["environment"] for m in members})
    dump(folder / "fault_evidence.json", {m["row"]["event_id"]: m for m in members})
    dump(folder / "reachability.json", {m["row"]["event_id"]: m["reachability"] for m in members})
    validate(finding, DIRECT_FINDING if "team_source" in members[0]["row"] else FINDING)
    dump(folder / "finding.json", finding)
    if staged:
        ts = staged.get("taint_slice")
        staged_for_md = {**staged, "taint_slice": ts if (ts and ts.get("root_cause_slice_hash")) else None}
        (folder / "disclosure.md").write_text(format_disclosure_md(finding, target, staged_for_md), encoding="utf-8")
    header, shown = report_content(finding)
    (folder / "report.md").write_text(
        header + "~~~json\n" + json.dumps(shown, indent=2).replace("~", r"\u007e") + "\n~~~\n",
        encoding="utf-8",
    )


def report_content(finding):
    shown = {key: finding[key] for key in ("event_ids", "oracle_triggered", "root_cause_status",
        "grouping_confidence", "cwe", "cwe_justification", "cve_status", "provisional_cvss_v31",
        "reachability_evidence", "limitations")}
    header = (
        f"# {finding['finding_id']}\n\nConfidential · {finding['origin']} · {finding['status']}\n\n"
        f"Security assessment **{finding['security_status']}**. "
        f"Representative reproduction **{finding['reproduction']['status']}** "
        f"({finding['reproduction']['matches']}/3 final matches).\n\n"
    )
    return header, shown


def sarif_message(finding):
    return f"{finding['finding_id']} {finding['status']} ({finding['origin']})"


def sarif_level(finding):
    """Map a finding to a SARIF result level instead of a flat 'note'.

    Memory-corruption / reproducible defects should not be reported at the lowest
    SARIF severity. We derive the level from the provisional CVSS base score
    (High+ -> error, Medium -> warning) and fall back to the reproduction status.
    """
    cvss = finding.get("provisional_cvss_v31") or {}
    score = cvss.get("score")
    if isinstance(score, (int, float)):
        if score >= 7.0:
            return "error"
        if score >= 4.0:
            return "warning"
        if score > 0.0:
            return "note"
    repro = (finding.get("reproduction") or {}).get("status")
    return "warning" if repro in ("stable", "intermittent") else "note"


def write_campaign(work, findings, metrics, summary, rows):
    direct = summary.get("input_format") == "team"
    reports = DIRECT_REPORT_SCHEMAS if direct else REPORT_SCHEMAS
    validate(metrics, METRICS)
    validate(summary, reports["campaign_summary"])
    report = work / "report"
    report.mkdir()
    results, rules = [], {}
    target_metrics = TargetMetrics()
    for row in rows:
        target_metrics.observe(row)
    for finding in findings:
        target_metrics.finding(finding)
        fid = finding["finding_id"]
        rule = finding["cwe"] or "FF-observation"
        rules.setdefault(rule, {"id": rule, "shortDescription": {"text": rule if finding["cwe"] else "Triage observation"}})
        results.append({
            "ruleId": rule, "kind": "review", "level": sarif_level(finding),
            "message": {"text": sarif_message(finding)},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": f"../findings/{fid}/finding.json"}}}],
            "properties": {"findingId": fid, "origin": finding["origin"],
                           "securityStatus": finding["security_status"], "confidential": True},
        })
        if direct:
            results[-1]["properties"]["finding_id"] = fid
    dump(report / "findings.sarif", {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "Triage", "version": "1.0", "rules": list(rules.values())}},
         "results": results}]})
    target_report = target_metrics.report()
    validate(target_report, DIRECT_TARGET_METRICS if direct else TARGET_METRICS)
    dump(work / TARGET_METRICS_PATH, target_report)
    dump(report / "campaign_summary.json", summary)
    dump(report / "triage_metrics.json", metrics)


def _check_strict_finding(output: Path, finding: dict, fid: str) -> None:
    """Enforce strict release-gate completeness on a single published finding."""
    missing: list[str] = []
    repro = finding.get("reproduction") or {}
    if (
        finding.get("status") not in ("stable_observation", "confirmed_defect")
        or repro.get("status") != "stable"
        or repro.get("matches") != 3
        or repro.get("comparable") != 3
    ):
        missing.append(
            f"requires stable 3/3 replay (got status={finding.get('status')!r}, "
            f"repro={repro.get('status')!r} {repro.get('matches')}/{repro.get('comparable')})"
        )

    artifacts = finding.get("artifacts") or {}
    min_ref = artifacts.get("minimal_input")
    if not isinstance(min_ref, str) or not (output / min_ref).is_file():
        missing.append("missing minimal_input (crash_input.bin)")

    repro_ref = artifacts.get("repro_script")
    if not isinstance(repro_ref, str):
        missing.append("missing repro_script (repro.sh)")
    else:
        repro_path = output / repro_ref
        if not repro_path.is_file() or not os.access(repro_path, os.X_OK):
            missing.append("repro_script missing or not executable")

    slice_ref = artifacts.get("taint_slice")
    if not isinstance(slice_ref, str) or not (output / slice_ref).is_file():
        missing.append("missing taint_slice (taint_slice.json)")

    if not finding.get("root_cause_slice_hash"):
        missing.append("missing root_cause_slice_hash")

    attempts = repro.get("attempts") or []
    env_ok = len(attempts) == 3
    for attempt in attempts:
        req = attempt.get("request") or {}
        resp = attempt.get("response") or {}
        env = req.get("environment") or {}
        if not (
            resp.get("clean_state_observed") is True
            and env.get("aslr") == "disabled"
            and env.get("cpu") not in (None, "host")
            and all(env.get(k) is not None for k in ("emulator", "harness_sha256", "initial_state_sha256"))
            and req.get("firmware_sha256")
            and req.get("binary_sha256")
        ):
            env_ok = False
            break
    if not env_ok:
        missing.append("unverified or unpinned replay environment (requires 3x aslr='disabled' and pinned hashes)")

    if missing:
        raise ValueError(f"strict check failed for {fid}: " + "; ".join(missing))


_REPRO_SCRIPT_RE = re.compile(
    r"^#!/usr/bin/env sh\n"
    r"set -eu\n"
    r"(?:# minimal-input-sha256: (?P<input_sha>[0-9a-f]{64})\n)?"
    r'SCRIPT_DIR="\$\(CDPATH= cd -- "\$\(dirname -- "\$0"\)" && pwd\)"\n'
    r'INPUT_FILE="\$\{1:-(?P<input_expr>[^}\n]+)\}"\n'
    r'case "\$INPUT_FILE" in\n'
    r'    /\*\) ;;\n'
    r'    \*\) INPUT_FILE="\$\(pwd\)/\$INPUT_FILE" ;;\n'
    r"esac\n"
    r'ENGINE_BIN="\$\{FIRMFUZZ_ENGINE_BIN:-(?P<engine>[^}\n]+)\}"\n'
    r'MANIFEST="\$\{FIRMFUZZ_MANIFEST:-(?P<manifest>[^}\n]+)\}"\n'
    r'WORKDIR="\$\{FIRMFUZZ_WORKDIR:-(?P<workdir>[^}\n]*)\}"\n'
    r'UVF_OVERLAY="\$\{FIRMFUZZ_UVF_OVERLAY:-(?P<overlay>[^}\n]*)\}"\n'
    r'if \[ -n "\$\{FIRMFUZZ_WORKDIR:-\}" \]; then\n'
    r'    cd "\$FIRMFUZZ_WORKDIR"\n'
    r'elif \[ -n "\$WORKDIR" \] && \[ -d "\$WORKDIR" \]; then\n'
    r'    cd "\$WORKDIR"\n'
    r"fi\n"
    r'set -- --mode single-shot \\\n'
    r'    --manifest "\$MANIFEST" \\\n'
    r'    --target-id "(?P<target_id>[^"\n]+)" \\\n'
    r'    --input "\$INPUT_FILE" \\\n'
    r"    --timeout-ms (?P<timeout_ms>[0-9]+)\n"
    r'if \[ -n "\$UVF_OVERLAY" \]; then\n'
    r'    set -- "\$@" --uvf-overlay "\$UVF_OVERLAY"\n'
    r"fi\n"
    r'if command -v setarch >/dev/null 2>&1 && setarch "\$\(uname -m\)" -R /bin/true 2>/dev/null; then\n'
    r'    exec setarch "\$\(uname -m\)" -R "\$ENGINE_BIN" "\$@"\n'
    r"fi\n"
    r'exec "\$ENGINE_BIN" "\$@"\n$'
)
_NOP_BIN_NAMES = frozenset({"true", "false", "echo", "cat", ":"})


def _verify_repro_script(output: Path, finding: dict, fid: str, *, direct: bool) -> None:
    artifacts = finding["artifacts"]
    repro_path = output / artifacts["repro_script"]
    if repro_path.is_symlink() or not repro_path.is_file() or not os.access(repro_path, os.X_OK):
        raise ValueError(f"invalid or non-executable repro_script for {fid}")
    script_text = repro_path.read_text(encoding="utf-8")
    match = _REPRO_SCRIPT_RE.fullmatch(script_text)
    if match is None:
        raise ValueError(f"repro_script structure invalid or tampered for {fid}")
    fields = match.groupdict()
    if fields["target_id"] != finding["target_id"]:
        raise ValueError(f"repro_script target_id mismatch for {fid}")
    min_ref = artifacts.get("minimal_input")
    expected_input_expr = f"$SCRIPT_DIR/{Path(min_ref).name}" if min_ref else "$SCRIPT_DIR/crash_input.bin"
    if fields["input_expr"] != expected_input_expr:
        raise ValueError(f"repro_script minimal_input reference mismatch for {fid}")
    reduction = (finding.get("reproduction") or {}).get("reduction") or {}
    expected_min_sha = reduction.get("sha256")
    if direct and expected_min_sha is not None and fields["input_sha"] != expected_min_sha:
        raise ValueError(f"repro_script minimal input digest binding mismatch for {fid}")
    if fields["input_sha"] is not None and expected_min_sha is not None and fields["input_sha"] != expected_min_sha:
        raise ValueError(f"repro_script minimal input digest mismatch for {fid}")

    engine_path = Path(fields["engine"])
    if engine_path.name in _NOP_BIN_NAMES:
        raise ValueError(f"repro_script references invalid engine binary for {fid}")
    manifest_path = Path(fields["manifest"])
    if manifest_path.is_file() and sha256_file(manifest_path) != finding["provenance"]["manifest_sha256"]:
        raise ValueError(f"repro_script manifest digest mismatch for {fid}")

    timeout_val = int(fields["timeout_ms"])
    attempts = (finding.get("reproduction") or {}).get("attempts") or []
    if attempts:
        req0 = attempts[0].get("request") or {}
        env0 = req0.get("environment") or {}
        expected_timeout = (env0.get("limits") or {}).get("timeout_ms")
        if expected_timeout is not None and timeout_val != expected_timeout:
            raise ValueError(f"repro_script timeout_ms mismatch for {fid}")
        if engine_path.is_file() and env0.get("harness_sha256") and sha256_file(engine_path) != env0["harness_sha256"]:
            raise ValueError(f"repro_script engine binary digest mismatch for {fid}")

    canonical = build_repro_script(
        manifest_path,
        finding["target_id"],
        engine_path,
        timeout_val,
        default_input_expr=fields["input_expr"],
        uvf_overlay=Path(fields["overlay"]) if fields["overlay"] else None,
        work_dir=Path(fields["workdir"]) if fields["workdir"] else None,
        input_sha256=fields["input_sha"],
    )
    if script_text != canonical:
        raise ValueError(f"repro_script canonical content disagrees for {fid}")


def verify_bundle(output: Path, *, strict: bool = False):
    """Validate report schema, finding references, summary counts, and evidence digests."""
    def read_record(path, schema=None):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or invalid report file: {path.name}")
        record = parse(path.read_bytes())
        if schema is not None:
            validate(record, schema, str(path.relative_to(output)))
        return record

    for directory in ("report", "findings", "blobs"):
        child = output / directory
        if child.is_symlink() or not child.is_dir():
            raise ValueError(f"missing or invalid report directory: {directory}")
    metrics = read_record(output / "report/triage_metrics.json", METRICS)
    summary = read_record(output / "report/campaign_summary.json")
    direct = isinstance(summary, dict) and summary.get("input_format") == "team"
    reports = DIRECT_REPORT_SCHEMAS if direct else REPORT_SCHEMAS
    sarif = read_record(output / "report/findings.sarif", reports["findings_sarif"])
    validate(summary, reports["campaign_summary"], "report/campaign_summary.json")
    target_path = output / TARGET_METRICS_PATH
    target_report = None
    if "target_metrics" in summary or target_path.exists() or target_path.is_symlink():
        if summary.get("target_metrics") != TARGET_METRICS_PATH:
            raise ValueError("invalid target metrics reference")
        target_report = read_record(target_path, DIRECT_TARGET_METRICS if direct else TARGET_METRICS)
    target_metrics = TargetMetrics()
    folders = sorted((output / "findings").iterdir())
    if any(folder.is_symlink() or not folder.is_dir() for folder in folders):
        raise ValueError("invalid finding directory")
    findings = [folder / "finding.json" for folder in folders]
    sarif_ids = {r["properties"]["findingId"] for r in sarif["runs"][0]["results"]}
    if not len(findings) == len(sarif_ids) == len(sarif["runs"][0]["results"]) == summary["findings"] == metrics["findings"]:
        raise ValueError("report counts disagree")
    blobs = set()
    for digest in (output / "blobs").iterdir():
        if digest.is_symlink() or not digest.is_file() or sha(digest.read_bytes()) != digest.name:
            raise ValueError(f"blob integrity failure: {digest.name}")
        blobs.add(digest.name)
    def retained(ref):
        digest = ref["sha256"]
        if digest not in blobs or (output / "blobs" / digest).stat().st_size != ref["size"]:
            raise ValueError(f"missing or incorrect referenced artifact: {ref['path']}")
        return output / "blobs" / digest

    receipts = read_record(output / "ingestion.json", reports["ingestion"])
    counts = Counter(item["status"] for item in receipts)
    if (len(receipts) != metrics["inputs"] or counts != summary["ingestion"]
            or counts["accepted"] != metrics["accepted"] or counts["rejected"] != metrics["rejected"]
            or counts["duplicate"] != metrics["duplicate_events"]
            or sum(bool(r.get("duplicate_input")) for r in receipts) != metrics["duplicate_inputs"]):
        raise ValueError("ingestion counts disagree")
    accepted = {}
    origin_counts = Counter()
    normal_ids, infra_ids = set(), set()
    for receipt in receipts:
        digest = receipt["raw_sha256"]
        if digest is not None and digest not in blobs:
            raise ValueError("ingestion receipt references missing evidence")
        if receipt["status"] == "accepted":
            eid = receipt["event_id"]
            raw = read_record(output / "blobs" / digest, DIRECT_RAW if direct else None)
            if eid in accepted or raw["event_id"] != eid:
                raise ValueError("ingestion event identity mismatch")
            if direct:
                source = raw["team_source"]
                required = {source["raw_sha256"]}
                if source["trace_sha256"]:
                    required.add(source["trace_sha256"])
                for pair in source["replay"]:
                    required.update((pair["request_sha256"], pair["response_sha256"]))
                if not required <= blobs:
                    raise ValueError(f"missing retained team evidence for {eid}")
                original = read_record(output / "blobs" / source["raw_sha256"])
                if not isinstance(original, dict) or (original.get("raw_id"), original.get("target_id")) != (
                    eid, raw["target_id"]
                ):
                    raise ValueError(f"team source identity mismatch for {eid}")
            retained(raw["input"])
            for ref in raw["oracle_evidence"]:
                retained(ref)
            if raw["diagnostic_trace"]:
                trace = read_record(retained(raw["diagnostic_trace"]))
                if trace["causal_summary"]:
                    retained(trace["causal_summary"])
            accepted[eid] = digest
            origin_counts[raw["origin"]] += 1
            target_metrics.observe(raw)
            if raw["outcome"]["kind"] == "normal":
                normal_ids.add(eid)
            elif infrastructure(raw):
                infra_ids.add(eid)
    if dict(origin_counts) != summary["origins"]:
        raise ValueError("campaign summary origin counts disagree")
    infra_rows = read_record(output / "infrastructure.json", reports["infrastructure"])
    if ({r["row"]["event_id"] for r in infra_rows} != infra_ids
            or not len(infra_ids) == len(infra_rows) == metrics["infrastructure"] == summary["infrastructure"]):
        raise ValueError("infrastructure records disagree")
    suppressed_ids = set()
    suppressed_path = output / "unreproduced_observations.json"
    suppressed_repro = Counter()
    suppressed_replay_requests = 0
    if suppressed_path.is_file() and not suppressed_path.is_symlink():
        suppressed_doc = parse(suppressed_path.read_bytes())
        for obs in (suppressed_doc.get("observations") or []):
            for eid, st in (obs.get("event_status") or {}).items():
                if eid in suppressed_ids:
                    raise ValueError("duplicate suppressed observation membership")
                suppressed_ids.add(eid)
                suppressed_repro[st] += 1
            rec = obs.get("reproduction") or {}
            budget_attempts = list(rec.get("attempts") or [])
            if rec.get("preliminary"):
                budget_attempts.append(rec["preliminary"])
            budget_attempts += (rec.get("reduction") or {}).get("trials", [])
            suppressed_replay_requests += sum(a.get("state") != "budget_exhausted" for a in budget_attempts)

    seen_events = set()
    group_counts = Counter()
    reproduction_counts = Counter(row["replay"]["status"] for row in infra_rows)
    reproduction_counts.update(suppressed_repro)
    replay_requests = 0
    diagnostic_requests = 0
    observed_diag_events = 0
    confirmed = 0
    if sarif.get("$schema") != SARIF_SCHEMA or sarif.get("version") != "2.1.0":
        raise ValueError("SARIF envelope metadata mismatch")
    sarif_results = {r["properties"]["findingId"]: r for r in sarif["runs"][0]["results"]}
    rules_by_id = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"].get("rules", [])}
    rule_ids = set(rules_by_id)
    for path in findings:
        finding = read_record(path, DIRECT_FINDING if direct else FINDING)
        fid = finding["finding_id"]
        if fid != path.parent.name or fid not in sarif_ids:
            raise ValueError("finding identity mismatch")
        markdown = path.with_name("report.md")
        if markdown.is_symlink() or not markdown.is_file() or not markdown.stat().st_size:
            raise ValueError(f"missing Markdown report for {fid}")
        header, shown = report_content(finding)
        markdown_start = header + "~~~json\n"
        markdown_end = "\n~~~\n"
        markdown_text = markdown.read_text(encoding="utf-8")
        if (not markdown_text.startswith(markdown_start) or not markdown_text.endswith(markdown_end)
                or parse(markdown_text[len(markdown_start):-len(markdown_end)]) != shown):
            raise ValueError(f"Markdown evidence disagrees for {fid}")
        group_counts[finding["root_cause_status"]] += 1
        confirmed += finding["security_status"] == "reviewer_confirmed_vulnerability"
        ids = set(finding["event_ids"])
        if len(ids) != len(finding["event_ids"]) or not ids or seen_events & ids:
            raise ValueError(f"duplicate or missing event membership for {fid}")
        seen_events.update(ids)
        provenance = finding["provenance"]
        if ids != set(provenance["raw_events"]) or provenance["representative"] not in ids:
            raise ValueError(f"event provenance mismatch for {fid}")
        if any(accepted.get(eid) != digest for eid, digest in provenance["raw_events"].items()):
            raise ValueError(f"raw event provenance disagrees for {fid}")
        required = [provenance["manifest_sha256"], provenance["input_sha256"], *provenance["raw_events"].values()]
        if provenance["reachability_sha256"]:
            required.append(provenance["reachability_sha256"])
        if not set(required) <= blobs:
            raise ValueError(f"missing retained source for {fid}")
        result = sarif_results[fid]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        rule = finding["cwe"] or "FF-observation"
        props = result["properties"]
        expected_desc = rule if finding["cwe"] else "Triage observation"
        if (rule not in rule_ids or rules_by_id[rule]["shortDescription"]["text"] != expected_desc
                or result["ruleId"] != rule or uri != f"../findings/{fid}/finding.json"
                or result["message"]["text"] != sarif_message(finding)
                or props.get("finding_id", fid) != fid or props["origin"] != finding["origin"]
                or props["securityStatus"] != finding["security_status"]):
            raise ValueError(f"SARIF evidence disagrees for {fid}")
        artifacts = finding["artifacts"]
        for key, ref in artifacts.items():
            if not isinstance(ref, str):
                continue
            if key == "original_blob":
                candidate = output / ref
                permitted = output / "blobs"
            else:
                candidate = output / ref
                permitted = path.parent
            if candidate.parent != permitted or candidate.is_symlink() or not candidate.is_file():
                raise ValueError(f"invalid {key} artifact reference for {fid}")
        for artifact, digest in (("original_input", finding["provenance"]["input_sha256"]),
                                 ("minimal_input", (finding["reproduction"]["reduction"] or {}).get("sha256"))):
            if artifacts[artifact] and sha((output / artifacts[artifact]).read_bytes()) != digest:
                raise ValueError(f"{artifact} hash mismatch for {fid}")
        for key in ("original_input", "minimal_input", "repro_script", "taint_slice"):
            if (artifacts[key] is None) != (key in artifacts["unavailable"]):
                raise ValueError(f"optional artifact status mismatch for {fid}")
        if artifacts["minimal_input"] and (output / artifacts["minimal_input"]).stat().st_size != artifacts["minimal_input_bytes"]:
            raise ValueError(f"minimal input size mismatch for {fid}")
        if artifacts["repro_script"]:
            _verify_repro_script(output, finding, fid, direct=direct)
        taint_doc = None
        if artifacts["taint_slice"]:
            taint_doc = read_record(output / artifacts["taint_slice"], DIRECT_TAINT_SLICE if direct else None)
            norm_slice = taint_doc.get("normalized_slice") or []
            recomputed_hash = compute_root_cause_slice_hash(norm_slice)
            if taint_doc.get("finding_id") != fid or taint_doc.get("target_id") != finding["target_id"]:
                raise ValueError(f"taint_slice identity mismatch for {fid}")
            if taint_doc.get("raw_id") != provenance["representative"]:
                raise ValueError(f"taint_slice representative mismatch for {fid}")
            if taint_doc.get("window_truncated") is not False or len(norm_slice) < 2 or len(taint_doc.get("backward_slice") or ()) < 2:
                raise ValueError(f"taint_slice completeness failure for {fid}")
            if (taint_doc.get("root_cause_slice_hash") != recomputed_hash
                    or taint_doc.get("slice_hash") != recomputed_hash
                    or finding["root_cause_slice_hash"] != recomputed_hash):
                raise ValueError(f"taint_slice hash mismatch for {fid}")
        reproduction = read_record(output / artifacts["reproduction"], reports["finding_reproduction"])
        evidence = read_record(output / artifacts["fault_evidence"], reports["fault_evidence"])
        environments = read_record(output / artifacts["environment"], reports["finding_environment"])
        routes = read_record(output / artifacts["reachability"], reports["finding_reachability"])
        if any(set(sidecar) != ids for sidecar in (evidence, environments, routes)):
            raise ValueError(f"sidecar event membership disagrees for {fid}")
        for eid, entry in evidence.items():
            raw = read_record(output / "blobs" / accepted[eid])
            if (entry["row"] != raw or entry["raw_sha256"] != accepted[eid]
                    or raw["target_id"] != finding["target_id"] or raw["origin"] != finding["origin"]
                    or environments[eid] != raw["environment"] or entry["replay"] != reproduction.get(eid)
                    or entry["reachability"] != routes[eid]):
                raise ValueError(f"sidecar evidence disagrees for {eid}")
            if direct and raw["team_source"]["trace_sha256"] is None and entry["trace"] is not None:
                raise ValueError(f"unexpected synthetic trace evidence for {eid}")
        if finding["reachability_evidence"] != routes[provenance["representative"]]:
            raise ValueError(f"representative reachability disagrees for {fid}")
        if set(reproduction) != ids or reproduction[provenance["representative"]] != finding["reproduction"]:
            raise ValueError(f"reproduction records disagree for {fid}")
        representative = evidence[provenance["representative"]]
        raw = representative["row"]
        if (raw["oracle"] != finding["oracle_triggered"]
                or raw["input"]["sha256"] != provenance["input_sha256"]
                or any(raw[key] != finding[key] for key in ("campaign_id", "firmware_sha256", "binary_sha256"))
                or any(representative["classification"][key] != finding[key] for key in CLASSIFICATION_FIELDS)):
            raise ValueError(f"representative source evidence disagrees for {fid}")
        diag_receipt = (representative.get("causal_diagnostic") or {}).get("receipt") or {}
        prelim_obs = ((finding["reproduction"].get("preliminary") or {}).get("response") or {}).get("observation")
        trace_obs = (diag_receipt.get("response") or {}).get("observation")
        verdict_for_rep = (trace_obs or prelim_obs) if direct else None
        expected_primitives = compute_factual_primitives(
            raw, representative["trace"], representative["replay"], representative["reachability"], verdict=verdict_for_rep
        )
        if finding["factual_primitives"] != expected_primitives:
            raise ValueError(f"factual primitives disagree for {fid}")
        if finding["grouping"]["method"] != metrics["grouping_method"]:
            raise ValueError(f"grouping method disagrees for {fid}")
        if provenance["intelligence"] != summary["intelligence"]:
            raise ValueError(f"intelligence metadata disagrees for {fid}")
        if direct and provenance["binary_identity"] != ("producer_reported" if finding["binary_sha256"] else "unavailable"):
            raise ValueError(f"binary identity mode disagrees for {fid}")
        if taint_doc is not None and representative["causal_diagnostic"]["summary"] is not None:
            if min(int(taint_doc["trace_event_count"]), 1_000_000) != representative["causal_diagnostic"]["summary"]["observed_events"]:
                raise ValueError(f"taint_slice event count disagrees for {fid}")
        disclosure = path.with_name("disclosure.md")
        if disclosure.exists() or disclosure.is_symlink():
            if disclosure.is_symlink() or not disclosure.is_file() or not disclosure.stat().st_size:
                raise ValueError(f"invalid disclosure report for {fid}")
            manifest_doc = read_record(output / "blobs" / provenance["manifest_sha256"])
            target_doc = next(
                (t for t in (manifest_doc.get("targets") or ())
                 if isinstance(t, dict) and t.get("id") == finding["target_id"]),
                None,
            )
            expected_disclosure = format_disclosure_md(
                finding,
                target_doc,
                {
                    "trace_verdict": trace_obs,
                    "preliminary_verdict": prelim_obs,
                    "taint_slice": taint_doc,
                    "original_size": raw["input"]["size"],
                },
            )
            if disclosure.read_text(encoding="utf-8") != expected_disclosure:
                raise ValueError(f"disclosure report disagrees for {fid}")
        root_hash = finding["root_cause_slice_hash"]
        if root_hash is not None:
            cause = representative["causal_diagnostic"]
            primary = cause["summary"]
            if (cause["status"] != "supported" or not primary or primary["complete"] is not True
                    or primary["normalized_digest"] != root_hash):
                raise ValueError(f"root-cause digest lacks complete evidence for {fid}")
            for member in evidence.values():
                diagnostic = member["causal_diagnostic"]
                causal = diagnostic["summary"]
                keys = ("method", "method_version", "normalized_digest")
                if (diagnostic["status"] != "supported" or not causal or causal["complete"] is not True
                        or any(causal[key] != primary[key] for key in keys)):
                    raise ValueError(f"causal evidence disagrees within {fid}")
        for eid, entry in evidence.items():
            diag_entry = entry["causal_diagnostic"]
            if diag_entry["summary"] is not None:
                observed_diag_events += diag_entry["summary"].get("observed_events", 0)
            rec = diag_entry["receipt"]
            if rec is not None:
                diagnostic_requests += 1
                if (rec.get("raw_response_sha256") and rec["raw_response_sha256"] not in blobs) or (
                    (rec.get("request") or {}).get("event_id") != eid
                ):
                    raise ValueError(f"invalid diagnostic receipt evidence for {eid}")
        for record in reproduction.values():
            reproduction_counts[record["status"]] += 1
            attempts = record["attempts"]
            hits = sum(a["state"] == "match" for a in attempts)
            misses = sum(a["state"] == "miss" for a in attempts)
            if record["matches"] != hits or record["comparable"] != hits + misses:
                raise ValueError(f"reproduction counts disagree for {fid}")
            budget_attempts = attempts + ([record["preliminary"]] if record["preliminary"] else [])
            budget_attempts += (record["reduction"] or {}).get("trials", [])
            replay_requests += sum(a["state"] != "budget_exhausted" for a in budget_attempts)
            if any(a.get("raw_response_sha256") and a["raw_response_sha256"] not in blobs for a in budget_attempts):
                raise ValueError(f"missing retained replay receipt for {fid}")
            if record["status"] == "stable" and (len(attempts) != 3 or hits != 3):
                raise ValueError(f"invalid stable status for {fid}")
        if (output / artifacts["original_blob"]).name != finding["provenance"]["input_sha256"]:
            raise ValueError(f"original blob mismatch for {fid}")
        if strict:
            _check_strict_finding(output, finding, fid)
        target_metrics.finding(finding)
    if strict and not findings and metrics["inputs"] > 0:
        raise ValueError("strict check failed: no findings published in bundle")
    if seen_events & suppressed_ids:
        raise ValueError("event both published and suppressed")
    if (seen_events | suppressed_ids) != accepted.keys() - normal_ids - infra_ids:
        raise ValueError("finding membership disagrees with ingestion")
    if group_counts != metrics["group_status_counts"] or confirmed != summary["reviewer_confirmed_vulnerabilities"]:
        raise ValueError("finding status counts disagree")
    if reproduction_counts != metrics["reproduction_status_counts"]:
        raise ValueError("reproduction status counts disagree")
    if replay_requests + suppressed_replay_requests != metrics["replay_requests"]:
        raise ValueError("replay request counts disagree" if direct else "archive replay request counts disagree")
    if direct and diagnostic_requests != metrics["diagnostic_requests"]:
        raise ValueError("diagnostic request counts disagree")
    if direct and observed_diag_events != metrics["diagnostic_events"]:
        raise ValueError("diagnostic event counts disagree")
    if target_report is not None and target_report != target_metrics.report():
        raise ValueError("target metrics disagree with retained observations or findings")
    out_summary = {"verified_findings": len(findings), "checked_blobs": len(blobs)}
    if strict:
        out_summary["strict"] = True
    return out_summary
