"""Stage 3 orchestration for local diagnostic archives."""
import sqlite3
import sys
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from .contract import dump, validate
from .direct_assessment import direct_classification
from .direct_ingestion import DirectCampaign
from .direct_replay import Stage2Runner, LiveReplayVerifier
from .storage import sha
from .cvss_intelligence import assess_cvss_automated
from .team_assessment import Reachability, classification, compute_factual_primitives, correlation, severity
from .team_contract import REVIEW, TARGET_METRICS_PATH
from .team_grouping import METHODS, PAIR_LIMIT, Diagnostic, collect, partition
from .team_ingestion import Campaign, observed, read_json
from .team_replay import RecordedExecutionProvider, Verification, infrastructure
from .team_reporting import write_campaign, write_finding


def read_reviews(campaign, by_event, path):
    if path is None:
        return {}
    raw, items = read_json(path)
    if not isinstance(items, list):
        raise ValueError("review file must be an array")
    digest = campaign.keep(raw)
    reviews = {}
    for item in items:
        validate(item, REVIEW)
        eid = item["event_id"]
        member = by_event.get(eid)
        if member is None or eid in reviews:
            raise ValueError("review references absent or duplicate event")
        row = member["row"]
        manifest_target = campaign.targets[row["target_id"]]
        if (row["origin"] != "recorded" or member["replay"]["status"] != "stable"
                or manifest_target.get("binary_sha256") != row["binary_sha256"]
                or item["input_sha256"] != row["input"]["sha256"] or not item["defect_basis"].strip()
                or (item["vulnerability_basis"] is not None and not item["vulnerability_basis"].strip())):
            raise ValueError("review requires stable matching recorded evidence and a defect basis")
        reviews[eid] = {**item, "receipt_sha256": digest}
    return reviews


def primitives(row, trace, replay, reach, *, verdict=None):
    return compute_factual_primitives(row, trace, replay, reach, verdict=verdict)


def _log(msg: str) -> None:
    """Emit an unbuffered Stage 3 progress line to stderr without touching stdout."""
    print(f"[stage3] {msg}", file=sys.stderr, flush=True)


def _format_live_verdict(idx: int, total: int, eid: str, orig_size: int, live_out: dict) -> str:
    """Format a concise replay, minimization, and taint-slice status line."""
    replay = live_out["reproduction"]
    status = replay.get("status")
    matches = replay.get("matches", 0)
    comparable = replay.get("comparable", 0)
    reduction = replay.get("reduction")
    min_part = ""
    if isinstance(reduction, dict) and reduction.get("size") is not None:
        min_part = f", min {orig_size}->{reduction['size']}B"
    if status != "stable":
        return f"[{idx}/{total}] {eid}: replay {status} ({matches}/{comparable}){min_part}"
    taint_slice = live_out.get("taint_slice") or {}
    slice_hash = taint_slice.get("root_cause_slice_hash")
    if slice_hash:
        steps = len(taint_slice.get("normalized_slice") or ())
        slice_part = f", taint-slice {steps} step(s) ({slice_hash[:12]})"
    else:
        slice_part = ", taint-slice unavailable"
    return f"[{idx}/{total}] {eid}: replay {status} ({matches}/{comparable}){min_part}{slice_part}"


def analyze(root, out, *, method="adaptive", db_path=None, review_path=None,
            max_diagnostics=64, event_budget=8_000_000, recon=None, replay_paths=None,
            live_replay=False, engine_bin=None, timeout_ms=5000, minimize=True,
            max_min_trials=128, uvf_overlay=None, engine_map=None, jobs=1):
    root, out = Path(root), Path(out)
    direct = recon is not None
    use_live = live_replay or (engine_bin is not None) or bool(engine_map)
    if replay_paths is not None and not direct:
        raise ValueError("team replay files require --recon")
    if use_live and not direct:
        raise ValueError("--live-replay and --engine-bin require --recon")
    if timeout_ms < 1 or max_min_trials < 0 or jobs < 1:
        raise ValueError("invalid live replay parameters")
    if method not in METHODS or not 0 <= max_diagnostics <= 10_000 or not 0 <= event_budget <= 100_000_000:
        raise ValueError("invalid grouping method or diagnostic budgets")
    if out.exists():
        raise ValueError("output already exists; choose a new directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp, ExitStack() as stack:
        work = Path(tmp) / "campaign"
        work.mkdir(mode=0o700)
        (work / "findings").mkdir()
        campaign = (
            DirectCampaign(root, work, recon, replay_paths, resolve_binary_hashes=use_live)
            if direct else Campaign(root, work)
        )
        rows, receipts = campaign.load()
        abnormal_rows = [row for row in rows if row["outcome"]["kind"] != "normal"]
        total_abnormal = len(abnormal_rows)
        _log(
            f"loaded {len(rows)} observation(s) "
            f"({len(receipts)} record(s), {total_abnormal} abnormal)"
        )
        provider = None
        if not direct:
            ledger = root / "replay_responses.jsonl"
            if ledger.is_symlink():
                raise ValueError("replay ledger must be a regular file")
            if ledger.is_file():
                provider = RecordedExecutionProvider(ledger)
        verifier = Verification(campaign, provider)
        verifier.seen.update(row["execution_id"] for row in rows)
        live_verifier = None
        if use_live:
            runner = Stage2Runner(Path(recon) / "manifest.json", engine_bin,
                                timeout_ms=timeout_ms, uvf_overlay=uvf_overlay,
                                engine_map=engine_map)
            live_verifier = LiveReplayVerifier(runner, minimize=minimize,
                                               max_min_trials=max_min_trials, retain=campaign.keep)
        live_futures = {}
        eligible_live = (
            [(idx, row) for idx, row in enumerate(abnormal_rows, 1)
             if not infrastructure(row) and runner.has_engine_for(row["target_id"])]
            if live_verifier is not None else []
        )
        if jobs > 1 and len(eligible_live) > 1:
            retain_lock = threading.Lock()

            def retain_live(data):
                with retain_lock:
                    return campaign.keep(data)

            def verify_live(idx, row):
                local_runner = Stage2Runner(Path(recon) / "manifest.json", engine_bin,
                                          timeout_ms=timeout_ms, uvf_overlay=uvf_overlay,
                                          engine_map=engine_map)
                local_verifier = LiveReplayVerifier(local_runner, minimize=minimize,
                                                    max_min_trials=max_min_trials,
                                                    retain=retain_live)
                data = (campaign.blobs / row["input"]["sha256"]).read_bytes()
                target = campaign.targets[row["target_id"]]
                uvf_root = Path(campaign.manifest["uvf_root"]) if direct and campaign.manifest.get("uvf_root") else None
                return local_verifier.verify_observation(
                    row, data, trace_slice=True, target=target, uvf_root=uvf_root,
                    progress_cb=lambda msg: _log(f"[{idx}/{total_abnormal}] {row['event_id']}: {msg}"),
                )

            worker_count = min(jobs, len(eligible_live))
            pool = stack.enter_context(ThreadPoolExecutor(max_workers=worker_count))
            pending_live = iter(eligible_live)

            def fill_live_futures():
                while len(live_futures) < worker_count:
                    try:
                        next_idx, next_row = next(pending_live)
                    except StopIteration:
                        break
                    _log(f"[{next_idx}/{total_abnormal}] {next_row['event_id']} "
                         f"({next_row['target_id']}): replaying & minimizing ...")
                    live_futures[next_idx] = pool.submit(verify_live, next_idx, next_row)

            fill_live_futures()
        graph = Reachability(campaign.graph)
        if hasattr(campaign, "raw_nodes") or hasattr(campaign, "raw_edges"):
            graph.attach_raw_metadata(
                getattr(campaign, "raw_nodes", None),
                getattr(campaign, "raw_edges", None),
            )
        db = None
        dataset = None
        if db_path is not None and Path(db_path).is_file():
            uri = Path(db_path).resolve().as_uri() + "?mode=ro"
            db = stack.enter_context(closing(sqlite3.connect(uri, uri=True)))
            dataset = {
                "snapshot": list(db.execute("SELECT created,profile FROM snapshot").fetchone()),
                "sources": [{"file": n, "sha256": h, "version": v, "url": u}
                            for n, h, v, u in db.execute("SELECT * FROM source ORDER BY name")],
            }
        by_event, diagnostics = {}, []
        staged_artifacts, live_verified_eids = {}, set()
        live_calls = 0
        live_diag_calls = 0
        infra = 0
        uvf_root = Path(campaign.manifest["uvf_root"]) if direct and campaign.manifest.get("uvf_root") else None
        for idx, row in enumerate(abnormal_rows, 1):
            eid = row["event_id"]
            target_id = row["target_id"]
            data = (campaign.blobs / row["input"]["sha256"]).read_bytes()
            trace = campaign.traces[eid]
            target = campaign.targets[target_id]
            is_infra = infrastructure(row)
            live_out = None
            taint_slice = None
            slice_hash = None
            engine_available = live_verifier is None or live_verifier.runner.has_engine_for(target_id)
            if live_verifier is not None and not is_infra and not engine_available:
                _tok = live_verifier.runner.token_for(target_id)
                _log(f"[{idx}/{total_abnormal}] {eid} ({target_id}): held back — "
                     f"no engine for arch token {_tok!r}; not live-replayed")
            if live_verifier is not None and not is_infra and engine_available:
                if idx in live_futures:
                    live_out = live_futures.pop(idx).result()
                    fill_live_futures()
                else:
                    _log(f"[{idx}/{total_abnormal}] replaying & minimizing {eid} ({target_id}) ...")
                    live_out = live_verifier.verify_observation(
                        row, data, trace_slice=True, target=target, uvf_root=uvf_root,
                        progress_cb=lambda msg, _i=idx, _e=eid: _log(
                            f"[{_i}/{total_abnormal}] {_e}: {msg}"
                        ),
                    )
                live_out["original_size"] = len(data)
                replay = live_out["reproduction"]
                staged_artifacts[eid] = live_out
                taint_slice = live_out.get("taint_slice")
                slice_hash = (taint_slice or {}).get("root_cause_slice_hash")
                live_calls += (
                    1
                    + len(replay["attempts"])
                    + len((replay["reduction"] or {}).get("trials", ()))
                )
                if live_out.get("diagnostic_receipt") is not None:
                    live_diag_calls += 1
                if replay["comparable"] == 3:
                    live_verified_eids.add(eid)
                _log(_format_live_verdict(idx, total_abnormal, eid, len(data), live_out))
            else:
                kind_note = " (infrastructure)" if is_infra else ""
                _log(f"[{idx}/{total_abnormal}] verifying {eid} ({target_id}){kind_note} ...")
                replay = verifier.verify(row, data, trace)
                _log(
                    f"[{idx}/{total_abnormal}] {eid}: replay {replay.get('status')} "
                    f"({replay.get('matches', 0)}/{replay.get('comparable', 0)}){kind_note}"
                )
            node_id = row["team_source"]["reachability_node_id"] if direct else None
            requested_node = row["team_source"].get("requested_reachability_node_id") if direct else None
            verdict_for_reach = (
                (live_out.get("trace_verdict") or live_out.get("preliminary_verdict"))
                if live_out is not None
                else None
            )
            reach = graph.assess(
                row,
                trace,
                target,
                node_id=node_id,
                unresolved_seam=bool(requested_node and not node_id),
                replay=replay,
                verdict=verdict_for_reach,
                include_v2=direct,
            )
            if node_id:
                reach["limitations"].append("The Stage 2 seam matched a node in the Stage 1 graph.")
            if direct:
                ev_artifacts = []
                ev_digests = [row["team_source"].get("raw_sha256")]
                if live_out is not None and replay.get("status") in ("stable", "intermittent"):
                    ev_digests.append((replay.get("preliminary") or {}).get("raw_response_sha256"))
                    for att in replay.get("attempts") or ():
                        if att.get("state") == "match":
                            ev_digests.append(att.get("raw_response_sha256"))
                            break
                    diag_rec = live_out.get("diagnostic_receipt") or {}
                    ev_digests.append(diag_rec.get("raw_response_sha256"))
                seen_ev = set()
                for h in ev_digests:
                    if not h or h in seen_ev:
                        continue
                    blob_p = campaign.blobs / h
                    if blob_p.is_file():
                        seen_ev.add(h)
                        ev_artifacts.append({"path": f"blobs/{h}", "sha256": h, "size": blob_p.stat().st_size})
                cls_doc = direct_classification(
                    row, trace, db, live_out=live_out, replay=replay, evidence_artifacts=ev_artifacts
                )
            else:
                cls_doc = classification(row, trace, db)
            by_event[eid] = {"row": row, "trace": trace, "replay": replay, "reachability": reach,
                             "classification": cls_doc}
            if infrastructure(row):
                infra += 1
                continue
            if not direct and row["outcome"]["kind"] == "abnormal" and row["outcome"]["fault_origin"] == "guest":
                diagnostics.append(Diagnostic.from_record(row, trace, replay["status"]))
            elif live_out is not None and row["outcome"]["fault_origin"] in ("guest", None):
                diag = Diagnostic.from_record(row, trace, replay["status"])
                diag.receipt = live_out.get("diagnostic_receipt")
                if (slice_hash and taint_slice and replay["status"] == "stable"
                        and not taint_slice["window_truncated"]
                        and len(taint_slice.get("normalized_slice") or ()) > 1):
                    diag.causal = ("capstone_backward_slice", "1.0", slice_hash)
                    diag.causal_state = "supported"
                    min_data = live_out.get("minimal_bytes")
                    event_count = min(int(taint_slice["trace_event_count"]), 1_000_000)
                    diag.summary = {
                        "input_sha256": sha(min_data) if min_data is not None else row["input"]["sha256"],
                        "binary_sha256": row.get("binary_sha256"),
                        "method": "capstone_backward_slice",
                        "method_version": "1.0",
                        "source": "stage2-trace-out+capstone",
                        "quality": "supported",
                        "complete": not taint_slice["window_truncated"],
                        "window_events": event_count,
                        "observed_events": event_count,
                        "normalized_digest": slice_hash,
                    }
                diagnostics.append(diag)
        reviews = read_reviews(campaign, by_event, review_path)
        _log(f"grouping & deduplicating {len(diagnostics)} diagnostic(s) (method={method}) ...")
        if not direct and method in ("adaptive", "all_causal"):
            spent = collect(diagnostics, verifier, campaign, method, max_diagnostics, event_budget)
        else:
            spent = sum((d.summary or {}).get("observed_events", 0) for d in diagnostics)
        groups, pairs = partition(diagnostics, method)
        assigned = {d.id for d in diagnostics}
        for eid, member in by_event.items():
            if eid not in assigned and not infrastructure(member["row"]):
                groups.append({"entries": [Diagnostic.from_record(member["row"], member["trace"], member["replay"]["status"])],
                               "status": "unresolved_group", "decisions": {}, "pair_evidence_count": 0})
        raw_hashes = {r["event_id"]: r["raw_sha256"] for r in receipts if r["status"] == "accepted"}
        for eid, member in by_event.items():
            member["raw_sha256"] = raw_hashes[eid]
        findings = []
        suppressed = []
        published_n = 0
        groups.sort(key=lambda g: g["entries"][0].id)
        _log(f"assessing CVSS/CWE & writing {len(groups)} finding(s) ...")
        for number, group in enumerate(groups, 1):
            entries = group["entries"]
            event_ids = [d.id for d in entries]
            rep = min(entries, key=lambda d: (d.id not in reviews, d.status != "stable", d.id))
            members = [by_event[eid] for eid in event_ids]
            for item in entries:
                by_event[item.id]["causal_diagnostic"] = {
                    "status": item.causal_state, "summary": item.summary, "receipt": item.receipt}
            member = by_event[rep.id]
            row, trace, replay, reach = (member[k] for k in ("row", "trace", "replay", "reachability"))
            target = campaign.targets[row["target_id"]]
            review = reviews.get(rep.id)
            cve_status, cves = correlation(target, campaign.manifest, db, review, member["classification"]["cwe"])
            for item in entries:
                if item.id in reviews:
                    item_review = reviews[item.id]
                    if item_review is not review:
                        correlation(target, campaign.manifest, db, item_review)
                    by_event[item.id]["review"] = item_review
            status = {
                "stable": "stable_observation", "intermittent": "intermittent_observation",
                "inconclusive": "inconclusive_observation", "unreproduced": "unreproduced_observation",
            }.get(replay["status"], "unverified_observation")
            security = "unverified"
            if review:
                status = "confirmed_defect"
                if review["vulnerability_basis"]:
                    security = "reviewer_confirmed_vulnerability"
            repro_status = replay["status"]
            publishable = repro_status == "stable"
            if not publishable and not review:
                _match_n = replay.get("matches", 0)
                _comp_n = replay.get("comparable", 0)
                _suppress_reason = {
                    "intermittent": (
                        f"flaky under deterministic replay ({_match_n}/{_comp_n}); "
                        "not a stable 3/3 reproducer"
                    ),
                    "unreproduced": (
                        f"not reproduced under deterministic replay ({_match_n}/{_comp_n}); "
                        "raw/minimized candidate did not re-trigger"
                    ),
                    "inconclusive": (
                        "inconclusive under deterministic replay "
                        "(no pinned minimal input or replay error)"
                    ),
                }.get(repro_status, f"not a stable reproducer (status={repro_status})")
                suppressed.append({
                    "event_ids": event_ids,
                    "event_status": {eid: by_event[eid]["replay"]["status"] for eid in event_ids},
                    "reproduction": replay,
                    "target_id": row["target_id"],
                    "oracle_triggered": row["oracle"],
                    "cwe": member["classification"].get("cwe"),
                    "cwe_candidates": member["classification"].get("cwe_candidates") or [],
                    "reproduction_status": repro_status,
                    "root_cause_status": group["status"],
                    "reason": _suppress_reason,
                })
                continue
            published_n += 1
            group_status = group["status"]
            fid = f"FF-{published_n:03d}"
            digest = row["input"]["sha256"]
            binary_identity = "manifest_matched" if target.get("binary_sha256") else "producer_reported"
            limitations = ["Producer summaries and reviewer statements have local provenance.",
                           "Stable receipt matching does not establish a security vulnerability."]
            if direct:
                binary_identity = "producer_reported" if row["binary_sha256"] else "unavailable"
                if rep.id in live_verified_eids:
                    limitations = [*row["team_source"]["limitations"]]
                else:
                    limitations = ["Comparable replay evidence is unavailable for this team observation.",
                                   *row["team_source"]["limitations"]]
            rep_staged = staged_artifacts.get(rep.id)
            verdict_for_rep = (rep_staged.get("trace_verdict") or rep_staged.get("preliminary_verdict")) if rep_staged else None
            slice_digest = (
                rep.causal[2]
                if rep.causal and (
                    group_status == "supported_root_cause_group"
                    or (direct and rep.causal_state == "supported" and group_status == "distinct_candidate")
                )
                else None
            )
            fact_prims = compute_factual_primitives(row, trace, replay, reach, verdict=verdict_for_rep)
            cvss_evidence, cvss_automated = assess_cvss_automated(row, trace, replay, reach, fact_prims)
            
            metadata = cvss_automated.pop("_metadata", {})
            if metadata.get("overall_confidence", 0) >= 0.5 and cvss_automated["status"] == "provisional":
                cvss_doc = cvss_automated
            else:
                guest_verified = (
                    row["outcome"]["fault_origin"] == "guest"
                    or (replay.get("status") in ("stable", "intermittent") and replay.get("matches", 0) > 0)
                ) and replay.get("status") not in ("inconclusive", "unreproduced")
                cvss_doc = severity(trace if guest_verified else None, reach)
            if isinstance(cvss_doc, dict) and cvss_doc.get("severity") is None:
                _sc = cvss_doc.get("score")
                cvss_doc["severity"] = (
                    None if not isinstance(_sc, (int, float))
                    else "NONE" if _sc == 0.0
                    else "LOW" if _sc < 4.0
                    else "MEDIUM" if _sc < 7.0
                    else "HIGH" if _sc < 9.0
                    else "CRITICAL"
                )

            finding = {
                "schema_version": "1.0", "finding_id": fid, "campaign_id": row["campaign_id"],
                "target_id": row["target_id"], "firmware_sha256": row["firmware_sha256"],
                "binary_sha256": row["binary_sha256"], "event_ids": event_ids, "origin": row["origin"],
                "oracle_triggered": row["oracle"], "root_cause_slice_hash": slice_digest,
                "root_cause_status": group_status,
                "grouping_confidence": {"supported_root_cause_group": "supported",
                                        "likely_duplicate": "likely"}.get(group_status, "unknown"),
                "grouping": {"method": method, "decisions": group["decisions"],
                             "pair_evidence_count": group["pair_evidence_count"]},
                "status": status, "security_status": security,
                **member["classification"], "cve_status": cve_status, "cve_candidates": cves,
                "provisional_cvss_v31": cvss_doc,
                "factual_primitives": fact_prims, "reproduction": replay,
                "reachability_evidence": reach,
                "artifacts": {"original_blob": f"blobs/{digest}", "original_input": None, "minimal_input": None,
                              "minimal_input_bytes": None, "repro_script": None, "taint_slice": None},
                "limitations": limitations,
                "provenance": {"representative": rep.id, "manifest_sha256": campaign.manifest_hash,
                               "reachability_sha256": campaign.graph_hash, "input_sha256": digest,
                               "binary_identity": binary_identity,
                               "raw_events": {eid: raw_hashes[eid] for eid in event_ids},
                               "review": review, "intelligence": dataset},
                "disclosure": "confidential",
            }
            write_finding(work, finding, members, staged=rep_staged, target=target)
            findings.append(finding)
        dump(work / "infrastructure.json", [entry for entry in by_event.values() if infrastructure(entry["row"])])
        dump(work / "unreproduced_observations.json", {
            "schema_version": "1.0",
            "count": len(suppressed),
            "note": ("Observations that did not reproduce deterministically. They are "
                     "NOT published as findings (no pinned minimal input / repro / taint "
                     "slice). See reproduction_status_counts in report/triage_metrics.json."),
            "observations": suppressed,
        })
        counts = Counter(r["status"] for r in receipts)
        metrics = {
            "schema_version": "1.0", "inputs": len(receipts), "accepted": counts["accepted"],
            "rejected": counts["rejected"], "duplicate_events": counts["duplicate"],
            "duplicate_inputs": sum(bool(r.get("duplicate_input")) for r in receipts),
            "infrastructure": infra, "findings": len(findings),
            "grouping_method": method, "replay_requests": verifier.basic_calls + live_calls,
            "diagnostic_requests": verifier.diagnostic_calls + live_diag_calls, "diagnostic_events": spent,
            "pair_comparisons": pairs, "pair_budget_exhausted": pairs >= PAIR_LIMIT,
            "reproduction_status_counts": dict(Counter(m["replay"]["status"] for m in by_event.values())),
            "group_status_counts": dict(Counter(f["root_cause_status"] for f in findings)),
        }
        summary = {"schema_version": "1.0", "campaign_id": rows[0]["campaign_id"] if rows else None,
                   "findings": len(findings), "ingestion": dict(counts), "infrastructure": infra,
                   "origins": dict(Counter(row["origin"] for row in rows)),
                   "reviewer_confirmed_vulnerabilities": sum(f["security_status"] == "reviewer_confirmed_vulnerability"
                                                            for f in findings),
                   "intelligence": dataset, "target_metrics": TARGET_METRICS_PATH}
        if direct:
            summary["input_format"] = "team"
        _log(f"writing {len(findings)} finding(s) & SARIF ...")
        write_campaign(work, findings, metrics, summary, rows)
        work.rename(out)
        _log(f"done. {len(findings)} finding(s) -> {out}")
        return summary
