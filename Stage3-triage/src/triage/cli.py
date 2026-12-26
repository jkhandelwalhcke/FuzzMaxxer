import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from .contract import ROOT,dump,EVENT
from .contract_bundle import check_contracts
from .direct_replay import Stage2Runner, LiveReplayVerifier
from .reporting import FINDING,REVIEW
from .contract import array
from .intelligence import build,sources
from .adapters import afl, custom_engine, team_afl
from .pipeline import run
from .providers import REPLAY_RECORD, RecordedExecutionProvider
from .storage import parse, sha
from .taint_slicer import slice_from_files
from .team_contract import ARCHIVE_SCHEMAS, wire_schema
from .team_grouping import METHODS
from .team_pipeline import analyze as analyze_team
from .team_reporting import verify_bundle

def main():
    p = argparse.ArgumentParser(prog="triage", epilog="Run regressions with ./run.sh test [STAGE1_DIR STAGE2_CAMPAIGN_DIR].")
    sub = p.add_subparsers(dest="cmd",required=True)
    analyze = sub.add_parser("analyze")
    analyze.add_argument("events",type=Path)
    analyze.add_argument("artifacts",type=Path)
    analyze.add_argument("output",type=Path)
    analyze.add_argument("--db",type=Path)
    analyze.add_argument("--fast-only",action="store_true")
    analyze.add_argument("--reviews",type=Path)
    analyze.add_argument("--receipts", type=Path, help="recorded observations from an external replay ledger")
    team = sub.add_parser("team")
    team.add_argument("input",type=Path)
    team.add_argument("output",type=Path)
    team.add_argument("--recon",type=Path,help="read team observations with Stage 1 files in this directory")
    team.add_argument("--replay-requests",type=Path,help="optional team request records")
    team.add_argument("--replay-responses",type=Path,help="optional team response records")
    team.add_argument("--db",type=Path)
    team.add_argument("--reviews",type=Path)
    team.add_argument("--method",choices=METHODS,default="adaptive")
    team.add_argument("--max-diagnostics",type=int,default=64)
    team.add_argument("--diagnostic-events",type=int,default=8_000_000)
    team.add_argument("--live-replay",action="store_true",help="run live Stage 2 --mode single-shot 3x replay and minimization")
    team.add_argument("--engine-bin",type=Path,help="path to firmfuzz-engine binary (implies --live-replay)")
    team.add_argument("--engine",action="append",metavar="TOKEN=PATH",default=None,
                      help="per-arch engine mapping (repeatable), e.g. --engine mips=/path/engine-mips; "
                           "each finding is replayed with the engine for its arch token")
    team.add_argument("--timeout-ms",type=int,default=5000,help="per-run Stage 2 single-shot timeout in ms")
    team.add_argument("--jobs",type=int,default=1,help="maximum concurrent live-replay findings (default: 1)")
    team.add_argument("--no-minimize",action="store_true",help="skip ddmin and byte-zeroing during live replay")
    team.add_argument("--max-min-trials",type=int,default=128,help="maximum minimization trials per observation")
    team.add_argument("--uvf-overlay",type=Path,help="optional UVF overlay directory passed to firmfuzz-engine")
    verify_replay = sub.add_parser("verify-replay", help="run live Stage 2 3x cold-boot replay and minimization on one input")
    verify_replay.add_argument("--manifest",type=Path,required=True)
    verify_replay.add_argument("--target-id",required=True)
    verify_replay.add_argument("--input",type=Path,required=True)
    verify_replay.add_argument("--engine-bin",type=Path)
    verify_replay.add_argument("--timeout-ms",type=int,default=5000)
    verify_replay.add_argument("--no-minimize",action="store_true")
    verify_replay.add_argument("--max-min-trials",type=int,default=128)
    verify_replay.add_argument("--uvf-overlay",type=Path)
    verify_replay.add_argument("--out-dir",type=Path)
    trace_slice = sub.add_parser("trace-slice", help="run Stage 2 --mode trace-out and Capstone backward taint slicing")
    trace_slice.add_argument("--manifest",type=Path,required=True)
    trace_slice.add_argument("--target-id",required=True)
    trace_slice.add_argument("--input",type=Path,required=True)
    trace_slice.add_argument("--engine-bin",type=Path)
    trace_slice.add_argument("--timeout-ms",type=int,default=5000)
    trace_slice.add_argument("--uvf-overlay",type=Path)
    trace_slice.add_argument("--out-dir",type=Path)
    trace_slice.add_argument("--oracle")
    trace_slice.add_argument("--fault-module")
    trace_slice.add_argument("--fault-rva")
    trace_slice.add_argument("--fault-addr")
    check_output = sub.add_parser("check-output")
    check_output.add_argument("output",type=Path)
    check_output.add_argument("--strict",action="store_true",help="enforce release-gate checks for 3/3 stable replay, pinned env, crash_input.bin, repro.sh, and taint_slice.json")
    contracts = sub.add_parser("check-contracts", help="compare supplied archive schemas with the supported contract")
    contracts.add_argument("archive",type=Path)
    db = sub.add_parser("build-db")
    db.add_argument("output",type=Path)
    db.add_argument("sources",type=Path,nargs="*")
    db.add_argument("--manifest",type=Path)
    adapter = sub.add_parser("afl")
    adapter.add_argument("instance",type=Path)
    adapt = sub.add_parser("adapt")
    adapt.add_argument("format",choices=("afl","custom"))
    adapt.add_argument("source",type=Path)
    adapt.add_argument("artifact_root",type=Path)
    schemas = sub.add_parser("schemas")
    schemas.add_argument("--archive-dir",type=Path)
    args = p.parse_args()
    if args.cmd=="analyze":
        provider = RecordedExecutionProvider(args.receipts) if args.receipts else None
        result = run(args.events,args.artifacts,args.output,provider,args.db,not args.fast_only,args.reviews)
    elif args.cmd=="team":
        if bool(args.replay_requests) != bool(args.replay_responses):
            p.error("provide both --replay-requests and --replay-responses")
        replay_paths = (args.replay_requests, args.replay_responses) if args.replay_requests else None
        engine_map = None
        if args.engine:
            engine_map = {}
            for spec in args.engine:
                token, sep, path = spec.partition("=")
                token = token.strip()
                if not sep or not token or not path.strip():
                    p.error(f"--engine expects TOKEN=PATH, got {spec!r}")
                if token in engine_map:
                    p.error(f"--engine token {token!r} given more than once")
                engine_map[token] = Path(path.strip())
        result = analyze_team(args.input,args.output,method=args.method,db_path=args.db,review_path=args.reviews,
                              max_diagnostics=args.max_diagnostics,event_budget=args.diagnostic_events,
                              recon=args.recon,replay_paths=replay_paths,live_replay=args.live_replay,
                              engine_bin=args.engine_bin,timeout_ms=args.timeout_ms,
                              minimize=not args.no_minimize,max_min_trials=args.max_min_trials,
                              uvf_overlay=args.uvf_overlay,engine_map=engine_map,jobs=args.jobs)
    elif args.cmd=="verify-replay":
        raw_bytes = args.input.read_bytes()
        runner = Stage2Runner(args.manifest, args.engine_bin, timeout_ms=args.timeout_ms, uvf_overlay=args.uvf_overlay)
        verifier = LiveReplayVerifier(runner, minimize=not args.no_minimize, max_min_trials=args.max_min_trials)
        cpu = runner.cpu_for_target(args.target_id)
        team_source = {"qemu_cpu": cpu} if cpu else {}
        row = {"event_id": "verify_replay", "target_id": args.target_id, "origin": "recorded",
               "campaign_id": None, "firmware_sha256": None, "binary_sha256": None, "environment": None, "team_source": team_source}
        outcome = verifier.verify_observation(row, raw_bytes)
        repro = outcome["reproduction"]
        reduction = repro["reduction"]
        published_minimum = reduction if outcome["minimal_bytes"] is not None else None
        verdict = outcome["preliminary_verdict"] or {}
        result = {
            "status": repro["status"],
            "matches": repro["matches"],
            "comparable": repro["comparable"],
            "repro_determinism": f"{repro['matches']}/3" if repro["comparable"] == 3 else None,
            "oracle": verdict.get("oracle"),
            "fault_module": verdict.get("fault_module"),
            "fault_rva": verdict.get("fault_rva"),
            "original_size": len(raw_bytes),
            "original_sha256": sha(raw_bytes),
            "minimal_size": published_minimum["size"] if published_minimum is not None else None,
            "minimal_sha256": published_minimum["sha256"] if published_minimum is not None else None,
            "reduction_complete": reduction["complete"] if reduction is not None else None,
            "trials_used": len(reduction["trials"]) if reduction is not None else 0,
        }
        if args.out_dir is not None:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            dump(args.out_dir / "reproduction.json", repro)
            if outcome["minimal_bytes"] is not None:
                min_path = args.out_dir / "crash_input.bin"
                min_path.write_bytes(outcome["minimal_bytes"])
                result["crash_input_path"] = str(min_path)
            if outcome["repro_script"]:
                sh_path = args.out_dir / "repro.sh"
                sh_path.write_text(outcome["repro_script"], encoding="utf-8")
                sh_path.chmod(0o755)
                result["repro_script_path"] = str(sh_path)
    elif args.cmd=="trace-slice":
        raw_bytes = args.input.read_bytes()
        manifest_doc = parse(args.manifest.read_bytes())
        target_doc = next((t for t in manifest_doc.get("targets", ()) if t.get("id") == args.target_id), None)
        uvf_root = Path(manifest_doc["uvf_root"]) if manifest_doc.get("uvf_root") else None
        runner = Stage2Runner(args.manifest, args.engine_bin, timeout_ms=args.timeout_ms, uvf_overlay=args.uvf_overlay)
        _, work_dir = runner.engine_for(args.target_id)
        with tempfile.TemporaryDirectory(prefix="stage3_traceslice_") as td:
            out_base = args.out_dir if args.out_dir is not None else Path(td)
            out_base.mkdir(parents=True, exist_ok=True)
            trace_file = out_base / "trace.bin"
            maps_file = out_base / "maps.json"
            trace_res = runner.run_trace_out(args.target_id, raw_bytes, trace_file, maps_file)
            if not trace_file.is_file() or not maps_file.is_file():
                raise ValueError(f"trace-out did not produce trace/maps: {trace_res.reason}")
            verdict = trace_res.verdict or {}
            slice_doc = slice_from_files(
                trace_file, maps_file, target=target_doc, verdict=verdict,
                fault_module=args.fault_module, fault_rva=args.fault_rva,
                fault_addr=args.fault_addr, oracle=args.oracle,
                uvf_root=uvf_root, base_dir=work_dir, target_id=args.target_id,
            )
            result = {
                "oracle": slice_doc["oracle"],
                "fault_module": slice_doc["anchor"]["module"],
                "fault_rva": slice_doc["anchor"]["fault_rva"],
                "root_cause_slice_hash": slice_doc["root_cause_slice_hash"],
                "slice_length": len(slice_doc["normalized_slice"]),
                "trace_event_count": slice_doc["trace_event_count"],
                "window_truncated": slice_doc["window_truncated"],
            }
            if args.out_dir is not None:
                slice_path = args.out_dir / "taint_slice.json"
                dump(slice_path, slice_doc)
                result["taint_slice_path"] = str(slice_path)
    elif args.cmd=="check-output":
        result = verify_bundle(args.output, strict=args.strict)
    elif args.cmd=="check-contracts":
        result = check_contracts(args.archive)
    elif args.cmd=="build-db":
        def files():
            for path in args.sources:
                if path.is_dir():
                    yield from path.rglob("CVE-*.json")
                else:
                    yield path
        if bool(args.manifest)==bool(args.sources):
            p.error("provide either sources or --manifest")
        if args.manifest:
            metadata = json.loads(args.manifest.read_bytes())
            build(args.output,sources(args.manifest),metadata.get("profile","manifest"),metadata["snapshot_date"])
        else:
            build(args.output,files(),"local-import")
        result = {"database":str(args.output)}
    elif args.cmd in ("afl","adapt"):
        if args.cmd == "afl":
            observations = afl(args.instance)
        else:
            adapter = team_afl if args.format == "afl" else custom_engine
            observations = adapter(args.source,args.artifact_root)
        missing = False
        for item in observations:
            if item["status"]=="ready":
                print(json.dumps(item["event"]))
            else:
                print(json.dumps(item),file=sys.stderr)
                missing = True
        return int(missing)
    elif args.archive_dir is not None:
        args.archive_dir.mkdir(parents=True, exist_ok=True)
        for name in ARCHIVE_SCHEMAS:
            dump(args.archive_dir/f"{name}-1.0.json",wire_schema(name))
        result = {"version":"1.0", "schemas":len(ARCHIVE_SCHEMAS)}
    else:
        for name,schema in (("event",EVENT),("finding",FINDING),("review",array(REVIEW)),("replay",REPLAY_RECORD)):
            def refs(node):
                if node is EVENT:
                    return {"$ref":"#/$defs/event"}
                if isinstance(node,dict):
                    return {k:refs(v) for k,v in node.items()}
                if isinstance(node,list):
                    return [refs(v) for v in node]
                return node
            body = {**refs(schema),"$defs":{"event":EVENT}} if name in ("finding","replay") else schema
            dump(ROOT/f"schemas/{name}-1.0.json",{"$schema":"https://json-schema.org/draft/2020-12/schema",**body})
        for name in ARCHIVE_SCHEMAS:
            dump(ROOT/f"schemas/{name}-1.0.json",wire_schema(name))
        result = {"version":"1.0"}
    print(json.dumps(result,sort_keys=True))
    return int(result.get("ingestion",{}).get("rejected",0)>0)


if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError,sqlite3.Error,KeyError) as exc:
        print(json.dumps({"error":str(exc)}),file=sys.stderr)
        sys.exit(2)
