#!/usr/bin/env python3
"""
Firmware fuzzing pipeline orchestrator.

Coordinates all three offline boxes deterministically:
  Recon  -> output/<fw>/manifest.json + recon/{dicts,seeds}
  Fuzzer -> per-target LibAFL-QEMU fuzzing -> campaign/findings_raw/
  Triage -> 3x pinned replay + minimize + CWE/CVSS + reachability
                    -> output/<fw>/triage/{findings,report}
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
_LOG_LOCK = threading.Lock()
_ACTIVE_STATE: Any | None = None


class OrchestratorError(RuntimeError):
    """Fatal pipeline error with a concise user-facing message."""


class PipelineAborted(RuntimeError):
    """Raised internally when the user or a signal aborts the running pipeline."""


def _log(level: str | None, color: str, msg: str) -> None:
    tag = f"[orchestrator][{level}]" if level else "[orchestrator]"
    plain_line = f"{tag} {msg}"
    state = _ACTIVE_STATE
    if state is not None:
        state.append_log("orchestrator", plain_line, write_file=True)
        return
    prefix = f"\033[{color}m{tag}\033[0m" if sys.stderr.isatty() else tag
    with _LOG_LOCK:
        print(f"{prefix} {msg}", file=sys.stderr, flush=True)


def log(msg: str) -> None:
    _log(None, "1;36", msg)


def warn(msg: str) -> None:
    _log("warn", "1;33", msg)


def error(msg: str) -> None:
    _log("error", "1;31", msg)


def _tail_lines(path: Path, n: int = 30) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-n:])


def ensure_deterministic_env() -> None:
    """Pin deterministic offline settings for child subprocesses."""
    os.environ["LC_ALL"] = "C"
    os.environ["TZ"] = "UTC"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["PYTHONHASHSEED"] = "0"
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1700000000")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run.sh",
        description="Run the offline Recon -> Fuzzer -> Triage firmware fuzzing & triage pipeline.",
    )
    parser.add_argument(
        "firmware",
        help="Firmware image file or already-extracted rootfs directory",
    )
    parser.add_argument(
        "--fuzz-budget",
        type=int,
        default=300,
        help="Seconds of fuzzing per target (default: 300)",
    )
    parser.add_argument(
        "--max-targets",
        type=int,
        default=10,
        help="Cap on how many targets are fuzzed during auto-pick (default: 10)",
    )
    parser.add_argument(
        "--targets",
        type=str,
        default=None,
        help="Comma-separated target IDs to fuzz, overriding auto-pick (e.g. id1,id2)",
    )
    parser.add_argument(
        "--engine-timeout-ms",
        type=int,
        default=6000,
        help="Fuzzer per-exec timeout in ms (default: 6000)",
    )
    parser.add_argument(
        "--triage-timeout-ms",
        type=int,
        default=6000,
        help="Triage replay per-run timeout in ms (default: 6000)",
    )
    parser.add_argument(
        "--dedup",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Collapse raw crashes by faulting-instruction signature before triage (default: enabled)",
    )
    parser.add_argument(
        "--max-findings-per-target",
        type=int,
        default=0,
        help="Cap representatives per target, 0=unlimited (default: 0)",
    )
    parser.add_argument(
        "--corpus-recycle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Carry each target's Fuzzer queue/ corpus and Triage minimized crash "
             "reproducers forward as starting seeds for subsequent runs on the same "
             "firmware (persisted under output/<fw>/corpus/<tid>/) (default: enabled)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Also run Triage `check-output --strict`",
    )
    parser.add_argument(
        "--engine-bin",
        type=Path,
        default=None,
        help="Explicit path to a prebuilt firmfuzz-engine binary",
    )
    parser.add_argument(
        "--engine-arch",
        type=str,
        default=None,
        metavar="TOKEN[,TOKEN...]",
        help="Only build/refresh the engine(s) for these arch token(s) "
             "(comma-separated; one of: " + ", ".join(ENGINE_TOKENS) + "). "
             "By default every missing/stale arch is built. Use this to avoid "
             "building arches you don't need, e.g. --engine-arch mipsel for a "
             "little-endian MIPS firmware. Ignored when --engine-bin is given.",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=None,
        help="Fuzzer targets in parallel (default: 75%% of available CPUs, rounded down)",
    )
    parser.add_argument(
        "--triage-jobs",
        type=int,
        default=None,
        help="Findings to triage in parallel (default: 75%% of available CPUs, capped at 2)",
    )
    parser.add_argument(
        "--cve-db",
        type=str,
        default=None,
        help="Path to an offline CVE/CWE snapshot (built with 'triage build-db') "
             "for the per-finding prior-art check. When given, triage correlates "
             "each finding's component/version against it and records cve_status/"
             "cve_candidates; known-patched bugs can then be filtered. Omit to skip "
             "prior-art correlation (cve_status stays 'database_unavailable').",
    )
    parser.add_argument(
        "--stall-timeout-secs",
        type=int,
        default=0,
        help="Auto-stop a target early if no new edges/findings appear for N seconds "
             "(0=disable; default: 0, i.e. every target fuzzes its full budget). "
             "Set a positive value to re-enable early stop-on-stall.",
    )
    parser.add_argument(
        "--pause-on-exit",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Keep the interactive TUI open after completion until 'q' is pressed "
             "(default: on; use --no-pause-on-exit to exit automatically, e.g. in scripts)",
    )

    args = parser.parse_args(argv)

    if args.fuzz_budget < 1:
        parser.error("--fuzz-budget must be >= 1")
    if args.max_targets < 1:
        parser.error("--max-targets must be >= 1")
    if args.engine_timeout_ms < 1:
        parser.error("--engine-timeout-ms must be >= 1")
    if args.triage_timeout_ms < 1:
        parser.error("--triage-timeout-ms must be >= 1")
    if args.max_findings_per_target < 0:
        parser.error("--max-findings-per-target must be >= 0")
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be >= 1")
    if args.triage_jobs is not None and args.triage_jobs < 1:
        parser.error("--triage-jobs must be >= 1")
    if args.stall_timeout_secs < 0:
        parser.error("--stall-timeout-secs must be >= 0")

    if args.targets is not None:
        parsed = list(dict.fromkeys(t.strip() for t in args.targets.split(",") if t.strip()))
        if not parsed:
            parser.error("--targets must contain at least one target ID")
        args.targets_list = parsed
    else:
        args.targets_list = None

    cpus = available_cpus() if args.jobs is None or args.triage_jobs is None else 1
    if args.jobs is None:
        args.jobs = max(1, (cpus * 3) // 4)
    if args.triage_jobs is None:
        args.triage_jobs = min(2, max(1, (cpus * 3) // 4))
    return args


def available_cpus() -> int:
    """Count CPUs available to this process, respecting affinity and CPU quotas."""
    try:
        count = int(subprocess.run(
            ["nproc"], capture_output=True, text=True, timeout=2, check=True,
        ).stdout.strip())
        if count > 0:
            return count
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _latest_stage2_source() -> tuple[int, Path | None]:
    """Return `(newest_mtime_ns, path)` across Stage2-engine sources and manifests."""
    stage2_dir = ROOT / "Stage2-engine"
    candidates = [
        stage2_dir / "Cargo.toml",
        stage2_dir / "Cargo.lock",
        stage2_dir / "build.rs",
    ]
    src_dir = stage2_dir / "src"
    if src_dir.is_dir():
        candidates.extend(p for p in src_dir.rglob("*") if p.is_file())

    newest_mtime = 0
    newest_path: Path | None = None
    for p in candidates:
        try:
            mtime = p.stat().st_mtime_ns
        except OSError:
            continue
        if mtime > newest_mtime:
            newest_mtime = mtime
            newest_path = p
    return newest_mtime, newest_path


def _engine_rebuild_command(engine: Path | None) -> str:
    """Format an immediate cargo rebuild command matching the given engine location."""
    manifest = shlex.quote(str(ROOT / "Stage2-engine" / "Cargo.toml"))
    default_target = ROOT / "Stage2-engine" / "target"
    target_dir: Path | None = None
    if engine is not None and engine.name == "firmfuzz-engine" and engine.parent.name == "release":
        candidate_target = engine.parent.parent
        if candidate_target != default_target:
            target_dir = candidate_target
    elif (Path.home() / "firmfuzz-target").is_dir():
        target_dir = Path.home() / "firmfuzz-target"

    prefix = f"CARGO_TARGET_DIR={shlex.quote(str(target_dir))} " if target_dir is not None else ""
    return (
        f'{prefix}CFLAGS="-Wno-error" RUSTFLAGS="-C link-arg=-latomic" '
        f"cargo build --release --manifest-path {manifest}"
    )


def arch_token(arch: str, endianness: str) -> str | None:
    """Canonical engine arch token for a target's (manifest arch, endianness), or
    None if the combination has no fuzzable engine (multi-arch plan §3.1).

    SINGLE SOURCE OF TRUTH for Python-side routing. MUST stay byte-for-byte in
    lockstep with the Rust authority Stage2-engine/src/syscalls/syscall_nr.rs
    (`arch_token` / `Arch::from_manifest`); the mapping arms below mirror it 1:1.
    """
    a = (arch or "").strip().lower()
    e = (endianness or "").strip().lower()
    if a == "armeb" or (a == "arm" and e == "big"):
        return "armeb"
    if a == "arm":
        return "arm"
    if a == "mips" and e == "big":
        return "mips"
    if (a == "mips" and e == "little") or a == "mipsel":
        return "mipsel"
    if a in ("i386", "x86"):
        return "i386"
    if a in ("x86_64", "amd64"):
        return "x86_64"
    if a in ("powerpc", "ppc"):
        return "ppc"
    if a in ("aarch64", "arm64"):
        return "aarch64"
    return None


ENGINE_TOKENS: tuple[str, ...] = ("arm", "armeb", "mips", "mipsel", "i386", "ppc", "x86_64", "aarch64")


def _probe_engine_arch(binary: Path) -> str | None:
    """Return the arch token a firmfuzz-engine binary was compiled for (via --print-arch)."""
    try:
        out = subprocess.run(
            [str(binary), "--print-arch"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    tok = (out.stdout or "").strip()
    return tok if tok in ENGINE_TOKENS else None


def target_engine_token(target: dict) -> str | None:
    """Engine token for a manifest target dict (arch+endianness), or None if unsupported."""
    return arch_token(target.get("arch") or "", target.get("endianness") or "")


def find_prebuilt_engines(explicit: Path | None, out_dir: Path) -> dict[str, Path]:
    """Discover prebuilt per-arch firmfuzz-engine binaries, keyed by arch token.

    An explicit --engine-bin is probed for its own token (single-entry map). Otherwise
    standard locations are scanned: per-token `firmfuzz-engine-<tok>` names and per-token
    build dirs first, then legacy single `firmfuzz-engine` binaries probed via
    --print-arch. First hit per token wins. Staleness is NOT filtered here so the caller
    can emit the helpful rebuild message via _ensure_fresh_prebuilt_engine.
    """
    if explicit is not None:
        resolved = Path(os.path.abspath(explicit))
        if not _is_executable_file(resolved):
            raise OrchestratorError(f"--engine-bin is not an executable file: {explicit}")
        tok = _probe_engine_arch(resolved)
        if tok is None:
            raise OrchestratorError(
                f"--engine-bin {resolved} did not report a known arch via --print-arch "
                f"(expected one of: {', '.join(ENGINE_TOKENS)})"
            )
        return {tok: resolved}

    engines: dict[str, Path] = {}

    def _consider(path: Path, token: str | None) -> None:
        if token is None or token in engines:
            return
        if _is_executable_file(path):
            engines[token] = path

    search_dirs = [
        Path.home() / "firmfuzz-engines",
        ROOT / "engine-target",
        Path("/opt/firmfuzz/bin"),
    ]
    for d in search_dirs:
        for tok in ENGINE_TOKENS:
            _consider(d / f"firmfuzz-engine-{tok}", tok)
            _consider(d / tok / "release" / "firmfuzz-engine", tok)

    legacy: list[Path] = []
    if cargo_target := os.environ.get("CARGO_TARGET_DIR"):
        legacy.append(Path(cargo_target) / "release" / "firmfuzz-engine")
    legacy.extend([
        ROOT / "engine-target" / "release" / "firmfuzz-engine",
        Path.home() / "firmfuzz-target" / "release" / "firmfuzz-engine",
        ROOT / "Stage2-engine" / "target" / "release" / "firmfuzz-engine",
        Path("/opt/firmfuzz/bin/firmfuzz-engine"),
    ])
    for path in legacy:
        if _is_executable_file(path):
            _consider(path, _probe_engine_arch(path))

    return engines


def _format_stale_engine_message(engine: Path, newest_src: Path) -> str:
    """Build a clear error message highlighting the immediate rebuild command."""
    try:
        rel_src = newest_src.relative_to(ROOT)
    except ValueError:
        rel_src = newest_src
    cmd = _engine_rebuild_command(engine)
    hl_cmd = f"\033[1;93m{cmd}\033[0m" if sys.stderr.isatty() else cmd
    return (
        f"prebuilt Fuzzer engine ({engine}) is older than {rel_src}; "
        "stopping so a stale engine is not used.\n\n"
        "  >>> IMMEDIATE REBUILD COMMAND <<<\n"
        f"  {hl_cmd}\n"
        "  >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>"
    )


def _ensure_fresh_prebuilt_engine(prebuilt_engine: Path) -> None:
    """Raise OrchestratorError if a prebuilt engine is older than Stage2-engine sources."""
    src_mtime, newest_src = _latest_stage2_source()
    try:
        bin_mtime = prebuilt_engine.stat().st_mtime_ns
    except OSError:
        bin_mtime = 0
    if newest_src is not None and bin_mtime < src_mtime:
        raise OrchestratorError(_format_stale_engine_message(prebuilt_engine, newest_src))


def _engine_is_stale(engine: Path | None) -> bool:
    """True if `engine` is missing or older than the newest Stage2-engine source."""
    if engine is None:
        return True
    src_mtime, newest_src = _latest_stage2_source()
    if newest_src is None:
        return False
    try:
        return engine.stat().st_mtime_ns < src_mtime
    except OSError:
        return True


def _build_engines_via_script(tokens: list[str], logs_dir: Path, *, state: Any | None = None) -> None:
    """Build the given arch-token engines via scripts/build-engines.sh (one source of truth).

    Partial failures (one arch's toolchain hiccup) are NOT fatal here: the script
    continues past them, and the caller re-discovers whatever was produced. Only a
    truly empty result surfaces as an error (see resolve_or_build_engines), so a
    collaborator who can build at least their firmware's arch is never blocked by an
    unrelated arch failing.
    """
    script = ROOT / "scripts" / "build-engines.sh"
    if not script.is_file():
        raise OrchestratorError(f"engine build script not found: {script}")
    build_log = logs_dir / "engine_build.log"
    rc, _ = _run_subprocess_logged(
        ["bash", str(script), *tokens],
        build_log,
        env=os.environ.copy(),
        state=state,
        log_source="engine_build",
    )
    if state is not None and state.is_aborted():
        raise PipelineAborted("engine build aborted")
    if rc != 0:
        tail = _tail_lines(build_log)
        warn(
            f"engine build script reported failures for one or more arches "
            f"(see {build_log}); continuing with whatever built successfully."
            + (f"\n{tail}" if tail else "")
        )


def ensure_engines_fresh(engine_map: dict[str, Path], tokens: set[str]) -> None:
    """Freshness-check only the engines actually needed (the selected targets' arches).

    A stale engine for an arch absent from this firmware is irrelevant and must not
    block the run; a stale engine we are about to USE is a loud error (rebuild).
    """
    for tok in sorted(tokens):
        eng = engine_map.get(tok)
        if eng is not None:
            _ensure_fresh_prebuilt_engine(eng)


def preflight_checks(fw_input: Path, engine_bin_arg: Path | None, out_dir: Path) -> dict[str, Path]:
    """Validate runtime, Recon, Fuzzer engine/cargo, and Triage dependencies before starting Recon."""
    missing: list[str] = []

    if sys.version_info < (3, 11):
        missing.append(
            f"python3 >= 3.11 is required (found {sys.version_info.major}.{sys.version_info.minor})"
        )

    for pkg in ("capstone", "jsonschema", "rich"):
        if importlib.util.find_spec(pkg) is None:
            missing.append(f"Python package '{pkg}' is missing (install via `pip install -r requirements.txt`)")


    for tool in ("readelf", "strings"):
        if shutil.which(tool) is None:
            missing.append(f"required binutils tool '{tool}' not found on PATH")

    if fw_input.is_file() and shutil.which("unblob") is None and shutil.which("binwalk") is None:
        missing.append("neither 'unblob' nor 'binwalk' found on PATH (required for firmware image extraction)")

    if not (ROOT / "Stage3-triage" / "src" / "triage" / "cli.py").is_file():
        missing.append(f"Triage CLI not found at {ROOT / 'Stage3-triage' / 'src' / 'triage' / 'cli.py'}")

    prebuilt_engines = find_prebuilt_engines(engine_bin_arg, out_dir)
    if not prebuilt_engines:
        if shutil.which("cargo") is None:
            missing.append("no prebuilt firmfuzz-engine found and 'cargo' is not on PATH")
        if not (ROOT / "Stage2-engine" / "Cargo.toml").is_file():
            missing.append(f"Fuzzer Cargo.toml not found at {ROOT / 'Stage2-engine' / 'Cargo.toml'}")

    if missing:
        raise OrchestratorError("preflight dependency check failed:\n  - " + "\n  - ".join(missing))

    return prebuilt_engines


def _run_subprocess_logged(
    cmd: list[str],
    log_path: Path,
    *,
    env: dict[str, str] | None = None,
    state: Any | None = None,
    log_source: str = "orchestrator",
    tee_to_orchestrator: bool = False,
    measure_rss: bool = False,
    target_id: str | None = None,
) -> tuple[int, int]:
    """Run a child process with stdin=/dev/null, streaming output to log_path and TUI."""
    with open(log_path, "w", encoding="utf-8", errors="replace") as lf:
        proc = subprocess.Popen(
            cmd,
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        if state is not None:
            if target_id is not None and hasattr(state, "register_proc"):
                try:
                    state.register_proc(proc, target_id=target_id)
                except TypeError:
                    state.register_proc(proc)
            else:
                state.register_proc(proc)
            if state.is_aborted():
                state.terminate_active_procs()
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lf.write(line)
                lf.flush()
                if state is not None:
                    state.append_log(log_source, line, write_file=False)
                    if tee_to_orchestrator:
                        state.append_log("orchestrator", line, write_file=True)
                elif tee_to_orchestrator:
                    sys.stdout.write(line)
                    sys.stdout.flush()
            proc.stdout.close()
            if measure_rss:
                try:
                    _, status, usage = os.wait4(proc.pid, 0)
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    return proc.returncode, int(getattr(usage, "ru_maxrss", 0))
                except (ChildProcessError, AttributeError, OSError):
                    return proc.wait(), 0
            return proc.wait(), 0
        finally:
            if state is not None:
                state.unregister_proc(proc)


def resolve_or_build_engines(
    prebuilt_engines: dict[str, Path],
    out_dir: Path,
    logs_dir: Path,
    *,
    explicit: bool = False,
    limit_tokens: set[str] | None = None,
    state: Any | None = None,
) -> dict[str, Path]:
    """Return the per-arch engine map, building every missing/stale arch up front.

    This is what makes a fresh `./run.sh <firmware>` self-bootstrap on any machine:
    a clone ships no engine binaries (they are gitignored), and editing Stage2-engine
    source makes installed engines stale. So before Recon we build/refresh EVERY
    buildable arch (ENGINE_TOKENS) whose engine is missing or older than the source
    -- reusing scripts/build-engines.sh as the single build recipe. The build is
    idempotent: already-fresh engines are skipped, so this costs nothing on repeat
    runs and there is never a missing/stale-engine crash mid-pipeline regardless of
    the firmware's architecture.

    When `limit_tokens` is given (via --engine-arch), only those arch token(s) are
    ever built/refreshed; the rest are left alone (previously-built engines for other
    arches are still discovered and usable, just not compiled now). Use it to avoid
    building arches you don't need. If the firmware's arch is not in the set, Recon's
    target selection simply skips those targets.

    When `explicit` is set the user pinned a single engine via --engine-bin; we honor
    that exactly and never auto-build.
    """
    if explicit:
        for tok, eng in sorted(prebuilt_engines.items()):
            log(f"Fuzzer engine [{tok}] (pinned): {eng}")
        return dict(prebuilt_engines)

    engine_map = dict(prebuilt_engines)
    build_candidates = (
        ENGINE_TOKENS if limit_tokens is None
        else [tok for tok in ENGINE_TOKENS if tok in limit_tokens]
    )
    if limit_tokens is not None:
        log(f"engine build restricted to: {', '.join(build_candidates) or '(none)'} (--engine-arch)")
    to_build = [tok for tok in build_candidates if _engine_is_stale(engine_map.get(tok))]

    if to_build:
        missing = [t for t in to_build if t not in engine_map]
        stale = [t for t in to_build if t in engine_map]
        why = []
        if missing:
            why.append(f"missing: {', '.join(missing)}")
        if stale:
            why.append(f"stale: {', '.join(stale)}")
        warn(
            "building/refreshing Fuzzer engines (" + "; ".join(why) + "). "
            "This can take several minutes per arch on the first run or after editing "
            "Stage2-engine source; already-current engines are skipped."
        )
        if state is not None:
            state.built_engine = True
            state.start_stage("build", f"cargo build: {', '.join(to_build)}")
        _build_engines_via_script(to_build, logs_dir, state=state)
        engine_map = find_prebuilt_engines(None, out_dir)

    if not engine_map:
        raise OrchestratorError(
            "no firmfuzz-engine available and the auto-build produced none; "
            "check the engine build log and that 'cargo' + the Stage2-engine toolchain "
            "are installed (see README / docs/MULTIARCH.md)."
        )
    for tok, eng in sorted(engine_map.items()):
        log(f"Fuzzer engine [{tok}]: {eng}")
    return engine_map


def run_stage1(
    fw_input: Path,
    fw_name: str,
    out_dir: Path,
    logs_dir: Path,
    *,
    state: Any | None = None,
) -> tuple[Path, dict]:
    """Execute firmware recon and load the generated manifest.json."""
    log(f"Recon: extracting + cataloguing {fw_name}")
    env = os.environ.copy()
    env["STAGE1_MANIFEST_ROOT"] = str(out_dir)
    _pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{_pp}" if _pp else str(ROOT)

    stage1_log = logs_dir / "stage1.log"
    rc, _ = _run_subprocess_logged(
        [sys.executable, "-m", "Stage1_recon.main", str(fw_input)],
        stage1_log,
        env=env,
        state=state,
        log_source="stage1",
    )
    if state is not None and state.is_aborted():
        raise PipelineAborted("Recon aborted")
    if rc != 0:
        tail = _tail_lines(stage1_log)
        if tail and state is None:
            print(tail, file=sys.stderr)
        msg = f"Recon failed (see {stage1_log})"
        if tail and state is not None:
            msg = f"{msg}\n{tail}"
        raise OrchestratorError(msg)

    manifest_path = out_dir / "manifest.json"
    if not manifest_path.is_file():
        raise OrchestratorError("Recon produced no manifest.json")

    try:
        manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OrchestratorError(f"failed to parse {manifest_path}: {exc}") from exc

    targets = manifest_doc.get("targets") or []
    log(f"Recon done: {len(targets)} target(s) -> {manifest_path}")
    return manifest_path, manifest_doc


def _count_files(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    total = 0
    for _root, _dirs, files in os.walk(directory):
        total += len(files)
    return total


_CORPUS_SEED_CAP = 512
_CORPUS_COV_CAP = 1024


def _corpus_dir(out_dir: Path, tid: str) -> Path:
    return out_dir / "corpus" / tid


def _hash_name(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16] + ".bin"


def _add_to_store(store: Path, data: bytes) -> bool:
    """Content-address `data` into `store`. Returns True if newly added."""
    store.mkdir(parents=True, exist_ok=True)
    dst = store / _hash_name(data)
    if dst.exists():
        return False
    dst.write_bytes(data)
    return True


def _evict_oldest(store: Path, cap: int) -> None:
    if not store.is_dir():
        return
    files = [p for p in store.iterdir() if p.is_file()]
    if len(files) <= cap:
        return
    files.sort(key=lambda p: (p.stat().st_mtime, p.name))
    for p in files[: len(files) - cap]:
        try:
            p.unlink()
        except OSError:
            pass


def _seed_queue_from_corpus(corpus_dir: Path, queue: Path, cap: int) -> int:
    """Inject up to `cap` recycled inputs (crashers first, then coverage) into
    `queue`, skipping any whose content already sits in the queue."""
    seen = set()
    for p in queue.glob("*.bin"):
        try:
            seen.add(_hash_name(p.read_bytes()))
        except OSError:
            pass
    added = 0
    for sub in ("crash", "cov"):
        src = corpus_dir / sub
        if not src.is_dir():
            continue
        for p in sorted(src.glob("*.bin")):
            if added >= cap:
                return added
            name = p.name
            if name in seen:
                continue
            try:
                shutil.copy2(p, queue / f"rc_{name}")
            except OSError:
                continue
            seen.add(name)
            added += 1
    return added


def recycle_corpus(selected: list[str], out_dir: Path, engine_runs: Path, triage_dir: Path) -> None:
    """Fold this run's Fuzzer queues and Triage minimized reproducers back into the
    persistent per-target corpus store for subsequent runs. Best-effort: never
    fatal to the pipeline."""
    for tid in selected:
        queue = engine_runs / tid / "queue"
        if not queue.is_dir():
            continue
        cov = _corpus_dir(out_dir, tid) / "cov"
        for p in sorted(queue.glob("*.bin")):
            try:
                _add_to_store(cov, p.read_bytes())
            except OSError:
                continue
        _evict_oldest(cov, _CORPUS_COV_CAP)

    findings_dir = triage_dir / "findings"
    if findings_dir.is_dir():
        for fdir in sorted(findings_dir.iterdir()):
            crash = fdir / "crash_input.bin"
            frec = fdir / "finding.json"
            if not (crash.is_file() and frec.is_file()):
                continue
            try:
                tid = (json.loads(frec.read_text(encoding="utf-8")) or {}).get("target_id")
                if not tid:
                    continue
                _add_to_store(_corpus_dir(out_dir, str(tid)) / "crash", crash.read_bytes())
            except (OSError, ValueError):
                continue


def select_targets(
    manifest_doc: dict,
    out_dir: Path,
    explicit_targets: list[str] | None,
    max_targets: int,
    available_tokens: set[str] | None = None,
) -> list[str]:
    """Select targets to fuzz from manifest.json without external jq.

    When `available_tokens` is given (the arch tokens we have an engine for), targets
    whose arch has no engine are dropped with a warning. This is where the orchestrator
    (WS-B) owns the "no engine available for this arch" skip, keeping Recon engine-agnostic.
    """
    raw_targets = [
        t for t in (manifest_doc.get("targets") or [])
        if isinstance(t, dict) and isinstance(t.get("id"), str) and t["id"]
    ]
    known_ids = {t["id"] for t in raw_targets}
    targets_by_id = {t["id"]: t for t in raw_targets}

    def _routable(tid: str) -> bool:
        """True if we have an engine for this target's arch; warn + drop otherwise."""
        if available_tokens is None:
            return True
        tgt = targets_by_id.get(tid, {})
        tok = target_engine_token(tgt)
        if tok is None:
            warn(f"target '{tid}' (arch={tgt.get('arch')!r}/{tgt.get('endianness')!r}) "
                 "skipped: unsupported architecture (no engine token)")
            return False
        if tok not in available_tokens:
            warn(f"target '{tid}' (arch token '{tok}') skipped: no prebuilt engine for '{tok}' "
                 f"(have: {', '.join(sorted(available_tokens)) or 'none'})")
            return False
        return True

    if explicit_targets is not None:
        selected: list[str] = []
        for tid in explicit_targets:
            if tid not in known_ids:
                warn(f"target '{tid}' not in manifest; skipping")
                continue
            if not _routable(tid):
                continue
            selected.append(tid)
        if not selected:
            raise OrchestratorError("no fuzzable targets selected")
        return selected

    fuzzable_ids = [
        t["id"] for t in raw_targets
        if t.get("harness_mode") is not None and _routable(t["id"])
    ]
    seeded: list[tuple[int, int, str]] = []
    for idx, tid in enumerate(fuzzable_ids):
        count = _count_files(out_dir / "recon" / "seeds" / tid)
        if count > 0:
            seeded.append((count, idx, tid))

    if seeded:
        seeded.sort(key=lambda item: (-item[0], item[1]))
        selected = [tid for _count, _idx, tid in seeded[:max_targets]]
    else:
        selected = fuzzable_ids[:max_targets]

    if not selected:
        raise OrchestratorError("no fuzzable targets selected")
    return selected


def _fuzz_one_target(
    tid: str,
    *,
    engine_map: dict[str, Path],
    targets_by_id: dict[str, dict],
    manifest_path: Path,
    out_dir: Path,
    engine_runs: Path,
    logs_dir: Path,
    fuzz_budget: int,
    engine_timeout_ms: int,
    stall_timeout_secs: int = 0,
    corpus_recycle: bool = True,
    state: Any | None = None,
) -> None:
    if state is not None and state.is_aborted():
        return

    tgt = targets_by_id.get(tid, {})
    tok = target_engine_token(tgt)
    engine_bin = engine_map.get(tok) if tok else None
    if engine_bin is None:
        reason = (
            f"no prebuilt engine for arch token '{tok}'" if tok
            else f"unsupported architecture (arch={tgt.get('arch')!r})"
        )
        if state is not None:
            state.update_target_status(tid, "warn", ended_at=time.monotonic(), reason=reason)
        warn(f"skipping '{tid}': {reason}; continuing")
        return

    tdir = engine_runs / tid
    queue = tdir / "queue"
    queue.mkdir(parents=True, exist_ok=True)

    seeds_dir = out_dir / "recon" / "seeds" / tid
    if seeds_dir.is_dir():
        for seed in sorted(seeds_dir.glob("*.bin")):
            if seed.is_file():
                shutil.copy2(seed, queue / seed.name)

    if corpus_recycle:
        n = _seed_queue_from_corpus(_corpus_dir(out_dir, tid), queue, _CORPUS_SEED_CAP)
        if n:
            log(f"    {tid}: recycled {n} seed(s) from prior runs' corpus")

    if state is not None:
        state.update_target_status(tid, "fuzzing", started_at=time.monotonic())
    log(f"  fuzzing {tid} for {fuzz_budget}s ...")
    stage2_log = logs_dir / f"stage2_{tid}.log"
    cmd = [
        str(engine_bin),
        "--mode", "fuzz",
        "--manifest", str(manifest_path),
        "--target-id", tid,
        "--out-dir", str(tdir),
        "--corpus-dir", str(queue),
        "--metrics", str(tdir / "metrics.ndjson"),
        "--budget", str(fuzz_budget),
        "--timeout-ms", str(engine_timeout_ms),
    ]
    if stall_timeout_secs > 0:
        cmd.extend(["--stall-timeout-secs", str(stall_timeout_secs)])
    rc, _ = _run_subprocess_logged(
        cmd,
        stage2_log,
        state=state,
        log_source=f"stage2:{tid}",
        target_id=tid,
    )
    if state is not None and state.is_aborted():
        state.update_target_status(tid, "warn", ended_at=time.monotonic(), rc=rc)
        raise PipelineAborted(f"Fuzzer ({tid}) aborted")

    if rc == 0:
        fr_dir = tdir / "findings_raw"
        nfr = sum(1 for p in fr_dir.iterdir() if p.is_dir()) if fr_dir.is_dir() else 0
        skipped = state is not None and hasattr(state, "was_target_skipped") and state.was_target_skipped(tid)
        if state is not None:
            state.update_target_status(
                tid,
                "done",
                ended_at=time.monotonic(),
                rc=0,
                reason="skipped early by user" if skipped else None,
            )
        if skipped:
            log(f"    {tid} -> {nfr} raw finding(s) (skipped early by user)")
        else:
            log(f"    {tid} -> {nfr} raw finding(s)")
    else:
        reason = describe_engine_rc(rc, stage2_log)
        if state is not None:
            state.update_target_status(
                tid, "warn", ended_at=time.monotonic(), rc=rc, reason=reason
            )
        warn(f"engine run for '{tid}' did not fuzz (rc={rc}: {reason}; see {stage2_log}); continuing")


_ENGINE_BOOTSTRAP_HINTS = (
    ("finished/closed ingress during bootstrap",
     "daemon exited during boot before the first network read; never fuzzed"),
    ("exited during bootstrap",
     "daemon exited during boot before the fuzz snapshot; never fuzzed"),
    ("crashed during bootstrap",
     "daemon crashed during boot before the fuzz snapshot; never fuzzed"),
    ("QEMU timeout during bootstrap",
     "emulation stalled during boot; never reached the fuzz snapshot"),
    ("Bootstrap timed out",
     "boot exceeded the bootstrap timeout; never reached the fuzz snapshot"),
)


def describe_engine_rc(rc: int, stage2_log: Path) -> str:
    """Human-readable reason for a non-zero Stage-2 engine exit code."""
    if rc == 0:
        return "ok"
    if 129 <= rc <= 159:
        return f"killed by signal {rc - 128}"
    try:
        tail = stage2_log.read_text(errors="replace").splitlines()[-40:]
    except OSError:
        tail = []
    err_line = next(
        (ln for ln in reversed(tail) if "[firmfuzz-engine] error:" in ln), None
    )
    if err_line:
        msg = err_line.split("error:", 1)[1].strip()
        for needle, plain in _ENGINE_BOOTSTRAP_HINTS:
            if needle.lower() in msg.lower():
                return plain
        return msg
    return "engine internal error" if rc == 2 else f"engine exit code {rc}"


def run_stage2(
    selected: list[str],
    *,
    engine_map: dict[str, Path],
    targets_by_id: dict[str, dict],
    manifest_path: Path,
    out_dir: Path,
    campaign_dir: Path,
    engine_runs: Path,
    findings_raw: Path,
    logs_dir: Path,
    fuzz_budget: int,
    engine_timeout_ms: int,
    jobs: int,
    stall_timeout_secs: int = 0,
    corpus_recycle: bool = True,
    state: Any | None = None,
) -> None:
    """Run Fuzzer per selected target sequentially or in parallel (--jobs)."""
    effective_jobs = min(jobs, len(selected))
    log(
        f"Fuzzer will fuzz {len(selected)} target(s) @ {fuzz_budget}s each"
        f" (jobs={effective_jobs}): {' '.join(selected)}"
    )

    if campaign_dir.exists():
        shutil.rmtree(campaign_dir)
    engine_runs.mkdir(parents=True, exist_ok=True)
    findings_raw.mkdir(parents=True, exist_ok=True)

    kwargs = dict(
        engine_map=engine_map,
        targets_by_id=targets_by_id,
        manifest_path=manifest_path,
        out_dir=out_dir,
        engine_runs=engine_runs,
        logs_dir=logs_dir,
        fuzz_budget=fuzz_budget,
        engine_timeout_ms=engine_timeout_ms,
        stall_timeout_secs=stall_timeout_secs,
        corpus_recycle=corpus_recycle,
        state=state,
    )
    if effective_jobs <= 1:
        for tid in selected:
            if state is not None and state.is_aborted():
                raise PipelineAborted("Fuzzer aborted")
            _fuzz_one_target(tid, **kwargs)
        return

    with ThreadPoolExecutor(max_workers=effective_jobs) as pool:
        futures = {}
        for tid in selected:
            if state is not None and state.is_aborted():
                break
            futures[pool.submit(_fuzz_one_target, tid, **kwargs)] = tid
        for future in as_completed(futures):
            future.result()


def _finding_signature(rec: dict) -> tuple:
    o = rec.get("oracle") or {}
    a = o.get("slice_anchor") or {}
    return (
        o.get("type"),
        o.get("fault_module"),
        o.get("fault_module_offset"),
        a.get("free_pc"),
        a.get("alloc_pc"),
        a.get("loop_backedge_pc"),
        a.get("loop_header_pc"),
    )


def merge_findings(
    engine_runs: Path,
    findings_raw: Path,
    *,
    dedup: bool,
    cap: int,
) -> int:
    """Merge per-target raw findings into one campaign directory with optional dedup."""
    log(f"merging per-target findings into {findings_raw} (dedup={int(dedup)})")
    per_target: dict[str, list[tuple[int, str, Path, dict]]] = {}

    if engine_runs.is_dir():
        for tdir in sorted(engine_runs.iterdir(), key=lambda p: p.name):
            if not tdir.is_dir():
                continue
            fr = tdir / "findings_raw"
            if not fr.is_dir():
                continue
            for src in sorted(fr.iterdir(), key=lambda p: p.name):
                if not src.is_dir():
                    continue
                rec_path = src / "raw_finding.json"
                if not rec_path.is_file():
                    continue
                try:
                    rec = json.loads(rec_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                plen = ((rec.get("inputs") or {}).get("payload_len")) or (1 << 30)
                per_target.setdefault(tdir.name, []).append((plen, src.name, src, rec))

    merged = 0
    for tid, items in per_target.items():
        if dedup:
            best: dict[tuple, tuple[int, str, Path, dict]] = {}
            for item in items:
                sig = _finding_signature(item[3])
                if sig not in best or item[0] < best[sig][0]:
                    best[sig] = item
            chosen = sorted(best.values(), key=lambda x: (x[0], x[1]))
        else:
            chosen = sorted(items, key=lambda x: (x[0], x[1]))

        if cap > 0:
            chosen = chosen[:cap]

        for _plen, bundle, src, rec in chosen:
            new_id = f"{tid}_{bundle}"
            dst = findings_raw / new_id
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
            rec["raw_id"] = new_id
            (dst / "raw_finding.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
            merged += 1

    log(f"merged {merged} representative finding(s)")
    return merged


def _run_tee(
    cmd: list[str],
    log_path: Path,
    env: dict[str, str],
    *,
    state: Any | None = None,
    log_source: str = "check_output",
) -> int:
    """Run subprocess while streaming combined stdout/stderr to console/TUI and log_path."""
    rc, _ = _run_subprocess_logged(
        cmd,
        log_path,
        env=env,
        state=state,
        log_source=log_source,
        tee_to_orchestrator=True,
        measure_rss=False,
    )
    return rc


def _run_tee_measured(
    cmd: list[str],
    log_path: Path,
    env: dict[str, str],
    *,
    state: Any | None = None,
    log_source: str = "stage3",
) -> tuple[int, int]:
    """Like _run_tee but also returns the child's peak RSS in KB via os.wait4."""
    return _run_subprocess_logged(
        cmd,
        log_path,
        env=env,
        state=state,
        log_source=log_source,
        tee_to_orchestrator=True,
        measure_rss=True,
    )


def _triage_env() -> dict[str, str]:
    env = os.environ.copy()
    stage3_src = str(ROOT / "Stage3-triage" / "src")
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{stage3_src}{os.pathsep}{existing}" if existing else stage3_src
    return env


def run_stage3(
    *,
    campaign_dir: Path,
    triage_dir: Path,
    out_dir: Path,
    engine_map: dict[str, Path],
    replay_tokens: list[str],
    logs_dir: Path,
    triage_timeout_ms: int,
    triage_jobs: int,
    strict: bool,
    cve_db: str | None = None,
    state: Any | None = None,
) -> int:
    """Execute Triage live-replay triage and bundle check-output verification."""
    if triage_dir.exists():
        shutil.rmtree(triage_dir)

    present = [t for t in dict.fromkeys(replay_tokens) if t in engine_map]
    if not present:
        present = sorted(engine_map)
    counts = {t: replay_tokens.count(t) for t in present}
    primary = max(present, key=lambda t: counts.get(t, 0))
    engine_bin = engine_map[primary]
    engine_args: list[str] = []
    for tok in present:
        engine_args += ["--engine", f"{tok}={engine_map[tok]}"]
    if len(present) > 1:
        log(f"Triage: per-finding engine routing across {len(present)} arch(es): {', '.join(present)}")

    env = _triage_env()
    cve_db_args: list[str] = []
    if cve_db:
        db_path = Path(cve_db)
        if db_path.is_file():
            cve_db_args = ["--db", str(db_path)]
            log(f"Triage: prior-art correlation against CVE snapshot {db_path}")
        else:
            warn(f"--cve-db path not found, skipping prior-art correlation: {db_path}")
    if state is not None:
        state.start_stage("stage3", "live-replay & taint-slicing")
    log(f"Triage: live-replay verification (primary {engine_bin} [{primary}])")
    stage3_log = logs_dir / "stage3.log"
    t0 = time.monotonic()
    rc, peak_rss_kb = _run_tee_measured(
        [
            sys.executable, "-m", "triage.cli", "team",
            str(campaign_dir), str(triage_dir),
            "--recon", str(out_dir),
            "--engine-bin", str(engine_bin),
            *engine_args,
            "--timeout-ms", str(triage_timeout_ms),
            "--jobs", str(triage_jobs),
            *cve_db_args,
        ],
        stage3_log,
        env,
        state=state,
        log_source="stage3",
    )
    if state is not None and state.is_aborted():
        raise PipelineAborted("Triage aborted")
    if triage_dir.is_dir():
        try:
            (triage_dir / "triage_bench.json").write_text(
                json.dumps(
                    {"wall_secs": round(time.monotonic() - t0, 3), "peak_rss_kb": peak_rss_kb},
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            warn(f"could not write triage_bench.json: {exc}")
    if rc == 2 or rc not in (0, 1) or (rc == 1 and not (triage_dir / "ingestion.json").is_file()):
        if state is not None:
            state.finish_stage("stage3", status="failed", detail=f"rc={rc}")
        raise OrchestratorError(f"Triage failed fatally (rc={rc}, see {stage3_log})")
    if rc == 1:
        warn(f"Triage published with some rejected raw records (see {triage_dir / 'ingestion.json'})")
    if state is not None:
        state.finish_stage("stage3", status="done")

    if state is not None:
        state.start_stage("check_output", "verifying triage bundle")
    log("Triage check-output")
    check_cmd = [sys.executable, "-m", "triage.cli", "check-output", str(triage_dir)]
    if strict:
        check_cmd.append("--strict")
    chk_rc = _run_tee(
        check_cmd,
        logs_dir / "check_output.log",
        env,
        state=state,
        log_source="check_output",
    )
    if state is not None and state.is_aborted():
        raise PipelineAborted("check-output aborted")
    if state is not None:
        state.check_output_rc = chk_rc
        state.finish_stage(
            "check_output",
            status="done" if chk_rc == 0 else "failed",
            detail=f"rc={chk_rc}",
        )
    return chk_rc


def _load_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_pipeline_benchmark(
    *,
    out_dir: Path,
    engine_runs: Path,
    selected: list[str],
    triage_dir: Path,
    stage1_wall: float,
    stage2_wall: float,
    jobs: int = 1,
) -> Path:
    """Fold each stage's self-reported / measured performance numbers into a
    single pipeline_benchmark.json. Best-effort and additive: every field is
    optional, and a missing per-stage artifact simply leaves its entry null.
    """
    stages: dict[str, dict] = {}
    peaks_kb: list[int] = []

    stage1 = next((_load_json(p) for p in out_dir.rglob("stage1_summary.json")), None)
    b1_peak = int(stage1.get("peak_rss_kb") or 0) if isinstance(stage1, dict) else 0
    b1_child = int(stage1.get("peak_child_rss_kb") or 0) if isinstance(stage1, dict) else 0
    stages["Stage1_recon"] = {
        "wall_secs": round(stage1_wall, 3),
        "peak_rss_kb": b1_peak or None,
        "peak_child_rss_kb": b1_child or None,
        "source": "self-reported",
    }
    peaks_kb += [v for v in (b1_peak, b1_child) if v]

    targets: dict[str, dict] = {}
    per_target_peaks_kb: list[int] = []
    for tid in selected:
        summary = _load_json(engine_runs / tid / "benchmark_summary.json")
        if isinstance(summary, dict):
            targets[tid] = summary
            pk = int(summary.get("peak_rss_mb") or 0) * 1024
            if pk:
                per_target_peaks_kb.append(pk)
    effective_jobs = max(1, min(int(jobs or 1), len(selected) or 1))
    b2_single_max_kb = max(per_target_peaks_kb) if per_target_peaks_kb else 0
    b2_peak_kb = sum(sorted(per_target_peaks_kb, reverse=True)[:effective_jobs])
    stages["stage2_engine"] = {
        "wall_secs": round(stage2_wall, 3),
        "peak_rss_kb": b2_peak_kb or None,
        "peak_rss_kb_single_target_max": b2_single_max_kb or None,
        "concurrent_jobs": effective_jobs,
        "peak_rss_note": (
            "peak_rss_kb is the sum of the N largest concurrent per-target peaks "
            f"(N=concurrent_jobs={effective_jobs}); it is an upper bound on the "
            "simultaneous Fuzzer footprint, not a single process's RSS."
        ),
        "targets": targets,
        "source": "self-reported",
    }
    if b2_peak_kb:
        peaks_kb.append(b2_peak_kb)

    stage3 = _load_json(triage_dir / "triage_bench.json")
    b3_peak = int(stage3.get("peak_rss_kb") or 0) if isinstance(stage3, dict) else 0
    stages["stage3_triage"] = {
        "wall_secs": (stage3.get("wall_secs") if isinstance(stage3, dict) else None),
        "peak_rss_kb": b3_peak or None,
        "source": "measured",
    }
    if b3_peak:
        peaks_kb.append(b3_peak)

    rollup = {
        "schema_version": "1.0",
        "stages": stages,
        "pipeline_peak_rss_kb": (max(peaks_kb) if peaks_kb else None),
    }
    out_path = out_dir / "pipeline_benchmark.json"
    out_path.write_text(json.dumps(rollup, indent=2), encoding="utf-8")
    return out_path


def _purge_stale_run_artifacts(campaign_dir: Path, triage_dir: Path) -> None:
    """Remove campaign/ and triage/ left over from a previous run of this firmware.

    Only derived per-run output is removed; the persistent corpus store under
    out_dir/corpus/ and Recon output are left intact.
    """
    for stale in (campaign_dir, triage_dir):
        if stale.exists():
            shutil.rmtree(stale)


def run_pipeline(args: argparse.Namespace, fw_input: Path, engine_bin_arg: Path | None) -> int:
    global _ACTIVE_STATE
    ensure_deterministic_env()
    os.chdir(ROOT)

    fw_name = os.path.basename(os.path.abspath(fw_input)) or "firmware"
    out_dir = ROOT / "output" / fw_name
    manifest_path = out_dir / "manifest.json"
    campaign_dir = out_dir / "campaign"
    engine_runs = campaign_dir / "engine"
    findings_raw = campaign_dir / "findings_raw"
    triage_dir = out_dir / "triage"
    logs_dir = out_dir / "logs"

    engine_arch_tokens: set[str] | None = None
    if getattr(args, "engine_arch", None) and engine_bin_arg is None:
        requested = [t.strip() for t in args.engine_arch.split(",") if t.strip()]
        invalid = [t for t in requested if t not in ENGINE_TOKENS]
        if invalid:
            raise OrchestratorError(
                f"--engine-arch: unknown arch token(s) {', '.join(invalid)}; "
                f"valid tokens are: {', '.join(ENGINE_TOKENS)}"
            )
        engine_arch_tokens = set(requested)

    prebuilt_engines = preflight_checks(fw_input, engine_bin_arg, out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    try:
        (logs_dir / "orchestrator.log").write_text("", encoding="utf-8")
    except OSError:
        pass

    _purge_stale_run_artifacts(campaign_dir, triage_dir)

    import tui

    headless = not sys.stdout.isatty()

    state = tui.PipelineState(
        firmware_name=fw_name,
        firmware_input=fw_input,
        out_dir=out_dir,
        logs_dir=logs_dir,
        fuzz_budget=args.fuzz_budget,
        jobs=args.jobs,
        strict=args.strict,
        dedup=args.dedup,
        pause_on_exit=args.pause_on_exit,
        headless=headless,
    )
    if headless:
        log("no interactive TTY detected on stdout; running headless (TUI cockpit disabled)")

    def _execute() -> int:
        state.start_stage("build", "resolving Fuzzer engine")
        engine_map = resolve_or_build_engines(
            prebuilt_engines, out_dir, logs_dir,
            explicit=engine_bin_arg is not None,
            limit_tokens=engine_arch_tokens, state=state,
        )
        primary_engine = engine_map.get("arm") or next(iter(engine_map.values()))
        state.engine_bin = primary_engine
        state.engine_map = engine_map
        state.finish_stage(
            "build", status="done", detail=f"{len(engine_map)} arch(es): {', '.join(sorted(engine_map))}"
        )

        if state.is_aborted():
            raise PipelineAborted()

        state.start_stage("stage1", f"extracting + cataloguing {fw_name}")
        _t_stage1 = time.monotonic()
        m_path, manifest_doc = run_stage1(fw_input, fw_name, out_dir, logs_dir, state=state)
        stage1_wall = time.monotonic() - _t_stage1
        target_count = len(manifest_doc.get("targets") or [])
        state.manifest_doc = manifest_doc
        targets_by_id = {
            t["id"]: t for t in (manifest_doc.get("targets") or [])
            if isinstance(t, dict) and isinstance(t.get("id"), str) and t["id"]
        }

        selected = select_targets(
            manifest_doc, out_dir, args.targets_list, args.max_targets,
            available_tokens=set(engine_map),
        )
        needed_tokens = {
            tok for tid in selected
            if (tok := target_engine_token(targets_by_id.get(tid, {}))) is not None
        }
        ensure_engines_fresh(engine_map, needed_tokens)
        state.set_selected_targets(selected, manifest_doc)
        state.finish_stage("stage1", status="done", detail=f"{target_count} target(s)")

        if state.is_aborted():
            raise PipelineAborted()

        state.start_stage("stage2", f"{len(selected)} target(s) @ {args.fuzz_budget}s")
        _t_stage2 = time.monotonic()
        run_stage2(
            selected,
            engine_map=engine_map,
            targets_by_id=targets_by_id,
            manifest_path=m_path,
            out_dir=out_dir,
            campaign_dir=campaign_dir,
            engine_runs=engine_runs,
            findings_raw=findings_raw,
            logs_dir=logs_dir,
            fuzz_budget=args.fuzz_budget,
            engine_timeout_ms=args.engine_timeout_ms,
            jobs=args.jobs,
            stall_timeout_secs=args.stall_timeout_secs,
            corpus_recycle=args.corpus_recycle,
            state=state,
        )
        stage2_wall = time.monotonic() - _t_stage2
        state.finish_stage("stage2", status="done")

        if state.is_aborted():
            raise PipelineAborted()

        state.start_stage("merge", "deduplicating raw findings")
        merged = merge_findings(
            engine_runs,
            findings_raw,
            dedup=args.dedup,
            cap=args.max_findings_per_target,
        )
        state.merged_count = merged
        state.finish_stage("merge", status="done", detail=f"{merged} rep(s)")

        if state.is_aborted():
            raise PipelineAborted()

        replay_tokens = [
            tok for tid in selected
            if (tok := target_engine_token(targets_by_id.get(tid, {}))) is not None
        ]
        chk = run_stage3(
            campaign_dir=campaign_dir,
            triage_dir=triage_dir,
            out_dir=out_dir,
            engine_map=engine_map,
            replay_tokens=replay_tokens,
            logs_dir=logs_dir,
            triage_timeout_ms=args.triage_timeout_ms,
            triage_jobs=args.triage_jobs,
            strict=args.strict,
            cve_db=args.cve_db,
            state=state,
        )

        findings_dir = triage_dir / "findings"
        nfind = sum(1 for p in findings_dir.iterdir() if p.is_dir()) if findings_dir.is_dir() else 0
        _tm = _load_json(triage_dir / "report" / "triage_metrics.json") or {}
        _repro = _tm.get("reproduction_status_counts") or {}
        n_stable = int(_repro.get("stable") or 0)
        n_inconclusive = int(_repro.get("inconclusive") or 0)
        n_unreproduced = int(_repro.get("unreproduced") or 0)
        state.confirmed_count = n_stable
        state.findings_total = nfind
        state.findings_stable = n_stable
        state.findings_inconclusive = n_inconclusive
        state.findings_unreproduced = n_unreproduced

        if args.corpus_recycle:
            try:
                recycle_corpus(selected, out_dir, engine_runs, triage_dir)
            except Exception as exc:
                warn(f"corpus recycling skipped: {exc}")

        bench_path: Path | None = None
        try:
            bench_path = write_pipeline_benchmark(
                out_dir=out_dir,
                engine_runs=engine_runs,
                selected=selected,
                triage_dir=triage_dir,
                stage1_wall=stage1_wall,
                stage2_wall=stage2_wall,
                jobs=args.jobs,
            )
            state.bench_path = bench_path
        except Exception as exc:
            warn(f"pipeline benchmark rollup skipped: {exc}")

        log("==============================================================")
        log(f"pipeline complete for {fw_name}")
        log(f"  manifest : {m_path}  ({target_count} targets)")
        log(f"  campaign : {findings_raw}  ({merged} raw findings)")
        log(
            f"  findings : {findings_dir}  "
            f"({nfind} finding(s): {n_stable} reproduced-stable, "
            f"{n_inconclusive} inconclusive, {n_unreproduced} unreproduced; "
            f"all unverified pending review)"
        )
        log(f"  report   : {triage_dir / 'report'}")
        log(f"  logs     : {logs_dir}")
        if bench_path is not None:
            log(f"  benchmark: {bench_path}")
        log(f"  check-output exit: {chk}")
        log("==============================================================")
        return chk

    _ACTIVE_STATE = state
    try:
        if headless:
            rc, poller = tui.run_headless_session(state, _execute)
        else:
            rc, poller = tui.run_tui_session(state, _execute)
    except PipelineAborted:
        rc = 130
        poller = None
    finally:
        _ACTIVE_STATE = None

    if rc == 0:
        tui.print_exit_summary(state, poller)
    else:
        if rc == 130:
            error("pipeline aborted before completion")
        else:
            error(f"pipeline finished with exit code {rc} (see check-output log above)")
    return rc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    fw_input = Path(os.path.abspath(args.firmware))
    if not fw_input.exists() or not (fw_input.is_file() or fw_input.is_dir()):
        error(f"firmware path does not exist or is unsupported: {args.firmware}")
        return 1
    engine_bin_arg = Path(os.path.abspath(args.engine_bin)) if args.engine_bin is not None else None

    try:
        return run_pipeline(args, fw_input, engine_bin_arg)
    except OrchestratorError as exc:
        error(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
