"""Interactive Rich TUI cockpit and post-run summary for the firmware fuzzing pipeline.

Commodity footprint, evidence-backed triage.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import select
import signal
import sys
import termios
import threading
import time
import tty
from typing import Any, Callable

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


STAGES: tuple[tuple[str, str], ...] = (
    ("build", "Preflight/Build"),
    ("stage1", "Recon"),
    ("stage2", "Fuzzer"),
    ("merge", "Merge"),
    ("stage3", "Triage"),
    ("check_output", "Check-Output"),
)

STAGE_TO_VIEW: dict[str, int] = {
    "build": 1,
    "stage1": 1,
    "stage2": 2,
    "merge": 3,
    "stage3": 3,
    "check_output": 3,
    "done": 3,
}

LOG_CYCLE_ORDER: tuple[str, ...] = (
    "orchestrator",
    "engine_build",
    "stage1",
    "stage2",
    "stage3",
    "check_output",
)

ORACLE_KEYS: tuple[tuple[str, str], ...] = (
    ("stack", "ShadowStack"),
    ("alloc", "AllocTable"),
    ("loop_dos", "LoopDoS"),
    ("oom", "OomWatch"),
    ("info_leak", "InfoLeak"),
    ("signal", "OSSignal"),
)

_ORACLE_SHORT: dict[str, str] = {
    "shadow_call_stack_mismatch": "stack_smash",
    "shadow_stack_mismatch": "stack_smash",
    "heap_oob_write": "heap_oob",
    "heap_uaf": "heap_uaf",
    "heap_double_free": "dbl_free",
    "heap_invalid_free": "inv_free",
    "allocator_shadow_table": "alloc_tbl",
    "cpu_loop_amplification": "loop_dos",
    "loop_watchdog": "loop_dos",
    "memory_exhaustion_oom": "oom",
    "oom_watchdog": "oom",
    "memory_exhaustion": "oom",
    "outbound_info_leak": "info_leak",
    "information_disclosure": "info_leak",
    "os_signal_crash": "os_signal",
    "guest_signal": "os_signal",
}

_MODE_SHORT: dict[str | None, str] = {
    "daemon_boundary_snapshot": "daemon",
    "library_dlopen_trampoline": "dlopen",
    "library_callsite_snapshot": "callsite",
    "cgi": "cgi",
    None: "-",
}

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_FOUND_TARGET_RE = re.compile(r"\[stage1\]\s+found target:\s+(\S+)\s+\(([^)]+)\)\s+surfaces=(.*)")
_STAGE3_EVENT_RE = re.compile(r"\[stage3\]\s+\[(\d+)/(\d+)\]\s+(.*)")


def sanitize_log_line(raw: str) -> str:
    """Strip ANSI escape sequences and normalize carriage returns for safe TUI log display."""
    text = raw.rstrip("\r\n")
    if "\r" in text:
        parts = [p for p in text.split("\r") if p]
        text = parts[-1] if parts else ""
    text = _ANSI_CSI_RE.sub("", text)
    return "".join(ch if (ch == "\t" or ord(ch) >= 32) else " " for ch in text)


def get_host_spec() -> tuple[int, float]:
    """Return local (cpu_cores, total_ram_gib) from the host OS."""
    cores = os.cpu_count() or 1
    ram_gib = 0.0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        ram_gib = int(parts[1]) / (1024.0 * 1024.0)
                    break
    except (OSError, ValueError):
        pass
    return cores, ram_gib


def format_duration(secs: float | None) -> str:
    """Format elapsed seconds concisely as MM:SS or HH:MM:SS."""
    if secs is None or secs < 0:
        return "-"
    total = int(secs)
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h:d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def format_num(val: int | float | None, *, compact: bool = False) -> str:
    """Format integer/float counts cleanly, optionally in compact K/M form."""
    if val is None:
        return "-"
    if isinstance(val, float):
        if val >= 1000 and compact:
            return f"{val / 1000.0:.1f}K"
        return f"{val:,.1f}"
    if compact:
        if val >= 1_000_000:
            return f"{val / 1_000_000.0:.2f}M"
        if val >= 10_000:
            return f"{val / 1000.0:.1f}K"
    return f"{val:,}"


def short_oracle(oracle: str | None) -> str:
    """Shorten verbose oracle enum strings for dense tables."""
    if not oracle:
        return "-"
    return _ORACLE_SHORT.get(oracle, oracle[:12])


def short_mode(mode: str | None) -> str:
    """Shorten harness_mode labels for dense tables."""
    return _MODE_SHORT.get(mode, str(mode)[:10] if mode else "-")


def cvss_badge(
    score: float | None, *, n_missing: int | None = None
) -> tuple[str, str]:
    """Return (formatted_label, rich_style) for a CVSS v3.1 base score.

    A score of None means Triage could not finish scoring this finding from the
    available evidence and left the CVSS assessment PENDING manual completion --
    it is an unfinished assessment, not an error or a genuine 0.0. When known,
    `n_missing` shows how many metrics still need a value (e.g. "PEND 2m")."""
    if score is None:
        return ("PENDING" if not n_missing else f"PEND {n_missing}m"), "yellow"
    if score >= 9.0:
        return f"{score:.1f} CRIT", "bold white on red"
    if score >= 7.0:
        return f"{score:.1f} HIGH", "bold red"
    if score >= 4.0:
        return f"{score:.1f} MED", "bold yellow"
    if score > 0.0:
        return f"{score:.1f} LOW", "cyan"
    return f"{score:.1f} NONE", "dim"


CONFIRMED_REACH_STATUSES = frozenset(
    {"runtime_observed", "service_level_supported", "supported"}
)


def reachability_precision(findings: list[dict[str, Any]]) -> tuple[int, int] | None:
    """(confirmed_reachable, total) over published findings, or None if empty.

    Reachability precision = share of published findings whose Recon-stitched
    reachability status is evidence-confirmed (CONFIRMED_REACH_STATUSES). It is a
    quality gate on the dossier: a high value means the findings we publish are
    backed by a demonstrated attacker-reachable path, not just a static guess."""
    if not findings:
        return None
    total = len(findings)
    confirmed = sum(
        1
        for it in findings
        if ((it["finding"].get("reachability_evidence") or {}).get("status"))
        in CONFIRMED_REACH_STATUSES
    )
    return confirmed, total


def render_sparkline(
    values: list[float],
    width: int,
    *,
    height: int = 1,
    style: str = "cyan",
) -> list[Text]:
    """Render a Braille (2-row or 1-row) / block sparkline within `width` columns."""
    w = max(4, width)
    if not values:
        pad = Text("─" * w, style="dim")
        return [pad] if height <= 1 else [Text(" " * w, style="dim"), pad]

    cap = w * 2
    pts = [max(0.0, float(v)) for v in values[-cap:]]
    vmax = max(pts)
    vmin = min(pts)
    span = (vmax - vmin) if vmax > vmin else (vmax if vmax > 0 else 1.0)
    base = vmin if vmax > vmin else 0.0

    if len(pts) < cap:
        padded: list[float | None] = list(pts) + [None] * (cap - len(pts))
    else:
        padded = list(pts)

    if height >= 2:
        top_chars: list[str] = []
        bot_chars: list[str] = []
        left_bits = (0x00, 0x40, 0x44, 0x46, 0x47)
        right_bits = (0x00, 0x80, 0xA0, 0xB0, 0xB8)
        for col in range(w):
            lval = padded[col * 2]
            rval = padded[col * 2 + 1]
            llvl = 0 if lval is None else max(1, min(8, round(((lval - base) / span) * 7.0) + 1))
            rlvl = 0 if rval is None else max(1, min(8, round(((rval - base) / span) * 7.0) + 1))
            b_code = 0x2800 | left_bits[min(4, llvl)] | right_bits[min(4, rlvl)]
            t_code = 0x2800 | left_bits[max(0, llvl - 4)] | right_bits[max(0, rlvl - 4)]
            top_chars.append(chr(t_code))
            bot_chars.append(chr(b_code))
        return [Text("".join(top_chars), style=style), Text("".join(bot_chars), style=style)]

    left_bits = (0x00, 0x40, 0x44, 0x46, 0x47)
    right_bits = (0x00, 0x80, 0xA0, 0xB0, 0xB8)
    chars: list[str] = []
    for col in range(w):
        lval = padded[col * 2]
        rval = padded[col * 2 + 1]
        llvl = 0 if lval is None else max(1, min(4, round(((lval - base) / span) * 3.0) + 1))
        rlvl = 0 if rval is None else max(1, min(4, round(((rval - base) / span) * 3.0) + 1))
        chars.append(chr(0x2800 | left_bits[llvl] | right_bits[rlvl]))
    return [Text("".join(chars), style=style)]




@dataclass
class StageInfo:
    key: str
    label: str
    status: str = "pending"
    started_at: float | None = None
    ended_at: float | None = None
    detail: str = ""

    def elapsed(self, now: float) -> float | None:
        if self.started_at is None:
            return None
        end = self.ended_at if self.ended_at is not None else now
        return max(0.0, end - self.started_at)


class PipelineState:
    """Thread-safe shared state between orchestrator workers and the TUI loop."""

    def __init__(
        self,
        *,
        firmware_name: str,
        firmware_input: Path,
        out_dir: Path,
        logs_dir: Path,
        fuzz_budget: int,
        jobs: int,
        strict: bool,
        dedup: bool,
        pause_on_exit: bool,
        headless: bool = False,
    ) -> None:
        self.firmware_name = firmware_name
        self.firmware_input = firmware_input
        self.out_dir = out_dir
        self.logs_dir = logs_dir
        self.fuzz_budget = fuzz_budget
        self.jobs = jobs
        self.strict = strict
        self.dedup = dedup
        self.pause_on_exit = pause_on_exit
        self.headless = headless
        self.cpu_cores, self.ram_gib = get_host_spec()
        self.started_at = time.monotonic()
        self.ended_at: float | None = None

        self._lock = threading.RLock()
        self.wake_event = threading.Event()
        self.abort_event = threading.Event()

        self.stages: dict[str, StageInfo] = {
            k: StageInfo(key=k, label=lbl) for k, lbl in STAGES
        }
        self.current_stage: str = "build"

        self.engine_bin: Path | None = None
        self.engine_map: dict[str, Path] = {}
        self.built_engine: bool = False
        self.manifest_doc: dict | None = None
        self.selected_targets: list[str] = []
        self.target_status: dict[str, dict[str, Any]] = {}
        self.merged_count: int | None = None
        self.confirmed_count: int | None = None
        self.check_output_rc: int | None = None
        self.bench_path: Path | None = None

        self.orchestrator_log_path: Path = logs_dir / "orchestrator.log"
        self.log_buffers: dict[str, deque[str]] = {
            "orchestrator": deque(maxlen=400),
            "engine_build": deque(maxlen=400),
            "stage1": deque(maxlen=400),
            "stage3": deque(maxlen=400),
            "check_output": deque(maxlen=400),
        }
        self._active_procs: dict[int, Any] = {}
        self._target_procs: dict[str, Any] = {}
        self._proc_targets: dict[int, str] = {}
        self._skipped_targets: set[str] = set()

        self.finished: bool = False
        self.aborted: bool = False
        self.error_exc: BaseException | None = None
        self.exit_code: int = 0

    def register_proc(self, proc: Any, target_id: str | None = None) -> None:
        with self._lock:
            self._active_procs[proc.pid] = proc
            if target_id is not None:
                self._target_procs[target_id] = proc
                self._proc_targets[proc.pid] = target_id

    def unregister_proc(self, proc: Any) -> None:
        with self._lock:
            self._active_procs.pop(proc.pid, None)
            tid = self._proc_targets.pop(proc.pid, None)
            if tid is not None and self._target_procs.get(tid) is proc:
                self._target_procs.pop(tid, None)

    def request_skip_target(self, tid: str) -> bool:
        with self._lock:
            proc = self._target_procs.get(tid)
            if proc is None or proc.returncode is not None:
                return False
            self._skipped_targets.add(tid)
        try:
            os.killpg(proc.pid, signal.SIGUSR1)
        except (ProcessLookupError, OSError):
            try:
                proc.send_signal(signal.SIGUSR1)
            except OSError:
                return False
        self.append_log(
            "orchestrator",
            f"[orchestrator] skipping '{tid}' early (SIGUSR1 sent)",
            write_file=True,
        )
        return True

    def was_target_skipped(self, tid: str) -> bool:
        with self._lock:
            return tid in self._skipped_targets

    def terminate_active_procs(self) -> None:
        """Send SIGTERM then SIGKILL to all tracked subprocess groups without waitpid races."""
        with self._lock:
            procs = list(self._active_procs.values())
        for proc in procs:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except (ProcessLookupError, OSError):
                    try:
                        proc.terminate()
                    except OSError:
                        pass
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            with self._lock:
                if not self._active_procs:
                    return
            time.sleep(0.05)
        with self._lock:
            remaining_procs = list(self._active_procs.values())
        for proc in remaining_procs:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    try:
                        proc.kill()
                    except OSError:
                        pass

    def request_abort(self, reason: str = "aborted by user") -> None:
        with self._lock:
            if self.aborted:
                return
            self.aborted = True
            self.abort_event.set()
            cur = self.stages.get(self.current_stage)
            if cur is not None and cur.status == "active":
                cur.status = "failed"
                cur.ended_at = time.monotonic()
                cur.detail = reason
        self.append_log("orchestrator", f"[orchestrator][warn] {reason}; terminating active subprocesses", write_file=True)
        self.terminate_active_procs()
        self.wake_event.set()

    def is_aborted(self) -> bool:
        return self.abort_event.is_set()

    def start_stage(self, key: str, detail: str = "") -> None:
        now = time.monotonic()
        with self._lock:
            self.current_stage = key
            st = self.stages[key]
            st.status = "active"
            if st.started_at is None:
                st.started_at = now
            st.detail = detail
        self.wake_event.set()

    def finish_stage(self, key: str, *, status: str = "done", detail: str = "") -> None:
        now = time.monotonic()
        with self._lock:
            st = self.stages[key]
            if st.started_at is None:
                st.started_at = now
            st.ended_at = now
            st.status = status
            if detail:
                st.detail = detail
        self.wake_event.set()

    def set_selected_targets(self, selected: list[str], manifest_doc: dict | None = None) -> None:
        with self._lock:
            self.selected_targets = list(selected)
            if manifest_doc is not None:
                self.manifest_doc = manifest_doc
            for tid in selected:
                self.target_status.setdefault(
                    tid,
                    {"status": "queued", "started_at": None, "ended_at": None, "rc": None},
                )
                self.log_buffers.setdefault(f"stage2:{tid}", deque(maxlen=400))
        self.wake_event.set()

    def update_target_status(
        self,
        tid: str,
        status: str,
        *,
        started_at: float | None = None,
        ended_at: float | None = None,
        rc: int | None = None,
        reason: str | None = None,
    ) -> None:
        with self._lock:
            entry = self.target_status.setdefault(
                tid,
                {"status": status, "started_at": None, "ended_at": None, "rc": None},
            )
            entry["status"] = status
            if started_at is not None:
                entry["started_at"] = started_at
            if ended_at is not None:
                entry["ended_at"] = ended_at
            if rc is not None:
                entry["rc"] = rc
            if reason is not None:
                entry["reason"] = reason
        self.wake_event.set()

    def append_log(self, source: str, raw_line: str, *, write_file: bool = False) -> None:
        clean = sanitize_log_line(raw_line)
        with self._lock:
            buf = self.log_buffers.setdefault(source, deque(maxlen=400))
            buf.append(clean)
            if write_file:
                try:
                    self.logs_dir.mkdir(parents=True, exist_ok=True)
                    with open(self.orchestrator_log_path, "a", encoding="utf-8") as fh:
                        fh.write(clean + "\n")
                except OSError:
                    pass
        if self.headless and source in ("orchestrator", "stage3", "check_output"):
            try:
                print(clean, file=sys.stderr, flush=True)
            except (OSError, ValueError):
                pass
        self.wake_event.set()

    def mark_finished(self, *, exit_code: int = 0, exc: BaseException | None = None) -> None:
        with self._lock:
            self.ended_at = time.monotonic()
            self.finished = True
            self.exit_code = exit_code
            self.error_exc = exc
            if exc is None and not self.aborted:
                self.current_stage = "done"
        self.wake_event.set()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "current_stage": self.current_stage,
                "stages": {
                    k: StageInfo(
                        key=v.key,
                        label=v.label,
                        status=v.status,
                        started_at=v.started_at,
                        ended_at=v.ended_at,
                        detail=v.detail,
                    )
                    for k, v in self.stages.items()
                },
                "engine_bin": self.engine_bin,
                "built_engine": self.built_engine,
                "selected_targets": list(self.selected_targets),
                "target_status": {k: dict(v) for k, v in self.target_status.items()},
                "merged_count": self.merged_count,
                "confirmed_count": self.confirmed_count,
                "check_output_rc": self.check_output_rc,
                "bench_path": self.bench_path,
                "finished": self.finished,
                "aborted": self.aborted,
                "ended_at": self.ended_at,
            }

    def get_log_lines(self, source: str, limit: int = 80) -> list[str]:
        with self._lock:
            buf = self.log_buffers.get(source)
            if buf is not None and len(buf) > 0:
                return list(buf)[-limit:]
        path_map = {
            "orchestrator": self.logs_dir / "orchestrator.log",
            "engine_build": self.logs_dir / "engine_build.log",
            "stage1": self.logs_dir / "stage1.log",
            "stage3": self.logs_dir / "stage3.log",
            "check_output": self.logs_dir / "check_output.log",
        }
        if source.startswith("stage2:"):
            tid = source.split(":", 1)[1]
            path = self.logs_dir / f"stage2_{tid}.log"
        else:
            path = path_map.get(source)
        if path is None or not path.is_file():
            return []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            return [sanitize_log_line(line) for line in lines[-limit:]]
        except OSError:
            return []




def _safe_load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        f = float(val)
        return f if f == f else default
    except (TypeError, ValueError):
        return default


def _count_files_in_dir(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    try:
        return sum(1 for p in directory.iterdir() if p.is_file())
    except OSError:
        return 0


def _count_tree_files(root: Path, cap: int = 50000) -> int:
    """Iteratively count files under `root` without following symlinks."""
    if not root.is_dir():
        return 0
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    if entry.is_file(follow_symlinks=False):
                        total += 1
                        if total >= cap:
                            return total
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
        except OSError:
            continue
    return total


@dataclass
class TargetFuzzTelemetry:
    tid: str
    latest_ts: int = 0
    exec_s: float = 0.0
    total_execs: int | None = None
    edges: int = 0
    corpus_count: int | None = None
    rss_mb: int = 0
    peak_rss_mb: int = 0
    oracles: dict[str, int] = field(default_factory=dict)
    exec_s_history: deque[float] = field(default_factory=lambda: deque(maxlen=80))
    edges_history: deque[float] = field(default_factory=lambda: deque(maxlen=80))
    benchmark_summary: dict | None = None
    raw_findings: list[dict[str, Any]] = field(default_factory=list)
    seen_raw_ids: set[str] = field(default_factory=set)
    metrics_offset: int = 0
    metrics_partial: str = ""
    last_queue_check: float = 0.0
    saw_heartbeat: bool = False
    first_hb_monotonic: float | None = None


class TelemetryPoller:
    """Polls Recon, Fuzzer, and Triage artifacts on disk with incremental caching."""

    def __init__(self, state: PipelineState) -> None:
        self.state = state
        self._last_poll: float = 0.0

        self._manifest_mtime: int = 0
        self._manifest_doc: dict | None = None
        self._reach_mtime: int = 0
        self._reach_doc: dict | None = None
        self._nvram_mtime: int = 0
        self._nvram_doc: dict | None = None
        self._dep_mtime: int = 0
        self._dep_doc: dict | None = None
        self._b1sum_mtime: int = 0
        self._b1sum_doc: dict | None = None
        self._rootfs_file_count: int | None = None
        self._rootfs_counted_path: str | None = None
        self._seed_counts: dict[str, int] = {}

        self.targets: dict[str, TargetFuzzTelemetry] = {}
        self.merged_reps: dict[str, dict[str, Any]] = {}

        self._summary_mtime: int = 0
        self.campaign_summary: dict | None = None
        self.triage_metrics: dict | None = None
        self.target_metrics: dict | None = None
        self.triage_bench: dict | None = None
        self.findings: list[dict[str, Any]] = []
        self._finding_cache: dict[tuple[str, int, int], dict[str, Any]] = {}
        self.unreproduced_obs: list[dict[str, Any]] = []

    def poll_if_due(self, *, force: bool = False, min_interval: float = 0.5) -> None:
        now = time.monotonic()
        if not force and (now - self._last_poll) < min_interval:
            return
        self._last_poll = now
        self._poll_stage1()
        self._poll_stage2(now)
        self._poll_stage3()

    def _file_mtime(self, path: Path) -> int:
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return 0

    def _poll_stage1(self) -> None:
        out_dir = self.state.out_dir
        manifest_path = out_dir / "manifest.json"
        m_mt = self._file_mtime(manifest_path)
        if m_mt and m_mt != self._manifest_mtime:
            doc = _safe_load_json(manifest_path)
            if isinstance(doc, dict):
                self._manifest_doc = doc
                self._manifest_mtime = m_mt
                seeds_root = out_dir / "recon" / "seeds"
                for t in doc.get("targets") or ():
                    if isinstance(t, dict) and isinstance(t.get("id"), str):
                        tid = t["id"]
                        self._seed_counts[tid] = _count_files_in_dir(seeds_root / tid)

        reach_path = out_dir / "reachability.json"
        r_mt = self._file_mtime(reach_path)
        if r_mt and r_mt != self._reach_mtime:
            doc = _safe_load_json(reach_path)
            if isinstance(doc, dict):
                self._reach_doc = doc
                self._reach_mtime = r_mt

        nvram_path = out_dir / "nvram_defaults.json"
        n_mt = self._file_mtime(nvram_path)
        if n_mt and n_mt != self._nvram_mtime:
            doc = _safe_load_json(nvram_path)
            if isinstance(doc, dict):
                self._nvram_doc = doc
                self._nvram_mtime = n_mt

        dep_path = out_dir / "_diag" / "dep_graph.json"
        d_mt = self._file_mtime(dep_path)
        if d_mt and d_mt != self._dep_mtime:
            doc = _safe_load_json(dep_path)
            if isinstance(doc, dict):
                self._dep_doc = doc
                self._dep_mtime = d_mt

        b1_path = out_dir / "_diag" / "stage1_summary.json"
        b1_mt = self._file_mtime(b1_path)
        if b1_mt and b1_mt != self._b1sum_mtime:
            doc = _safe_load_json(b1_path)
            if isinstance(doc, dict):
                self._b1sum_doc = doc
                self._b1sum_mtime = b1_mt
                rroot = doc.get("rootfs_root")
                if isinstance(rroot, str) and rroot != self._rootfs_counted_path:
                    self._rootfs_counted_path = rroot
                    self._rootfs_file_count = _count_tree_files(Path(rroot))

    def _poll_stage2(self, now: float) -> None:
        out_dir = self.state.out_dir
        engine_runs = out_dir / "campaign" / "engine"

        tids = list(self.state.selected_targets)
        if engine_runs.is_dir():
            try:
                for p in sorted(engine_runs.iterdir(), key=lambda x: x.name):
                    if p.is_dir() and p.name not in tids:
                        tids.append(p.name)
            except OSError:
                pass

        for tid in tids:
            tel = self.targets.setdefault(tid, TargetFuzzTelemetry(tid=tid))
            tdir = engine_runs / tid

            mpath = tdir / "metrics.ndjson"
            try:
                size = mpath.stat().st_size
                if size < tel.metrics_offset:
                    tel.metrics_offset = 0
                    tel.metrics_partial = ""
                if size > tel.metrics_offset:
                    with open(mpath, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(tel.metrics_offset)
                        chunk = fh.read()
                        tel.metrics_offset = fh.tell()
                    data = tel.metrics_partial + chunk
                    lines = data.splitlines(keepends=True)
                    if lines and not lines[-1].endswith("\n"):
                        tel.metrics_partial = lines.pop()
                    else:
                        tel.metrics_partial = ""
                    for line in lines:
                        s = line.strip()
                        if not s:
                            continue
                        try:
                            hb = json.loads(s)
                        except ValueError:
                            continue
                        if not isinstance(hb, dict):
                            continue
                        if not tel.saw_heartbeat:
                            tel.saw_heartbeat = True
                            tel.first_hb_monotonic = now
                        tel.latest_ts = _safe_int(hb.get("ts"), tel.latest_ts)
                        tel.exec_s = _safe_float(hb.get("exec_s"), tel.exec_s)
                        tel.edges = _safe_int(hb.get("edges"), tel.edges)
                        tel.rss_mb = _safe_int(hb.get("rss_mb"), tel.rss_mb)
                        tel.peak_rss_mb = max(tel.peak_rss_mb, _safe_int(hb.get("peak_rss_mb"), 0))
                        if "total_execs" in hb and hb["total_execs"] is not None:
                            tel.total_execs = _safe_int(hb["total_execs"], tel.total_execs or 0)
                        if "corpus_count" in hb and hb["corpus_count"] is not None:
                            tel.corpus_count = _safe_int(hb["corpus_count"], tel.corpus_count or 0)
                        if isinstance(hb.get("oracles"), dict):
                            tel.oracles = {
                                k: _safe_int(v, 0) for k, v in hb["oracles"].items()
                            }
                        tel.exec_s_history.append(tel.exec_s)
                        tel.edges_history.append(float(tel.edges))
            except OSError:
                pass

            if tel.corpus_count is None and (now - tel.last_queue_check) >= 1.5:
                tel.last_queue_check = now
                q_count = _count_files_in_dir(tdir / "queue")
                if q_count > 0:
                    tel.corpus_count = q_count

            if tel.benchmark_summary is None:
                bsum_path = tdir / "benchmark_summary.json"
                if bsum_path.is_file():
                    bsum = _safe_load_json(bsum_path)
                    if isinstance(bsum, dict):
                        tel.benchmark_summary = bsum
                        tel.total_execs = _safe_int(bsum.get("total_execs"), tel.total_execs or 0)
                        tel.exec_s = _safe_float(bsum.get("exec_s"), tel.exec_s)
                        tel.edges = _safe_int(bsum.get("edges"), tel.edges)
                        tel.peak_rss_mb = max(tel.peak_rss_mb, _safe_int(bsum.get("peak_rss_mb"), 0))
                        if isinstance(bsum.get("oracles"), dict):
                            tel.oracles = {k: _safe_int(v, 0) for k, v in bsum["oracles"].items()}

            fr_dir = tdir / "findings_raw"
            if fr_dir.is_dir():
                try:
                    for sub in sorted(fr_dir.iterdir(), key=lambda p: p.name):
                        if not sub.is_dir() or sub.name in tel.seen_raw_ids:
                            continue
                        rf_path = sub / "raw_finding.json"
                        if not rf_path.is_file():
                            continue
                        rec = _safe_load_json(rf_path)
                        if isinstance(rec, dict):
                            tel.seen_raw_ids.add(sub.name)
                            tel.raw_findings.append(_summarize_raw_finding(rec, sub.name, tid))
                except OSError:
                    pass

        merged_dir = out_dir / "campaign" / "findings_raw"
        if merged_dir.is_dir():
            try:
                for sub in sorted(merged_dir.iterdir(), key=lambda p: p.name):
                    if not sub.is_dir() or sub.name in self.merged_reps:
                        continue
                    rf_path = sub / "raw_finding.json"
                    if not rf_path.is_file():
                        continue
                    rec = _safe_load_json(rf_path)
                    if isinstance(rec, dict):
                        self.merged_reps[sub.name] = _summarize_raw_finding(
                            rec, sub.name, str(rec.get("target_id") or "")
                        )
            except OSError:
                pass

    def _poll_stage3(self) -> None:
        triage_dir = self.state.out_dir / "triage"
        summary_path = triage_dir / "report" / "campaign_summary.json"
        s_mt = self._file_mtime(summary_path)
        if s_mt and s_mt != self._summary_mtime:
            doc = _safe_load_json(summary_path)
            if isinstance(doc, dict):
                self.campaign_summary = doc
                self._summary_mtime = s_mt
                tm = _safe_load_json(triage_dir / "report" / "triage_metrics.json")
                if isinstance(tm, dict):
                    self.triage_metrics = tm
                tgm = _safe_load_json(triage_dir / "report" / "target_metrics.json")
                if isinstance(tgm, dict):
                    self.target_metrics = tgm
                tb = _safe_load_json(triage_dir / "triage_bench.json")
                if isinstance(tb, dict):
                    self.triage_bench = tb
                uo = _safe_load_json(triage_dir / "unreproduced_observations.json")
                if isinstance(uo, dict) and isinstance(uo.get("observations"), list):
                    self.unreproduced_obs = uo["observations"]

        findings_dir = triage_dir / "findings"
        if findings_dir.is_dir():
            loaded: list[dict[str, Any]] = []
            fresh_cache: dict[tuple[str, int, int], dict[str, Any]] = {}
            try:
                for sub in sorted(findings_dir.iterdir(), key=lambda p: p.name):
                    if not sub.is_dir():
                        continue
                    fpath = sub / "finding.json"
                    try:
                        fstat = fpath.stat()
                    except OSError:
                        continue
                    key = (sub.name, fstat.st_mtime_ns, fstat.st_size)
                    cached = self._finding_cache.get(key)
                    if cached is None:
                        fdoc = _safe_load_json(fpath)
                        if not isinstance(fdoc, dict):
                            continue
                        ts_doc = _safe_load_json(sub / "taint_slice.json")
                        repro_text = ""
                        repro_path = sub / "repro.sh"
                        if repro_path.is_file():
                            try:
                                repro_text = repro_path.read_text(encoding="utf-8", errors="replace")
                            except OSError:
                                repro_text = ""
                        cached = {
                            "finding": fdoc,
                            "taint_slice": ts_doc if isinstance(ts_doc, dict) else None,
                            "repro_script_text": repro_text,
                            "dir": sub,
                        }
                    fresh_cache[key] = cached
                    loaded.append(cached)
            except OSError:
                pass
            self._finding_cache = fresh_cache
            self.findings = loaded

    def stage1_summary(self) -> dict[str, Any]:
        """Compute Recon metrics and target list (from manifest or live log fallback)."""
        log_lines = self.state.get_log_lines("stage1", limit=250)
        phase = "Waiting..."
        live_targets: list[dict[str, Any]] = []
        rootfs_path_from_log: str | None = None
        for ln in log_lines:
            m = _FOUND_TARGET_RE.search(ln)
            if m:
                tid, bpath, surfs = m.group(1), m.group(2), m.group(3)
                live_targets.append({
                    "id": tid,
                    "binary_path": bpath,
                    "surfaces_raw": surfs.strip(),
                    "harness_mode": None,
                    "arch": "?",
                    "endianness": "?",
                    "candidate_seams": [],
                })
                continue
            if "[stage1]" in ln:
                phase = ln.split("[stage1]", 1)[1].strip()
                if phase.startswith("rootfs root:"):
                    rootfs_path_from_log = phase.split("rootfs root:", 1)[1].strip()

        manifest = self._manifest_doc or self.state.manifest_doc
        targets: list[dict[str, Any]] = []
        if isinstance(manifest, dict) and isinstance(manifest.get("targets"), list):
            targets = [t for t in manifest["targets"] if isinstance(t, dict)]
        else:
            targets = live_targets

        mode_counts: Counter[str] = Counter()
        arch_counts: Counter[str] = Counter()
        for t in targets:
            mode_counts[t.get("harness_mode") or "unharnessed"] += 1
            arch = t.get("arch") or "?"
            end = t.get("endianness") or "?"
            if arch != "?":
                arch_counts[f"{arch}/{end}"] += 1

        reach_nodes = len((self._reach_doc or {}).get("nodes") or ())
        reach_edges = (self._reach_doc or {}).get("edges") or ()
        reach_edge_types = Counter(
            e.get("evidence_type") for e in reach_edges if isinstance(e, dict)
        )
        skipped = (self._b1sum_doc or {}).get("skipped_targets") or []
        return {
            "phase": phase,
            "rootfs_path": (self._b1sum_doc or {}).get("rootfs_root") or rootfs_path_from_log,
            "rootfs_files": self._rootfs_file_count,
            "elf_count": len(targets) + len(skipped),
            "target_count": len(targets),
            "fuzzable_count": sum(1 for t in targets if t.get("harness_mode") is not None),
            "skipped_count": len(skipped),
            "mode_counts": mode_counts,
            "arch_counts": arch_counts,
            "nvram_count": len(self._nvram_doc) if isinstance(self._nvram_doc, dict) else None,
            "reach_nodes": reach_nodes,
            "reach_edges": len(reach_edges),
            "reach_edge_types": reach_edge_types,
            "dep_graph": self._dep_doc,
            "stage1_summary": self._b1sum_doc,
            "targets": targets,
            "seed_counts": self._seed_counts,
            "manifest_ready": manifest is not None,
        }

    def stage2_kpis(self, snap: dict[str, Any]) -> dict[str, Any]:
        """Compute KPI aggregates across Fuzzer targets."""
        tstatus = snap["target_status"]
        active_workers = sum(1 for v in tstatus.values() if v.get("status") == "fuzzing")
        done_targets = sum(1 for v in tstatus.values() if v.get("status") in ("done", "warn"))
        total_targets = len(snap["selected_targets"]) or len(self.targets)

        live_exec_s = 0.0
        total_execs = 0
        total_edges = 0
        total_corpus = 0
        total_raw_findings = 0
        total_cpu_secs = 0.0
        total_boot_secs = 0.0
        max_boot: tuple[float, str] = (0.0, "")
        peak_rss_mb = 0
        ttff: tuple[float, int | None, str] | None = None
        seen_tids = list(dict.fromkeys(snap["selected_targets"] + list(self.targets.keys())))

        for tid in seen_tids:
            tel = self.targets.get(tid)
            if tel is None:
                continue
            st = tstatus.get(tid, {}).get("status")
            if st == "fuzzing":
                live_exec_s += tel.exec_s
            if tel.total_execs is not None:
                total_execs += tel.total_execs
            elif tel.exec_s > 0 and tel.latest_ts > 0:
                total_execs += int(round(tel.exec_s * tel.latest_ts))
            total_edges += tel.edges
            total_corpus += tel.corpus_count or 0
            n_rf = len(tel.raw_findings)
            total_raw_findings += n_rf
            peak_rss_mb = max(peak_rss_mb, tel.peak_rss_mb, tel.rss_mb)

            bsum = tel.benchmark_summary
            if isinstance(bsum, dict) and _safe_float(bsum.get("campaign_secs"), 0.0) > 0:
                total_cpu_secs += _safe_float(bsum.get("campaign_secs"), 0.0)
            elif tel.latest_ts > 0:
                total_cpu_secs += float(tel.latest_ts)
            if isinstance(bsum, dict):
                _boot = _safe_float(bsum.get("setup_secs"), 0.0)
                total_boot_secs += _boot
                if _boot > max_boot[0]:
                    max_boot = (_boot, tid)
            if isinstance(bsum, dict) and isinstance(bsum.get("first_finding"), dict):
                ff = bsum["first_finding"]
                el = _safe_float(ff.get("elapsed_secs"), -1.0)
                ex = _safe_int(ff.get("execs"), 0)
                if el >= 0 and (ttff is None or el < ttff[0]):
                    ttff = (el, ex, tid)
            elif tel.raw_findings:
                earliest = min(
                    (_safe_float(rf.get("timestamp_sec"), -1.0) for rf in tel.raw_findings),
                    default=-1.0,
                )
                if earliest >= 0 and (ttff is None or earliest < ttff[0]):
                    ttff = (earliest, None, tid)

        if active_workers == 0:
            stage2_st = snap["stages"].get("stage2")
            b2_wall = stage2_st.elapsed(time.monotonic()) if stage2_st else None
            if b2_wall and b2_wall > 0 and total_execs > 0:
                live_exec_s = total_execs / b2_wall
            else:
                live_exec_s = sum(
                    (self.targets[t].exec_s for t in seen_tids if t in self.targets),
                    0.0,
                )

        return {
            "active_workers": active_workers,
            "jobs": self.state.jobs,
            "done_targets": done_targets,
            "total_targets": total_targets,
            "exec_s": live_exec_s,
            "total_execs": total_execs,
            "unique_edges": total_edges,
            "cov_per_cpuh": (total_edges / (total_cpu_secs / 3600.0)) if total_cpu_secs > 0 else 0.0,
            "corpus_count": total_corpus,
            "raw_findings": total_raw_findings,
            "ttff": ttff,
            "peak_rss_mb": peak_rss_mb,
            "boot_secs_total": total_boot_secs,
            "boot_secs_max": max_boot,
        }


def _summarize_raw_finding(rec: dict, bundle_name: str, tid: str) -> dict[str, Any]:
    oracle = rec.get("oracle") or {}
    inputs = rec.get("inputs") or {}
    seam = rec.get("seam") or {}
    anchor = oracle.get("slice_anchor") or {}
    return {
        "raw_id": rec.get("raw_id") or bundle_name,
        "target_id": rec.get("target_id") or tid,
        "timestamp_sec": _safe_float(rec.get("timestamp_sec"), 0.0),
        "oracle_type": oracle.get("type") or "unknown",
        "fault_module": oracle.get("fault_module"),
        "fault_module_offset": oracle.get("fault_module_offset"),
        "fault_addr": oracle.get("fault_addr"),
        "access_type": oracle.get("access_type"),
        "write_value_tainted": oracle.get("write_value_tainted"),
        "detail": oracle.get("detail"),
        "payload_len": _safe_int(inputs.get("payload_len"), 0),
        "seam_symbol": seam.get("symbol"),
        "harness_mode": rec.get("harness_mode"),
        "free_pc": anchor.get("free_pc"),
        "alloc_pc": anchor.get("alloc_pc"),
        "loop_backedge_pc": anchor.get("loop_backedge_pc"),
        "loop_header_pc": anchor.get("loop_header_pc"),
    }


def _live_raw_signature(rf: dict[str, Any]) -> tuple:
    """ASLR-independent dedup key for a summarized raw finding.

    Mirrors orchestrator._finding_signature exactly so the TUI's live "unique"
    count agrees with the post-merge dedup representative count.
    """
    return (
        rf.get("oracle_type"),
        rf.get("fault_module"),
        rf.get("fault_module_offset"),
        rf.get("free_pc"),
        rf.get("alloc_pc"),
        rf.get("loop_backedge_pc"),
        rf.get("loop_header_pc"),
    )




class CockpitUI:
    """Renders the 3-view adaptive Rich cockpit and processes keyboard events."""

    def __init__(self, state: PipelineState, poller: TelemetryPoller, initial_width: int) -> None:
        self.state = state
        self.poller = poller
        self.active_view: int = 1
        self.auto_follow: bool = True
        self._last_stage: str = state.current_stage
        self.detail_open: dict[int, bool] = {
            1: False,
            2: initial_width >= 115,
            3: False,
        }
        self.cursor: dict[int, int] = {1: 0, 2: 0, 3: 0}
        self.detail_scroll: dict[int, int] = {1: 0, 2: 0, 3: 0}
        self._stage3_detail_max_scroll: int = 0
        self.log_mode: str = "auto"
        self.confirm_abort: bool = False
        self._user_moved_stage2_cursor: bool = False

    def sync_auto_follow(self, current_stage: str) -> None:
        if current_stage != self._last_stage:
            self._last_stage = current_stage
            if self.auto_follow and current_stage in STAGE_TO_VIEW:
                self.active_view = STAGE_TO_VIEW[current_stage]

    def effective_log_source(self, snap: dict[str, Any]) -> tuple[str, str]:
        """Return (buffer_key, human_label) for the currently selected log tail."""
        mode = self.log_mode
        if mode == "auto":
            st = snap["current_stage"]
            if self.active_view == 1:
                mode = "engine_build" if st == "build" else "stage1"
            elif self.active_view == 2:
                mode = "stage2"
            else:
                if st == "check_output" or (snap["check_output_rc"] is not None):
                    mode = "check_output"
                elif st == "merge":
                    mode = "orchestrator"
                else:
                    mode = "stage3"

        if mode == "stage2":
            tid = self._selected_or_active_stage2_tid(snap)
            if tid:
                return f"stage2:{tid}", f"stage2_{tid}.log"
            return "orchestrator", "stage2 (pending)"

        labels = {
            "orchestrator": "orchestrator.log",
            "engine_build": "engine_build.log",
            "stage1": "stage1.log",
            "stage3": "stage3.log",
            "check_output": "check_output.log",
        }
        return mode, labels.get(mode, f"{mode}.log")

    def _selected_or_active_stage2_tid(self, snap: dict[str, Any]) -> str | None:
        tids = self._stage2_target_list(snap)
        if not self._user_moved_stage2_cursor:
            for tid, info in snap["target_status"].items():
                if info.get("status") == "fuzzing":
                    return tid
        if tids:
            idx = max(0, min(self.cursor[2], len(tids) - 1))
            return tids[idx]
        for tid, info in snap["target_status"].items():
            if info.get("status") == "fuzzing":
                return tid
        return None

    def _stage2_target_list(self, snap: dict[str, Any]) -> list[str]:
        tids = list(snap["selected_targets"])
        for tid in self.poller.targets:
            if tid not in tids:
                tids.append(tid)
        return tids

    def handle_key(self, key: str, snap: dict[str, Any]) -> str:
        """Process a single decoded key event; return action tag."""
        if self.confirm_abort:
            if key in ("y", "Y"):
                return "ABORT_CONFIRMED"
            self.confirm_abort = False
            return "REDRAW"

        if key in ("q", "Q"):
            if snap["finished"]:
                return "EXIT_COMPLETE"
            self.confirm_abort = True
            return "REDRAW"

        if key in ("1", "2", "3"):
            self.active_view = int(key)
            self.auto_follow = False
            return "REDRAW"

        if key in ("a", "A"):
            self.auto_follow = not self.auto_follow
            if self.auto_follow:
                self.active_view = STAGE_TO_VIEW.get(snap["current_stage"], self.active_view)
            return "REDRAW"

        if key in ("j", "DOWN"):
            self.cursor[self.active_view] += 1
            self.detail_scroll[self.active_view] = 0
            if self.active_view == 2:
                self._user_moved_stage2_cursor = True
            return "REDRAW"

        if key in ("k", "UP"):
            self.cursor[self.active_view] = max(0, self.cursor[self.active_view] - 1)
            self.detail_scroll[self.active_view] = 0
            if self.active_view == 2:
                self._user_moved_stage2_cursor = True
            return "REDRAW"

        card_scrollable = (
            self.active_view == 3
            and self.detail_open[3]
            and self._stage3_detail_max_scroll > 0
        )
        if key == "PGDN":
            if card_scrollable:
                self.detail_scroll[3] = min(
                    self._stage3_detail_max_scroll, self.detail_scroll[3] + 5
                )
            else:
                self.cursor[self.active_view] += 5
            return "REDRAW"

        if key == "PGUP":
            if card_scrollable:
                self.detail_scroll[3] = max(0, self.detail_scroll[3] - 5)
            else:
                self.cursor[self.active_view] = max(0, self.cursor[self.active_view] - 5)
            return "REDRAW"

        if key == "ENTER":
            self.detail_open[self.active_view] = not self.detail_open[self.active_view]
            self.detail_scroll[self.active_view] = 0
            return "REDRAW"

        if key in ("s", "S"):
            if self.active_view == 2 and snap["current_stage"] == "stage2":
                tid = self._selected_or_active_stage2_tid(snap)
                if tid is not None:
                    t_info = snap["target_status"].get(tid, {})
                    if t_info.get("status") == "fuzzing":
                        self.state.request_skip_target(tid)
                        return "REDRAW"
            return "NOOP"

        if key in ("l", "L"):
            buf_key, _ = self.effective_log_source(snap)
            cur_mode = "stage2" if buf_key.startswith("stage2:") else buf_key
            try:
                pos = LOG_CYCLE_ORDER.index(cur_mode)
                self.log_mode = LOG_CYCLE_ORDER[(pos + 1) % len(LOG_CYCLE_ORDER)]
            except ValueError:
                self.log_mode = LOG_CYCLE_ORDER[0]
            return "REDRAW"

        return "NOOP"

    def render(self, width: int, height: int) -> Layout:
        """Build the full-screen adaptive Rich Layout for the given terminal dimensions."""
        snap = self.state.snapshot()
        self.sync_auto_follow(snap["current_stage"])
        now = snap["ended_at"] or time.monotonic()

        compact = width < 105 or height < 28
        hdr_h = 4 if height >= 22 else 3
        ftr_h = 1
        body_avail = max(8, height - hdr_h - ftr_h)
        log_h = 4 if height < 24 else (5 if height < 30 else 7)
        kpi_h = 3 if height >= 20 else 2
        if kpi_h + log_h + 4 > body_avail:
            log_h = max(3, body_avail - kpi_h - 4)

        root = Layout(name="root")
        root.split_column(
            Layout(name="header", size=hdr_h),
            Layout(name="body", ratio=1, minimum_size=6),
            Layout(name="footer", size=ftr_h),
        )

        root["header"].update(self._render_header(snap, now, width))

        body = root["body"]
        body.split_column(
            Layout(name="kpi", size=kpi_h),
            Layout(name="main", ratio=1, minimum_size=4),
            Layout(name="log", size=log_h),
        )

        if self.active_view == 1:
            self._populate_view_stage1(body, snap, width, height, compact)
        elif self.active_view == 2:
            self._populate_view_stage2(body, snap, width, height, compact)
        else:
            self._populate_view_stage3(body, snap, width, height, compact)

        body["log"].update(self._render_log_pane(snap, max(1, log_h - 2)))
        root["footer"].update(self._render_footer(snap, width))
        return root

    def _render_header(self, snap: dict[str, Any], now: float, width: int) -> Panel:
        elapsed = format_duration(now - self.state.started_at)
        cores = self.state.cpu_cores
        ram = f"{self.state.ram_gib:.1f}G" if self.state.ram_gib > 0 else "?G"

        top = Text()
        top.append(" Firmware Fuzzing Pipeline", style="bold bright_cyan")
        top.append("  ", style="")
        top.append(self.state.firmware_name[:28], style="bold yellow")
        top.append(f"  {cores}C/{ram}", style="cyan")
        top.append(f"  ⏱ {elapsed}", style="bold white")

        stepper = Text(" ")
        stages = snap["stages"]
        for idx, (k, label) in enumerate(STAGES):
            if idx > 0:
                stepper.append(" › " if width >= 96 else "›", style="dim")
            st = stages[k]
            short_lbl = {
                "build": "Build",
                "stage1": "B1:Recon",
                "stage2": "B2:Fuzz",
                "merge": "Merge",
                "stage3": "B3:Triage",
                "check_output": "Check",
            }[k] if width < 105 else label
            if st.status == "done":
                stepper.append(f"✓ {short_lbl}", style="bold green")
            elif st.status == "active":
                el = st.elapsed(now)
                t_str = f" {format_duration(el)}" if (el is not None and width >= 90) else ""
                stepper.append(f"▶ {short_lbl}{t_str}", style="bold bright_cyan")
            elif st.status == "failed":
                stepper.append(f"✗ {short_lbl}", style="bold red")
            else:
                stepper.append(f"· {short_lbl}", style="dim")

        return Panel(
            Group(top, stepper),
            box=box.ROUNDED,
            border_style="bright_blue",
            padding=(0, 0),
        )

    def _render_footer(self, snap: dict[str, Any], width: int) -> Text:
        if self.confirm_abort:
            bar = Text(" Abort pipeline? [y/N] ", style="bold white on red")
            bar.append(" Press 'y' to terminate active subprocesses and exit, any other key to cancel.", style="bold yellow")
            return bar

        bar = Text()
        for num, name in ((1, "Recon"), (2, "Fuzz"), (3, "Triage")):
            style = "bold black on cyan" if self.active_view == num else "bold cyan"
            bar.append(f"[{num}]{name}", style=style)
            bar.append(" ")
        auto_style = "bold green" if self.auto_follow else "dim"
        bar.append(f"[a]Auto:{'ON' if self.auto_follow else 'OFF'} ", style=auto_style)
        if width >= 88:
            bar.append("[j/k/↑↓]Nav [Enter]Detail [l]Log ", style="white")
        else:
            bar.append("[jk]Nav [↵]Det [l]Log ", style="white")
        if snap["finished"]:
            done_txt = (
                " ✓ PIPELINE COMPLETE — press [q] to exit "
                if width >= 100
                else " ✓ DONE [q]exit "
            )
            bar.append(done_txt, style="bold black on green")
        else:
            if self.active_view == 2 and snap["current_stage"] == "stage2":
                bar.append("[s]Skip ", style="bold yellow")
            bar.append("[q]Abort", style="bold red")
        return bar

    def _render_log_pane(self, snap: dict[str, Any], max_lines: int) -> Panel:
        buf_key, label = self.effective_log_source(snap)
        lines = self.state.get_log_lines(buf_key, limit=max(1, max_lines))
        mode_tag = f"auto→{label}" if self.log_mode == "auto" else label
        body = Text("\n".join(lines)) if lines else Text("(waiting for log output...)", style="dim")
        return Panel(
            body,
            title=f"[bold]Log Tail[/] [cyan]({mode_tag})[/] [dim]press l to cycle[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="dim white",
            padding=(0, 1),
        )


    def _populate_view_stage1(
        self,
        body: Layout,
        snap: dict[str, Any],
        width: int,
        height: int,
        compact: bool,
    ) -> None:
        b1 = self.poller.stage1_summary()
        targets = b1["targets"]
        if targets:
            self.cursor[1] = max(0, min(self.cursor[1], len(targets) - 1))
        else:
            self.cursor[1] = 0

        modes = b1["mode_counts"]
        arches = ", ".join(f"{k}:{v}" for k, v in b1["arch_counts"].most_common(3)) or "pending"
        rf_str = format_num(b1["rootfs_files"], compact=True) if b1["rootfs_files"] is not None else "..."
        nvram_str = format_num(b1["nvram_count"]) if b1["nvram_count"] is not None else "-"
        dep = b1["dep_graph"] or {}
        edge_str = (
            f"{b1['reach_edges']} (dt:{dep.get('dt_needed_edge_count', '-')} "
            f"mb:{dep.get('mode_b_edge_count', '-')} ipc:{dep.get('ipc_nvram_edge_count', '-')})"
            if b1["reach_edges"] or dep
            else "-"
        )
        strip = Text()
        strip.append("Phase: ", style="bold cyan")
        strip.append(b1["phase"][: max(20, width - 30)], style="white")
        strip.append("\n")
        strip.append(
            f"Rootfs:{rf_str}  ELFs:{b1['elf_count']}  Targets:{b1['target_count']} "
            f"(fuzz:{b1['fuzzable_count']})  Modes[d:{modes['daemon_boundary_snapshot']} "
            f"lib:{modes['library_dlopen_trampoline']} cgi:{modes['cgi']}]  "
            f"Arch:{arches}  NVRAM:{nvram_str}  Edges:{edge_str}",
            style="dim white" if compact else "white",
        )
        body["kpi"].update(Panel(strip, box=box.ROUNDED, border_style="cyan", padding=(0, 1)))

        detail_on = self.detail_open[1]
        selected_target = targets[self.cursor[1]] if targets else None

        if detail_on and width < 115:
            body["main"].update(self._render_stage1_inspector(selected_target, b1))
            return

        tbl_panel = self._render_stage1_table(targets, self.cursor[1], width, height)
        if detail_on and width >= 115:
            body["main"].split_row(
                Layout(tbl_panel, ratio=3, minimum_size=45),
                Layout(self._render_stage1_inspector(selected_target, b1), ratio=2, minimum_size=35),
            )
        else:
            body["main"].update(tbl_panel)

    def _render_stage1_table(
        self,
        targets: list[dict[str, Any]],
        cursor_idx: int,
        width: int,
        height: int,
    ) -> Panel:
        table = Table(expand=True, box=box.SIMPLE_HEAD, pad_edge=False, show_edge=False)
        table.add_column("", width=2, no_wrap=True)
        table.add_column("Target ID", style="bold", no_wrap=True, max_width=24)
        table.add_column("Mode", no_wrap=True, width=8)
        if width >= 92:
            table.add_column("Arch", no_wrap=True, width=10)
        table.add_column("Surfaces", max_width=22 if width < 105 else 30, no_wrap=True)
        table.add_column("Seams", justify="right", width=5, no_wrap=True)
        if width >= 100:
            table.add_column("Binary", style="dim", no_wrap=True)

        max_rows = max(3, height - 17)
        start = max(0, min(cursor_idx - max_rows // 2, max(0, len(targets) - max_rows)))
        window = targets[start : start + max_rows]

        for offset, t in enumerate(window):
            idx = start + offset
            is_sel = idx == cursor_idx
            mark = Text("▶", style="bold bright_cyan") if is_sel else Text(" ")
            row_style = "on grey19" if is_sel else ""
            surfs = t.get("surfaces")
            surf_str = ",".join(surfs) if isinstance(surfs, list) else (t.get("surfaces_raw") or "-")
            seams_cnt = str(len(t.get("candidate_seams") or ()))
            row: list[Any] = [
                mark,
                str(t.get("id") or "?"),
                short_mode(t.get("harness_mode")),
            ]
            if width >= 92:
                arch_str = f"{t.get('arch', '?')}/{str(t.get('endianness', '?'))[:2]}"
                row.append(arch_str)
            row.extend([surf_str, seams_cnt])
            if width >= 100:
                row.append(str(t.get("binary_path") or "-"))
            table.add_row(*row, style=row_style)

        if not targets:
            content: Any = Text("Scanning firmware rootfs and cataloging ELF targets...", style="dim")
        else:
            content = table
        pos_str = f" [{cursor_idx + 1}/{len(targets)}]" if targets else ""
        return Panel(
            content,
            title=f"[bold]Recon Targets{pos_str}[/] [dim](Enter: toggle seam inspector)[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="blue",
            padding=(0, 1),
        )

    def _render_stage1_inspector(
        self,
        target: dict[str, Any] | None,
        b1: dict[str, Any],
    ) -> Panel:
        if target is None:
            return Panel(
                Text("No target selected.", style="dim"),
                title="[bold]Seam / Surface Inspector[/]",
                box=box.ROUNDED,
                border_style="cyan",
            )
        tid = str(target.get("id") or "?")
        lines: list[Text] = []
        t1 = Text()
        t1.append(f"{tid}", style="bold bright_cyan")
        t1.append(f"  {target.get('binary_path', '-')}", style="white")
        lines.append(t1)

        meta = (
            f"Arch: {target.get('arch', '?')}/{target.get('endianness', '?')} ({target.get('bits', '?')}-bit)  "
            f"Libc: {target.get('libc_flavor', '?')}  Static: {target.get('is_static', '?')}  "
            f"PIE: {target.get('is_pie', '?')}  MT: {target.get('is_multithreaded', '?')}"
        )
        lines.append(Text(meta, style="cyan"))
        lines.append(
            Text(
                f"Mode: {target.get('harness_mode') or 'unharnessed'}  "
                f"Trigger: {target.get('snapshot_trigger') or '-'}  "
                f"Seeds: {b1['seed_counts'].get(tid, 0)}",
                style="white",
            )
        )
        surfs = target.get("surfaces")
        lines.append(
            Text(
                f"Surfaces: {', '.join(surfs) if isinstance(surfs, list) else (target.get('surfaces_raw') or 'none')}",
                style="yellow",
            )
        )

        seams = target.get("candidate_seams") or []
        lines.append(Text(f"Candidate Seams ({len(seams)}):", style="bold white"))
        for seam in seams[:5]:
            lines.append(
                Text(
                    f"  • {seam.get('symbol')}  [{seam.get('start_rva') or '?'}..{seam.get('end_rva') or '?'}] "
                    f"({seam.get('resolves_in') or '?'}) ptr={seam.get('input_ptr_reg') or '-'} "
                    f"len={seam.get('input_len_reg') or '-'}",
                    style="green",
                )
            )
        if not seams:
            lines.append(Text("  (none)", style="dim"))

        alloc = target.get("allocator_hooks") or {}
        if alloc:
            lines.append(
                Text(
                    f"Allocator: {alloc.get('confidence')} ({alloc.get('hook_target') or '-'}) "
                    f"malloc={alloc.get('malloc_rva')} free={alloc.get('free_rva')}",
                    style="magenta",
                )
            )
        nvram = target.get("nvram_hooks") or {}
        if nvram:
            lines.append(
                Text(
                    f"NVRAM Hooks: {nvram.get('resolves_in') or '-'} "
                    f"get={nvram.get('nvram_get_rva') or nvram.get('nvram_safe_get_rva')}",
                    style="dim white",
                )
            )

        return Panel(
            Group(*lines),
            title="[bold]Seam & Surface Inspector[/] [dim](Enter: back/close)[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="cyan",
            padding=(0, 1),
        )


    def _populate_view_stage2(
        self,
        body: Layout,
        snap: dict[str, Any],
        width: int,
        height: int,
        compact: bool,
    ) -> None:
        kpis = self.poller.stage2_kpis(snap)
        tids = self._stage2_target_list(snap)
        if tids:
            self.cursor[2] = max(0, min(self.cursor[2], len(tids) - 1))
        else:
            self.cursor[2] = 0

        ttff = kpis["ttff"]
        if ttff is not None:
            ex_part = f"/{format_num(ttff[1], compact=True)}ex" if ttff[1] is not None else ""
            ttff_str = f"{ttff[0]:.1f}s{ex_part} ({ttff[2]})"
        else:
            ttff_str = "none"

        kpi_text = Text()
        kpi_text.append(f" Workers:{kpis['active_workers']}/{kpis['jobs']} ", style="bold white")
        kpi_text.append(f"({kpis['done_targets']}/{kpis['total_targets']} tgts)  ", style="dim")
        kpi_text.append(f"Exec/s:{format_num(kpis['exec_s'], compact=True)}  ", style="bold bright_cyan")
        kpi_text.append(f"Execs:{format_num(kpis['total_execs'], compact=True)}  ", style="white")
        kpi_text.append(f"Edges:{format_num(kpis['unique_edges'], compact=True)}  ", style="green")
        kpi_text.append(f"Cov/CPUh:{format_num(kpis['cov_per_cpuh'], compact=True)}  ", style="bold green")
        kpi_text.append(f"Corpus:{format_num(kpis['corpus_count'], compact=True)}\n", style="cyan")
        kpi_text.append(f"Total Crashes:{kpis['raw_findings']}  ", style="bold red" if kpis["raw_findings"] else "white")
        kpi_text.append(f"TTFC:{ttff_str}  ", style="yellow")
        kpi_text.append(f"Peak RSS:{kpis['peak_rss_mb']} MiB", style="magenta")
        body["kpi"].update(Panel(kpi_text, box=box.ROUNDED, border_style="cyan", padding=(0, 1)))

        detail_on = self.detail_open[2]
        selected_tid = tids[self.cursor[2]] if tids else None

        if detail_on and width < 115:
            body["main"].update(self._render_stage2_inspector(selected_tid, snap, width - 4, height))
            return

        tbl_panel = self._render_stage2_table(tids, snap, self.cursor[2], width, height)
        if detail_on and width >= 115:
            insp_w = max(36, (width * 2) // 5 - 4)
            body["main"].split_row(
                Layout(tbl_panel, ratio=3, minimum_size=45),
                Layout(self._render_stage2_inspector(selected_tid, snap, insp_w, height), ratio=2, minimum_size=36),
            )
        else:
            body["main"].update(tbl_panel)

    def _live_findings_counts(self) -> tuple[int, int]:
        """(total raw findings, unique findings) across all targets, live.

        Total is every raw crash seen so far; unique collapses them by the same
        ASLR-independent faulting-instruction signature the orchestrator dedups
        on, so the live unique count tracks the eventual dedup representatives.
        """
        total = 0
        sigs: set[tuple] = set()
        for tel in self.poller.targets.values():
            for rf in tel.raw_findings:
                total += 1
                sigs.add(_live_raw_signature(rf))
        return total, len(sigs)

    def _findings_metric_text(self, total: int, unique: int) -> Text:
        """Compact 'Findings: N total · M unique' readout for a panel subtitle."""
        t = Text()
        t.append("Findings: ", style="bold white")
        t.append(f"{total} total", style="bold red" if total else "dim")
        t.append(" · ", style="dim")
        t.append(f"{unique} unique", style="bold yellow" if unique else "dim")
        return t

    def _render_stage2_table(
        self,
        tids: list[str],
        snap: dict[str, Any],
        cursor_idx: int,
        width: int,
        height: int,
    ) -> Panel:
        table = Table(expand=True, box=box.SIMPLE_HEAD, pad_edge=False, show_edge=False)
        table.add_column("", width=2, no_wrap=True)
        table.add_column("Target", style="bold", no_wrap=True, max_width=22)
        table.add_column("State", no_wrap=True, width=8)
        table.add_column("Boot", justify="right", no_wrap=True, width=6)
        table.add_column("Fuzz", justify="right", no_wrap=True, width=9)
        table.add_column("Exec/s", justify="right", no_wrap=True, width=8)
        if width >= 92:
            table.add_column("Execs", justify="right", no_wrap=True, width=8)
        table.add_column("Edges", justify="right", no_wrap=True, width=7)
        table.add_column("Raw", justify="right", no_wrap=True, width=4)
        if width >= 100:
            table.add_column("RSS", justify="right", no_wrap=True, width=6)

        now = time.monotonic()
        max_rows = max(3, height - 17)
        start = max(0, min(cursor_idx - max_rows // 2, max(0, len(tids) - max_rows)))
        window = tids[start : start + max_rows]

        for offset, tid in enumerate(window):
            idx = start + offset
            is_sel = idx == cursor_idx
            mark = Text("▶", style="bold bright_cyan") if is_sel else Text(" ")
            row_style = "on grey19" if is_sel else ""

            tinfo = snap["target_status"].get(tid, {})
            st = tinfo.get("status", "queued")
            tel = self.poller.targets.get(tid)

            st_text = {
                "fuzzing": Text("FUZZING", style="bold bright_cyan"),
                "done": Text("DONE", style="bold green"),
                "warn": Text("FAILED", style="bold red"),
                "queued": Text("QUEUED", style="dim"),
            }.get(st, Text(st.upper(), style="white"))

            boot_str = "-"
            if st == "fuzzing" and tinfo.get("started_at") is not None:
                wall = now - tinfo["started_at"]
                if tel and tel.saw_heartbeat:
                    if tel.first_hb_monotonic is not None:
                        boot_el = max(0.0, tel.first_hb_monotonic - tinfo["started_at"])
                        fuzz_el = min(
                            max(0.0, now - tel.first_hb_monotonic),
                            float(self.state.fuzz_budget),
                        )
                    else:
                        boot_el = max(0.0, wall - float(tel.latest_ts))
                        fuzz_el = float(tel.latest_ts)
                    time_str = f"{int(fuzz_el)}/{self.state.fuzz_budget}s"
                    boot_str = f"{int(round(boot_el))}s"
                else:
                    time_str = f"0/{self.state.fuzz_budget}s"
                    boot_str = f"{int(wall)}s"
            elif tel and tel.benchmark_summary:
                csec = _safe_float(tel.benchmark_summary.get("campaign_secs"), 0.0)
                bsec = _safe_float(tel.benchmark_summary.get("setup_secs"), 0.0)
                time_str = f"{int(round(csec))}/{self.state.fuzz_budget}s"
                boot_str = f"{int(round(bsec))}s"
            elif tel and tel.latest_ts > 0:
                time_str = f"{tel.latest_ts}/{self.state.fuzz_budget}s"
            else:
                time_str = f"-/{self.state.fuzz_budget}s"

            ex_s = format_num(tel.exec_s, compact=True) if tel and (tel.exec_s > 0 or st != "queued") else "-"
            ex_total = (
                format_num(tel.total_execs, compact=True)
                if tel and tel.total_execs is not None
                else ("~" + format_num(int(tel.exec_s * tel.latest_ts), compact=True) if tel and tel.exec_s > 0 and tel.latest_ts > 0 else "-")
            )
            edges_str = format_num(tel.edges, compact=True) if tel else "-"
            raw_cnt = len(tel.raw_findings) if tel else 0
            raw_text = Text(str(raw_cnt), style="bold red" if raw_cnt > 0 else "dim")
            rss_str = f"{tel.rss_mb or tel.peak_rss_mb}M" if tel and (tel.rss_mb or tel.peak_rss_mb) else "-"

            row: list[Any] = [mark, tid, st_text, boot_str, time_str, ex_s]
            if width >= 92:
                row.append(ex_total)
            row.extend([edges_str, raw_text])
            if width >= 100:
                row.append(rss_str)
            table.add_row(*row, style=row_style)

        content: Any = table if tids else Text("Waiting for Recon target selection...", style="dim")
        pos_str = f" [{cursor_idx + 1}/{len(tids)}]" if tids else ""
        f_total, f_unique = self._live_findings_counts()
        return Panel(
            content,
            title=f"[bold]Fuzzer Target Progress{pos_str}[/] [dim](Enter: toggle inspector)[/]",
            title_align="left",
            subtitle=self._findings_metric_text(f_total, f_unique),
            subtitle_align="right",
            box=box.ROUNDED,
            border_style="blue",
            padding=(0, 1),
        )

    def _render_stage2_inspector(
        self,
        tid: str | None,
        snap: dict[str, Any],
        panel_width: int,
        height: int,
    ) -> Panel:
        if not tid:
            return Panel(
                Text("No target selected.", style="dim"),
                title="[bold]Target Fuzz Inspector[/]",
                box=box.ROUNDED,
                border_style="cyan",
            )

        tel = self.poller.targets.get(tid) or TargetFuzzTelemetry(tid=tid)
        manifest = self.poller._manifest_doc or self.state.manifest_doc or {}
        t_cfg = next(
            (t for t in (manifest.get("targets") or ()) if isinstance(t, dict) and t.get("id") == tid),
            {},
        )
        seams = t_cfg.get("candidate_seams") or []
        seam_sym = seams[0].get("symbol") if seams and isinstance(seams[0], dict) else "-"
        mode = t_cfg.get("harness_mode") or "-"
        arch = f"{t_cfg.get('arch', '?')}/{t_cfg.get('endianness', '?')}"

        lines: list[Any] = []
        hdr = Text()
        hdr.append(f"{tid}", style="bold bright_cyan")
        hdr.append(f"  mode={short_mode(mode)}  seam={seam_sym}  {arch}", style="white")
        lines.append(hdr)

        tinfo = snap["target_status"].get(tid, {})
        if tinfo.get("status") == "warn":
            why = tinfo.get("reason") or "engine exit (see per-target log)"
            wl = Text()
            wl.append(f"NOT FUZZED (rc={tinfo.get('rc')}): ", style="bold yellow")
            wl.append(str(why), style="yellow")
            lines.append(wl)

        o_line = Text("Oracles: ", style="bold white")
        compact_insp = height < 28 or panel_width < 52
        short_oracle_lbls = {
            "stack": "Stk",
            "alloc": "Alc",
            "loop_dos": "DoS",
            "oom": "OOM",
            "info_leak": "Lnk",
            "signal": "Sig",
        }
        for key, lbl in ORACLE_KEYS:
            cnt = tel.oracles.get(key, 0)
            show_lbl = short_oracle_lbls[key] if compact_insp else lbl
            o_line.append(f"{show_lbl}:", style="dim" if cnt == 0 else "bold white")
            o_line.append(f"{cnt} ", style="bold red" if cnt > 0 else "dim")
        lines.append(o_line)

        spark_h = 2 if height >= 32 else 1
        spark_w = max(12, min(32, panel_width - 18))
        ex_rows = render_sparkline(list(tel.exec_s_history), spark_w, height=spark_h, style="bright_cyan")
        ed_rows = render_sparkline(list(tel.edges_history), spark_w, height=spark_h, style="green")

        ex_lbl = f"exec/s ({format_num(tel.exec_s, compact=True)})"
        ed_lbl = f"edges  ({format_num(tel.edges, compact=True)})"
        for i, row in enumerate(ex_rows):
            t = Text()
            t.append(f"{ex_lbl:<16} " if i == 0 else " " * 17, style="cyan")
            t.append_text(row)
            lines.append(t)
        for i, row in enumerate(ed_rows):
            t = Text()
            t.append(f"{ed_lbl:<16} " if i == 0 else " " * 17, style="green")
            t.append_text(row)
            lines.append(t)

        tgt_ttfc: tuple[float, int | None] | None = None
        bsum = tel.benchmark_summary
        if isinstance(bsum, dict) and isinstance(bsum.get("first_finding"), dict):
            _el = _safe_float(bsum["first_finding"].get("elapsed_secs"), -1.0)
            if _el >= 0:
                tgt_ttfc = (_el, _safe_int(bsum["first_finding"].get("execs"), 0) or None)
        if tgt_ttfc is None and tel.raw_findings:
            _earliest = min(
                (_safe_float(rf.get("timestamp_sec"), -1.0) for rf in tel.raw_findings),
                default=-1.0,
            )
            if _earliest >= 0:
                tgt_ttfc = (_earliest, None)
        tt = Text("TTFC:   ", style="bold white")
        if tgt_ttfc is not None:
            tt.append(f"{tgt_ttfc[0]:.2f}s", style="bold yellow")
            if tgt_ttfc[1] is not None:
                tt.append(f" ({format_num(tgt_ttfc[1])} execs)", style="yellow")
        else:
            tt.append("no crash yet", style="dim")
        lines.append(tt)

        feed_cap = 4 if height >= 30 else 1
        if height >= 28:
            lines.append(Text(f"Live Raw Findings ({len(tel.raw_findings)}):", style="bold white"))
        if tel.raw_findings:
            for rf in tel.raw_findings[-feed_cap:][::-1]:
                loc = (
                    f"{rf['fault_module']}+{rf['fault_module_offset']}"
                    if rf.get("fault_module")
                    else (rf.get("fault_addr") or "-")
                )
                prefix = f"Raw ({len(tel.raw_findings)}): " if height < 28 else "  • "
                lines.append(
                    Text(
                        f"{prefix}{rf['raw_id']} {short_oracle(rf['oracle_type'])} "
                        f"@ {loc} ({rf['payload_len']}B, t={rf['timestamp_sec']:.0f}s)",
                        style="red",
                    )
                )
        else:
            lines.append(Text("  (no raw findings yet)" if height >= 28 else "Raw (0): none yet", style="dim"))

        return Panel(
            Group(*lines),
            title="[bold]Target Inspector (Oracles / Sparklines)[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="cyan",
            padding=(0, 1),
        )


    def _populate_view_stage3(
        self,
        body: Layout,
        snap: dict[str, Any],
        width: int,
        height: int,
        compact: bool,
    ) -> None:
        raw_total = sum(len(t.raw_findings) for t in self.poller.targets.values())
        merged_count = snap["merged_count"] if snap["merged_count"] is not None else len(self.poller.merged_reps)
        findings = self.poller.findings
        csum = self.poller.campaign_summary
        confirmed = _safe_int(csum.get("findings"), len(findings)) if isinstance(csum, dict) else len(findings)

        b3_lines = self.state.get_log_lines("stage3", limit=200)
        b3_phase = "Waiting for Triage..."
        active_eid: str | None = None
        done_eids: set[str] = set()
        for ln in b3_lines:
            if "[stage3]" in ln:
                b3_phase = ln.split("[stage3]", 1)[1].strip()
                m = _STAGE3_EVENT_RE.search(ln)
                if m:
                    active_eid = m.group(3)
                    if ": replay " in active_eid:
                        done_eids.add(active_eid.split(":", 1)[0].strip())

        chk_rc = snap["check_output_rc"]
        if snap["stages"]["check_output"].status == "active":
            chk_str, chk_style = "RUNNING", "bold bright_cyan"
        elif chk_rc is None:
            chk_str, chk_style = "PENDING", "dim"
        elif chk_rc == 0:
            chk_str, chk_style = f"PASS (rc=0{' --strict' if self.state.strict else ''})", "bold green"
        else:
            chk_str, chk_style = f"FAIL (rc={chk_rc})", "bold red"

        kpi = Text()
        kpi.append("Funnel: ", style="bold cyan")
        kpi.append(f"raw {raw_total}", style="white")
        kpi.append(" → ", style="dim")
        kpi.append(f"dedup reps {merged_count}", style="yellow")
        kpi.append(" → ", style="dim")
        kpi.append(f"triaged {confirmed}", style="bold green" if confirmed else "white")
        if isinstance(csum, dict) and merged_count > 0:
            stable = _safe_int(snap.get("confirmed_count"), confirmed)
            fp_pub = max(0.0, (merged_count - confirmed) / merged_count) * 100.0
            fp_repro = max(0.0, (merged_count - stable) / merged_count) * 100.0
            kpi.append(f"   FP(pub) {fp_pub:.0f}%", style="bold red" if fp_pub >= 50 else "yellow")
            kpi.append(f"  FP(repro) {fp_repro:.0f}%", style="bold red" if fp_repro >= 50 else "yellow")
        rp = reachability_precision(findings)
        if rp is not None:
            rp_pct = (rp[0] / rp[1]) * 100.0
            kpi.append(
                f"  Reach-prec {rp_pct:.0f}% ({rp[0]}/{rp[1]})",
                style="green" if rp_pct >= 50 else "yellow",
            )
        kpi.append("   check-output: ", style="bold white")
        kpi.append(chk_str, style=chk_style)
        kpi.append("\n")
        kpi.append("Triage: ", style="bold cyan")
        kpi.append(b3_phase[: max(20, width - 15)], style="white")
        body["kpi"].update(Panel(kpi, box=box.ROUNDED, border_style="cyan", padding=(0, 1)))

        items_ready = bool(findings) or (self.poller.campaign_summary is not None)
        obs = self.poller.unreproduced_obs if items_ready else []
        rep_items = sorted(self.poller.merged_reps.values(), key=lambda x: x["raw_id"])
        row_count = (len(findings) + len(obs)) if items_ready else len(rep_items)
        if row_count:
            self.cursor[3] = max(0, min(self.cursor[3], row_count - 1))
        else:
            self.cursor[3] = 0

        detail_on = self.detail_open[3]
        sel_finding: dict[str, Any] | None = None
        sel_rep: dict[str, Any] | None = None
        sel_obs: dict[str, Any] | None = None
        if items_ready:
            ci = self.cursor[3]
            if ci < len(findings):
                sel_finding = findings[ci]
            elif ci - len(findings) < len(obs):
                sel_obs = obs[ci - len(findings)]
        elif rep_items:
            sel_rep = rep_items[self.cursor[3]]

        if detail_on and width < 115:
            body["main"].update(
                self._render_stage3_inspector(
                    sel_finding, sel_rep, scroll=self.detail_scroll[3], height=height, obs_item=sel_obs
                )
            )
            return

        tbl_panel = self._render_stage3_table(
            findings if items_ready else None,
            rep_items,
            active_eid,
            done_eids,
            self.cursor[3],
            width,
            height,
            obs=obs,
        )
        if detail_on and width >= 115:
            body["main"].split_row(
                Layout(tbl_panel, ratio=3, minimum_size=45),
                Layout(
                    self._render_stage3_inspector(
                        sel_finding, sel_rep, scroll=self.detail_scroll[3], height=height, obs_item=sel_obs
                    ),
                    ratio=2,
                    minimum_size=36,
                ),
            )
        else:
            body["main"].update(tbl_panel)

    def _render_stage3_table(
        self,
        findings: list[dict[str, Any]] | None,
        rep_items: list[dict[str, Any]],
        active_eid: str | None,
        done_eids: set[str],
        cursor_idx: int,
        width: int,
        height: int,
        obs: list[dict[str, Any]] | None = None,
    ) -> Panel:
        if findings is not None and (findings or obs):
            obs = obs or []
            combined: list[tuple[str, dict[str, Any]]] = (
                [("finding", it) for it in findings] + [("obs", o) for o in obs]
            )
            table = Table(expand=True, box=box.SIMPLE_HEAD, pad_edge=False, show_edge=False)
            table.add_column("", width=2, no_wrap=True)
            table.add_column("ID", style="bold bright_cyan", width=7, no_wrap=True)
            table.add_column("Target", no_wrap=True, max_width=18)
            table.add_column("Oracle", no_wrap=True, width=11)
            table.add_column("CWE", no_wrap=True, width=9)
            table.add_column("CVSS v3.1", no_wrap=True, width=10)
            table.add_column("Repro", no_wrap=True, width=5)
            table.add_column("State", no_wrap=True, width=12)
            if width >= 92:
                table.add_column("MinSz", justify="right", no_wrap=True, width=7)
            if width >= 100:
                table.add_column("Reachability", no_wrap=True, max_width=20)

            max_rows = max(3, height - 17)
            start = max(0, min(cursor_idx - max_rows // 2, max(0, len(combined) - max_rows)))
            for offset, (kind, item) in enumerate(combined[start : start + max_rows]):
                idx = start + offset
                is_sel = idx == cursor_idx
                mark = Text("▶", style="bold bright_cyan") if is_sel else Text(" ")
                if kind == "finding":
                    f = item["finding"]
                    repro = f.get("reproduction") or {}
                    cvss = f.get("provisional_cvss_v31") or {}
                    score = cvss.get("score")
                    cvss_lbl, cvss_style = cvss_badge(float(score) if score is not None else None, n_missing=(len(cvss.get("missing") or ()) or None))
                    min_bytes = (f.get("artifacts") or {}).get("minimal_input_bytes")
                    reach_st = (f.get("reachability_evidence") or {}).get("status") or "-"
                    m = repro.get("matches", 0)
                    c = repro.get("comparable", 3)
                    state = repro.get("status") or "stable"
                    state_style = "bold green" if state == "stable" else "yellow"
                    row: list[Any] = [
                        mark,
                        str(f.get("finding_id") or "?"),
                        str(f.get("target_id") or "?"),
                        short_oracle(f.get("oracle_triggered")),
                        str(f.get("cwe") or "-"),
                        Text(cvss_lbl, style=cvss_style),
                        Text(f"{m}/{c}", style="bold green" if m == c and c else "yellow"),
                        Text(state, style=state_style),
                    ]
                    if width >= 92:
                        row.append(f"{min_bytes}B" if min_bytes is not None else "-")
                    if width >= 100:
                        row.append(str(reach_st))
                else:
                    rep = item.get("reproduction") or {}
                    m = rep.get("matches", 0)
                    c = rep.get("comparable", 0)
                    state = item.get("reproduction_status") or rep.get("status") or "unreproduced"
                    row = [
                        mark,
                        Text("—", style="dim"),
                        str(item.get("target_id") or "?"),
                        short_oracle(item.get("oracle_triggered")),
                        str(item.get("cwe") or "-"),
                        Text("not published", style="dim"),
                        Text(f"{m}/{c}", style="red"),
                        Text(state, style="bold red"),
                    ]
                    if width >= 92:
                        row.append("-")
                    if width >= 100:
                        row.append("-")
                table.add_row(*row, style="on grey19" if is_sel else ("dim" if kind == "obs" else ""))

            n_pub = len(findings)
            n_obs = len(obs)
            subtitle = f"{n_pub} published" + (f" + {n_obs} not-reproduced" if n_obs else "")
            f_total, f_unique = self._live_findings_counts()
            return Panel(
                table,
                title=f"[bold]Triage Findings [{cursor_idx + 1}/{len(combined)}] ({subtitle})[/] [dim](Enter: report card)[/]",
                title_align="left",
                subtitle=self._findings_metric_text(f_total, f_unique),
                subtitle_align="right",
                box=box.ROUNDED,
                border_style="blue",
                padding=(0, 1),
            )

        if rep_items and findings is None:
            table = Table(expand=True, box=box.SIMPLE_HEAD, pad_edge=False, show_edge=False)
            table.add_column("", width=2, no_wrap=True)
            table.add_column("Rep ID", style="bold yellow", no_wrap=True, max_width=24)
            table.add_column("Target", no_wrap=True, max_width=18)
            table.add_column("Oracle", no_wrap=True, width=12)
            table.add_column("Bytes", justify="right", width=7, no_wrap=True)
            table.add_column("Triage Status", no_wrap=True)

            max_rows = max(3, height - 17)
            start = max(0, min(cursor_idx - max_rows // 2, max(0, len(rep_items) - max_rows)))
            for offset, rep in enumerate(rep_items[start : start + max_rows]):
                idx = start + offset
                is_sel = idx == cursor_idx
                rid = rep["raw_id"]
                if rid in done_eids:
                    st_txt = Text("DONE", style="bold green")
                elif active_eid and rid in active_eid:
                    st_txt = Text("REPLAY/SLICE", style="bold bright_cyan")
                else:
                    st_txt = Text("QUEUED", style="dim")
                table.add_row(
                    Text("▶", style="bold bright_cyan") if is_sel else Text(" "),
                    rep["raw_id"],
                    rep["target_id"],
                    short_oracle(rep["oracle_type"]),
                    f"{rep['payload_len']}B",
                    st_txt,
                    style="on grey19" if is_sel else "",
                )
            f_total, f_unique = self._live_findings_counts()
            return Panel(
                table,
                title=f"[bold]Merged Representatives [{cursor_idx + 1}/{len(rep_items)}][/] [dim](triage in progress; Enter: detail)[/]",
                title_align="left",
                subtitle=self._findings_metric_text(f_total, f_unique),
                subtitle_align="right",
                box=box.ROUNDED,
                border_style="blue",
                padding=(0, 1),
            )

        msg = (
            "No confirmed/triaged findings produced (0 published)."
            if (self.poller.campaign_summary is not None or self.state.snapshot()["current_stage"] == "done")
            else "Waiting for Triage findings..."
        )
        return Panel(
            Text(msg, style="dim"),
            title="[bold]Triage Findings[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="blue",
            padding=(0, 1),
        )

    def _render_stage3_inspector(
        self,
        finding_bundle: dict[str, Any] | None,
        rep_item: dict[str, Any] | None,
        scroll: int = 0,
        height: int = 0,
        obs_item: dict[str, Any] | None = None,
    ) -> Panel:
        self._stage3_detail_max_scroll = 0
        if obs_item is not None:
            rep = obs_item.get("reproduction") or {}
            state = obs_item.get("reproduction_status") or rep.get("status") or "unreproduced"
            m, c = rep.get("matches", 0), rep.get("comparable", 0)
            olines = [
                Text(f"NOT PUBLISHED  target={obs_item.get('target_id') or '?'}", style="bold red"),
                Text(f"oracle={obs_item.get('oracle_triggered') or '-'}  cwe={obs_item.get('cwe') or '-'}", style="yellow"),
                Text("─ Reproducibility ─", style="bold white"),
                Text(f"  {m}/{c} replays matched — {state.upper()}", style="bold red"),
                Text(f"  root-cause: {obs_item.get('root_cause_status') or '-'}", style="dim white"),
                Text("─ Why held back ─", style="bold white"),
                Text(f"  {obs_item.get('reason') or 'did not reproduce 3/3 deterministically'}", style="yellow"),
                Text("  (recorded in triage/unreproduced_observations.json, not", style="dim"),
                Text("   published as a finding — no stable reproducer)", style="dim"),
            ]
            return Panel(
                Group(*olines),
                title="[bold]Observation (not published)[/] [dim](Enter: back/close)[/]",
                title_align="left",
                box=box.ROUNDED,
                border_style="yellow",
                padding=(0, 1),
            )
        if finding_bundle is not None:
            f = finding_bundle["finding"]
            ts = finding_bundle.get("taint_slice") or {}
            cvss = f.get("provisional_cvss_v31") or {}
            repro = f.get("reproduction") or {}
            reach = f.get("reachability_evidence") or {}
            arts = f.get("artifacts") or {}
            red = repro.get("reduction") or {}

            lines: list[Any] = []
            score = cvss.get("score")
            cvss_lbl, cvss_style = cvss_badge(float(score) if score is not None else None, n_missing=(len(cvss.get("missing") or ()) or None))
            r_match = repro.get("matches", 0)
            r_comp = repro.get("comparable", 3)
            r_status = repro.get("status") or "-"
            r_style = "bold green" if r_status == "stable" else "bold yellow"
            hdr = Text()
            hdr.append(f"{f.get('finding_id')} ", style="bold bright_cyan")
            hdr.append(f"target={f.get('target_id')}  ", style="white")
            hdr.append(f"oracle={f.get('oracle_triggered')}  ", style="yellow")
            hdr.append(f" {cvss_lbl} ", style=cvss_style)
            lines.append(hdr)
            repro_hdr = Text()
            repro_hdr.append("  Reproducibility: ", style="bold white")
            repro_hdr.append(f"{r_match}/{r_comp} {r_status.upper()}", style=r_style)
            lines.append(repro_hdr)

            lines.append(Text("─ Classification ─", style="bold white"))
            lines.append(Text(f"  CWE:    {f.get('cwe') or '-'} ({f.get('cwe_status') or '-'})", style="white"))
            lines.append(Text(f"  Status: {f.get('status') or '-'}", style="white"))
            lines.append(Text(f"  Repro:  {repro.get('matches', 0)}/3 ({repro.get('status') or '-'})", style="white"))
            lines.append(Text(f"  Why:    {f.get('cwe_justification') or '-'}", style="dim white"))

            lines.append(Text("─ CVSS v3.1 ─", style="bold white"))
            lines.append(Text(f"  Score   {cvss_lbl}", style=cvss_style))
            lines.append(Text(f"  Vector  {cvss.get('vector') or 'pending (metrics incomplete)'}", style="cyan"))
            basis = cvss.get("derivation_basis") or []
            if basis:
                lines.append(Text("  Basis:", style="white"))
                for b in basis:
                    lines.append(Text(f"    • {b}", style="dim white"))
            missing = cvss.get("missing") or []
            if missing:
                lines.append(Text(f"  Pending metrics: {', '.join(str(m) for m in missing)}", style="yellow"))

            def _short_node(nid: str) -> str:
                if not isinstance(nid, str):
                    return "?"
                if nid.startswith("net:"):
                    return nid
                mod, sep, fn = nid.partition("!")
                base = mod.split(":", 1)[-1].rsplit("/", 1)[-1]
                return f"{base}!{fn}" if sep else base

            crash_chain = reach.get("attacker_path_to_crash") or []
            path_nodes = reach.get("call_chain") or reach.get("static_possible_path") or []
            if not path_nodes and crash_chain:
                path_nodes = [
                    _short_node(n.get("id") if isinstance(n, dict) else n)
                    for n in crash_chain
                ]
            path_str = " → ".join(path_nodes) if path_nodes else "unavailable"
            lines.append(Text("─ Reachability ─", style="bold white"))
            lines.append(Text(
                f"  {reach.get('status') or '-'}     ingress {reach.get('network_ingress') or '-'}     "
                f"auth {reach.get('authentication') or '-'}",
                style="green",
            ))
            lines.append(Text(f"  Path: {path_str}", style="dim white"))

            crash_fn = reach.get("crash_function")
            lines.append(Text("─ Attacker Path (call graph) ─", style="bold white"))
            if crash_chain:
                chain_ids = [
                    _short_node(n.get("id") if isinstance(n, dict) else n)
                    for n in crash_chain
                ]
                last = len(chain_ids) - 1
                for i, nid in enumerate(chain_ids):
                    if i == 0:
                        tag, nstyle = "  (network ingress)", "bold green"
                    elif i == last:
                        tag, nstyle = "  <= faulting function", "bold red"
                    else:
                        tag, nstyle = "", "green"
                    lines.append(Text(f"    {nid}{tag}", style=nstyle))
                    if i != last:
                        lines.append(Text("      │", style="dim green"))
            elif crash_fn:
                lines.append(Text(f"    crash fn: {_short_node(crash_fn)}", style="yellow"))
                lines.append(Text("    (no static chain: indirect/library hop)", style="dim yellow"))
            else:
                lines.append(Text("    not mapped", style="dim yellow"))
                lines.append(Text(
                    "    (indirect dispatch / library fault / no fault PC)",
                    style="dim yellow",
                ))

            slice_hash = f.get("root_cause_slice_hash") or ts.get("root_cause_slice_hash")
            anchor = ts.get("anchor") or {}
            bslice = ts.get("backward_slice") or ()
            lines.append(Text("─ Root Cause (taint slice) ─", style="bold white"))
            if slice_hash or anchor or bslice:
                lines.append(Text(
                    f"  hash {str(slice_hash)[:16] if slice_hash else 'none'}     "
                    f"anchor {anchor.get('module') or '?'}+{anchor.get('fault_rva') or '?'} "
                    f"({anchor.get('disassembly') or '-'})",
                    style="magenta",
                ))
                for step in bslice[:4]:
                    lines.append(Text(
                        f"    {step.get('module')}+{step.get('rva')}: "
                        f"{step.get('mnemonic')} {step.get('op_str', '')}".rstrip(),
                        style="dim white",
                    ))
                if not bslice:
                    lines.append(Text("    (no backward-slice steps recorded)", style="dim white"))
            else:
                lines.append(Text("  n/a — no taint slice (no stable reproducer)", style="dim white"))

            min_sz = arts.get("minimal_input_bytes")
            repro_rel = arts.get("repro_script")
            repro_txt = finding_bundle.get("repro_script_text") or ""
            repro_status = repro.get("status") or "-"
            invocation = ""
            collecting = False
            parts: list[str] = []
            for ln in repro_txt.splitlines():
                s = ln.strip().rstrip("\\").strip()
                if s.startswith("set -- --mode"):
                    collecting = True
                    parts.append(s[len("set -- "):].strip())
                    if not ln.rstrip().endswith("\\"):
                        break
                elif collecting:
                    parts.append(s)
                    if not ln.rstrip().endswith("\\"):
                        break
            if parts:
                invocation = "firmfuzz-engine " + " ".join(p for p in parts if p)
            lines.append(Text("─ Reproduction ─", style="bold white"))
            has_repro = bool(repro_rel or repro_txt or min_sz is not None)
            if has_repro:
                lines.append(Text(
                    f"  minimized {min_sz if min_sz is not None else '?'}B "
                    f"(sha {str(red.get('sha256') or '-')[:12]})",
                    style="yellow",
                ))
                lines.append(Text(f"  script  {repro_rel or 'repro.sh'}  (pass crash_input.bin)", style="yellow"))
                if invocation:
                    lines.append(Text(f"  run     {invocation}", style="dim yellow"))
            else:
                lines.append(Text(
                    f"  n/a — no standalone reproducer (repro status: {repro_status})",
                    style="dim yellow",
                ))

            total = len(lines)
            visible = max(4, (height - 18) if height else total)
            max_scroll = max(0, total - visible)
            self._stage3_detail_max_scroll = max_scroll
            off = max(0, min(scroll, max_scroll))
            if max_scroll > 0:
                shown = lines[off : off + visible]
                more_up = "▲ more" if off > 0 else ""
                more_dn = "▼ more" if off + visible < total else ""
                nav = Text(
                    f"  [{off + 1}-{min(off + visible, total)}/{total}]  "
                    f"{more_up}{'  ' if more_up and more_dn else ''}{more_dn}"
                    "   (PgUp/PgDn scroll · j/k pick finding)",
                    style="bold cyan",
                )
                body_group = Group(nav, *shown)
            else:
                body_group = Group(*lines)

            return Panel(
                body_group,
                title="[bold]Finding Report Card[/] [dim](Enter: back/close)[/]",
                title_align="left",
                box=box.ROUNDED,
                border_style="cyan",
                padding=(0, 1),
            )

        if rep_item is not None:
            lines = [
                Text(f"Representative: {rep_item['raw_id']}  target={rep_item['target_id']}", style="bold yellow"),
                Text(f"Oracle: {rep_item['oracle_type']}  Seam: {rep_item.get('seam_symbol') or '-'}", style="white"),
                Text(
                    f"Fault: {rep_item.get('fault_module') or '?'}+{rep_item.get('fault_module_offset') or '?'}  "
                    f"Addr: {rep_item.get('fault_addr') or '-'}  Payload: {rep_item['payload_len']}B",
                    style="cyan",
                ),
                Text(f"Detail: {rep_item.get('detail') or '-'}", style="dim white"),
            ]
            return Panel(
                Group(*lines),
                title="[bold]Candidate Representative (Pending Triage)[/]",
                title_align="left",
                box=box.ROUNDED,
                border_style="cyan",
                padding=(0, 1),
            )

        return Panel(
            Text("No finding selected.", style="dim"),
            title="[bold]Finding Report Card[/]",
            box=box.ROUNDED,
            border_style="cyan",
        )




class _KeyReader:
    """Thread-safe non-blocking cbreak key reader over /dev/tty (or sys.stdin fallback)."""

    def __init__(self, on_key: Callable[[str], None]) -> None:
        self.on_key = on_key
        self._fd: int | None = None
        self._owns_fd: bool = False
        self._orig_termios: list[Any] | None = None
        self._stop_r: int | None = None
        self._stop_w: int | None = None
        self._thread: threading.Thread | None = None
        self._restore_lock = threading.Lock()
        self._restored = False

    def start(self) -> None:
        try:
            self._fd = os.open("/dev/tty", os.O_RDONLY)
            self._owns_fd = True
        except OSError:
            if sys.stdin.isatty():
                self._fd = sys.stdin.fileno()
                self._owns_fd = False
            else:
                self._fd = None
                return

        try:
            self._orig_termios = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
        except termios.error:
            self._orig_termios = None

        self._stop_r, self._stop_w = os.pipe()
        self._thread = threading.Thread(target=self._run, name="tui-key-reader", daemon=True)
        self._thread.start()

    def restore_terminal(self) -> None:
        """Idempotently restore original termios attributes."""
        with self._restore_lock:
            if self._restored:
                return
            self._restored = True
            if self._fd is not None and self._orig_termios is not None:
                try:
                    termios.tcsetattr(self._fd, termios.TCSADRAIN, self._orig_termios)
                except termios.error:
                    pass

    def stop(self) -> None:
        if self._stop_w is not None:
            try:
                os.write(self._stop_w, b"x")
            except OSError:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=0.5)
        self.restore_terminal()
        for attr in ("_stop_r", "_stop_w"):
            fd = getattr(self, attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)
        if self._owns_fd and self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def _run(self) -> None:
        assert self._fd is not None and self._stop_r is not None
        while True:
            try:
                readable, _, _ = select.select([self._fd, self._stop_r], [], [])
            except (OSError, ValueError):
                break
            if self._stop_r in readable:
                break
            if self._fd not in readable:
                continue
            try:
                chunk = os.read(self._fd, 64)
            except OSError:
                break
            if not chunk:
                break
            self._decode_and_dispatch(chunk)

    def _decode_and_dispatch(self, chunk: bytes) -> None:
        assert self._fd is not None
        i = 0
        n = len(chunk)
        while i < n:
            b = chunk[i]
            if b == 0x1B:
                if i + 1 == n:
                    try:
                        r, _, _ = select.select([self._fd], [], [], 0.03)
                        if r:
                            chunk = chunk + os.read(self._fd, 16)
                            n = len(chunk)
                    except OSError:
                        pass
                if i + 2 < n and chunk[i + 1] in (ord("["), ord("O")):
                    code = chr(chunk[i + 2])
                    if code == "A":
                        self.on_key("UP")
                        i += 3
                        continue
                    if code == "B":
                        self.on_key("DOWN")
                        i += 3
                        continue
                    if code == "5" and i + 3 < n and chunk[i + 3] == ord("~"):
                        self.on_key("PGUP")
                        i += 4
                        continue
                    if code == "6" and i + 3 < n and chunk[i + 3] == ord("~"):
                        self.on_key("PGDN")
                        i += 4
                        continue
                    j = i + 2
                    while j < n and not (0x40 <= chunk[j] <= 0x7E):
                        j += 1
                    i = min(n, j + 1)
                    continue
                self.on_key("ESC")
                i += 1
                continue
            if b in (10, 13):
                self.on_key("ENTER")
                i += 1
                continue
            if b < 0x80:
                self.on_key(chr(b))
                i += 1
                continue
            text = chunk[i:].decode("utf-8", errors="ignore")
            for ch in text:
                self.on_key(ch)
            break


def run_headless_session(
    state: PipelineState,
    pipeline_fn: Callable[[], int],
) -> tuple[int, TelemetryPoller]:
    """Run `pipeline_fn` with no Rich Live cockpit (stdout is not a TTY).

    This is the fallback for piped/redirected/CI/background invocations so the
    pipeline runs fully offline without an interactive terminal. Progress is
    streamed to stderr by ``PipelineState.append_log`` (``state.headless`` is set).
    A TelemetryPoller is still returned so the post-run exit summary works.
    """
    poller = TelemetryPoller(state)
    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_signal(_signum: int, _frame: Any) -> None:
        state.request_abort("received termination signal")
        state.terminate_active_procs()

    try:
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)
        try:
            rc = pipeline_fn()
            state.mark_finished(exit_code=rc, exc=None)
        except BaseException as exc:
            state.mark_finished(exit_code=1, exc=exc)
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    try:
        poller.poll_if_due(force=True)
    except Exception:
        pass

    if state.aborted:
        return 130, poller
    if state.error_exc is not None:
        raise state.error_exc
    return state.exit_code, poller


def run_tui_session(
    state: PipelineState,
    pipeline_fn: Callable[[], int],
) -> tuple[int, TelemetryPoller]:
    """Run `pipeline_fn` on a background thread while driving the Rich Live cockpit on the main thread."""
    console = Console()
    poller = TelemetryPoller(state)
    ui = CockpitUI(state, poller, console.size.width)

    key_queue: deque[str] = deque()
    key_lock = threading.Lock()

    def on_key(k: str) -> None:
        with key_lock:
            key_queue.append(k)
        state.wake_event.set()

    reader = _KeyReader(on_key)
    sigint_received = {"flag": False}
    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_signal(signum: int, _frame: Any) -> None:
        sigint_received["flag"] = True
        if reader._fd is not None and reader._orig_termios is not None:
            try:
                termios.tcsetattr(reader._fd, termios.TCSADRAIN, reader._orig_termios)
            except termios.error:
                pass
        state.abort_event.set()
        state.wake_event.set()

    def _worker() -> None:
        try:
            rc = pipeline_fn()
            state.mark_finished(exit_code=rc, exc=None)
        except BaseException as exc:
            state.mark_finished(exit_code=1, exc=exc)

    worker = threading.Thread(target=_worker, name="pipeline-runner", daemon=True)

    try:
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)
        reader.start()
        worker.start()

        with Live(
            ui.render(console.size.width, console.size.height),
            console=console,
            screen=True,
            auto_refresh=False,
        ) as live:
            while True:
                poller.poll_if_due(force=False, min_interval=0.5)

                action = "NOOP"
                while True:
                    with key_lock:
                        k = key_queue.popleft() if key_queue else None
                    if k is None:
                        break
                    res = ui.handle_key(k, state.snapshot())
                    if res in ("ABORT_CONFIRMED", "EXIT_COMPLETE"):
                        action = res
                        break
                    if res == "REDRAW":
                        action = "REDRAW"

                if action == "ABORT_CONFIRMED":
                    state.request_abort("aborted by user (q -> y)")
                    break

                if action == "EXIT_COMPLETE":
                    break

                if state.is_aborted():
                    state.request_abort(
                        "received termination signal" if sigint_received["flag"] else "aborted"
                    )
                    break

                snap = state.snapshot()
                if snap["finished"] and not state.pause_on_exit:
                    poller.poll_if_due(force=True)
                    live.update(ui.render(console.size.width, console.size.height), refresh=True)
                    break

                if snap["finished"]:
                    poller.poll_if_due(force=False, min_interval=1.0)

                live.update(ui.render(console.size.width, console.size.height), refresh=True)
                state.wake_event.wait(timeout=0.35)
                state.wake_event.clear()
    finally:
        reader.stop()
        if state.is_aborted():
            state.request_abort(
                "received termination signal" if sigint_received["flag"] else "aborted"
            )
            state.terminate_active_procs()
        worker.join(timeout=3.0)
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    poller.poll_if_due(force=True)

    if state.aborted or sigint_received["flag"]:
        return 130, poller
    if state.error_exc is not None:
        raise state.error_exc
    return state.exit_code, poller




def print_exit_summary(
    state: PipelineState,
    poller: TelemetryPoller,
    console: Console | None = None,
) -> None:
    """Print the post-run Commodity Footprint, Findings Dossier, and Artifact Paths to scrollback."""
    con = console or Console()
    snap = state.snapshot()
    now = snap["ended_at"] or time.monotonic()
    total_wall = max(0.0, now - state.started_at)
    out_dir = state.out_dir
    bench = _safe_load_json(out_dir / "pipeline_benchmark.json") or {}
    bench_stages = bench.get("stages") if isinstance(bench, dict) else {}

    con.print()
    con.rule(f"[bold bright_cyan]Firmware Fuzzing Pipeline — {state.firmware_name}[/]")

    c3_table = Table(
        title="Commodity Footprint & Stage Telemetry",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold white",
    )
    c3_table.add_column("Metric / Stage", style="bold")
    c3_table.add_column("Wall Time", justify="right")
    c3_table.add_column("Peak RSS", justify="right")
    c3_table.add_column("Throughput / Notes")

    ram_str = f"{state.ram_gib:.1f} GiB" if state.ram_gib > 0 else "unknown RAM"
    c3_table.add_row("Host Spec", "-", "-", f"{state.cpu_cores} CPU cores, {ram_str}")

    build_st = snap["stages"]["build"]
    if state.built_engine:
        c3_table.add_row("Fuzzer Build (cargo)", format_duration(build_st.elapsed(now)), "-", "built firmfuzz-engine")

    b1_bench = (bench_stages or {}).get("Stage1_recon") or {}
    b1_rss = b1_bench.get("peak_rss_kb") or 0
    b1_ch = b1_bench.get("peak_child_rss_kb") or 0
    b1_peak_mb = max(b1_rss, b1_ch) / 1024.0 if (b1_rss or b1_ch) else 0.0
    b1_sum = poller.stage1_summary()
    c3_table.add_row(
        "Recon",
        format_duration(snap["stages"]["stage1"].elapsed(now)),
        f"{b1_peak_mb:.1f} MiB" if b1_peak_mb > 0 else "-",
        f"{b1_sum['target_count']} targets ({b1_sum['fuzzable_count']} fuzzable)",
    )

    kpis = poller.stage2_kpis(snap)
    b2_wall = snap["stages"]["stage2"].elapsed(now)
    agg_exec_s = (kpis["total_execs"] / b2_wall) if (b2_wall and b2_wall > 0 and kpis["total_execs"] > 0) else kpis["exec_s"]
    ttff = kpis["ttff"]
    if ttff is not None:
        ttff_note = f"TTFC: {ttff[0]:.2f}s" + (f" ({format_num(ttff[1])} execs, {ttff[2]})" if ttff[1] is not None else f" ({ttff[2]})")
    else:
        ttff_note = "TTFC: none"
    boot_max = kpis.get("boot_secs_max") or (0.0, "")
    boot_note = f", boot≤{int(round(boot_max[0]))}s ({boot_max[1]})" if boot_max[1] else ""
    c3_table.add_row(
        "Fuzzer",
        format_duration(b2_wall),
        f"{kpis['peak_rss_mb']} MiB" if kpis["peak_rss_mb"] > 0 else "-",
        f"{format_num(agg_exec_s)} exec/s, {format_num(kpis['total_execs'])} execs, "
        f"{format_num(kpis['cov_per_cpuh'], compact=True)} edges/CPU-h, {ttff_note}{boot_note}",
    )

    c3_table.add_row(
        "Merge & Dedup",
        format_duration(snap["stages"]["merge"].elapsed(now)),
        "-",
        f"{snap['merged_count'] if snap['merged_count'] is not None else '-'} rep(s) (dedup={int(state.dedup)})",
    )

    b3_bench = (bench_stages or {}).get("stage3_triage") or {}
    b3_rss_kb = b3_bench.get("peak_rss_kb") or 0
    b3_wall = snap["stages"]["stage3"].elapsed(now)
    chk_wall = snap["stages"]["check_output"].elapsed(now)
    merged_final = snap["merged_count"]
    fp_note = ""
    if isinstance(merged_final, int) and merged_final > 0:
        published = len(poller.findings)
        stable = _safe_int(snap.get("confirmed_count"), published)
        fp_pub = max(0.0, (merged_final - published) / merged_final) * 100.0
        fp_repro = max(0.0, (merged_final - stable) / merged_final) * 100.0
        fp_note = f", FP(pub) {fp_pub:.0f}% / FP(repro) {fp_repro:.0f}%"
    rp = reachability_precision(poller.findings)
    reach_note = ""
    if rp is not None:
        reach_note = f", reach-prec {(rp[0] / rp[1]) * 100.0:.0f}% ({rp[0]}/{rp[1]})"
    c3_table.add_row(
        "Triage + Check",
        format_duration((b3_wall or 0.0) + (chk_wall or 0.0)),
        f"{b3_rss_kb / 1024.0:.1f} MiB" if b3_rss_kb > 0 else "-",
        f"{len(poller.findings)} finding(s){fp_note}{reach_note}, check-output rc={snap['check_output_rc']}",
    )

    pipe_peak_kb = bench.get("pipeline_peak_rss_kb") if isinstance(bench, dict) else None
    pipe_peak_str = f"{pipe_peak_kb / 1024.0:.1f} MiB" if pipe_peak_kb else (f"{kpis['peak_rss_mb']} MiB" if kpis["peak_rss_mb"] else "-")
    c3_table.add_row(
        "Total Pipeline",
        format_duration(total_wall),
        pipe_peak_str,
        f"jobs={state.jobs}, budget={state.fuzz_budget}s/target",
        style="bold bright_cyan",
    )
    con.print(c3_table)

    skipped = [
        (tid, info)
        for tid, info in snap["target_status"].items()
        if info.get("status") == "warn"
    ]
    if skipped:
        s_table = Table(
            title=f"Skipped Targets (not fuzzed) — {len(skipped)}",
            box=box.ROUNDED,
            border_style="yellow",
            show_header=True,
            header_style="bold white",
        )
        s_table.add_column("Target", style="bold", no_wrap=True)
        s_table.add_column("Exit", no_wrap=True, width=6)
        s_table.add_column("Reason")
        for tid, info in skipped:
            s_table.add_row(
                str(tid),
                f"rc={info.get('rc')}",
                str(info.get("reason") or "engine exit (see per-target log)"),
            )
        con.print(s_table)

    f_table = Table(
        title=f"Findings Dossier (Evidence-Backed) — {len(poller.findings)} Finding(s)",
        box=box.ROUNDED,
        border_style="blue",
        show_header=True,
        header_style="bold white",
    )
    f_table.add_column("ID", style="bold bright_cyan", min_width=6, no_wrap=True)
    f_table.add_column("Target", min_width=8)
    f_table.add_column("Oracle", min_width=9, no_wrap=True)
    f_table.add_column("CWE", min_width=7, no_wrap=True)
    f_table.add_column("CVSS v3.1", min_width=8, no_wrap=True)
    f_table.add_column("Repro", min_width=11, no_wrap=True)
    f_table.add_column("Min Size", justify="right", min_width=5, no_wrap=True)
    f_table.add_column("Reachability", min_width=10)

    if poller.findings:
        for item in poller.findings:
            f = item["finding"]
            repro = f.get("reproduction") or {}
            cvss = f.get("provisional_cvss_v31") or {}
            score = cvss.get("score")
            cvss_lbl, cvss_style = cvss_badge(float(score) if score is not None else None, n_missing=(len(cvss.get("missing") or ()) or None))
            min_bytes = (f.get("artifacts") or {}).get("minimal_input_bytes")
            reach_st = (f.get("reachability_evidence") or {}).get("status") or "-"
            cwe_str = str(f.get("cwe") or "-")
            if con.width >= 115 and f.get("cwe_status"):
                cwe_str = f"{cwe_str} ({f['cwe_status']})"
            repro_str = f"{repro.get('matches', 0)}/{repro.get('comparable', 3)} {repro.get('status') or 'stable'}"
            f_table.add_row(
                str(f.get("finding_id") or "?"),
                str(f.get("target_id") or "?"),
                short_oracle(f.get("oracle_triggered")),
                cwe_str,
                Text(cvss_lbl, style=cvss_style),
                repro_str,
                f"{min_bytes} B" if min_bytes is not None else "-",
                str(reach_st),
            )
        con.print(f_table)
        if any((f["finding"].get("provisional_cvss_v31") or {}).get("score") is None for f in poller.findings):
            con.print(Text(
                "  CVSS 'PENDING' = assessment not finished: Triage could not auto-derive "
                "all metrics from evidence; awaiting manual completion (not an error or a 0).",
                style="dim",
            ))
    else:
        con.print(Panel(Text("No confirmed or triaged findings produced.", style="dim"), title="Findings Dossier", box=box.ROUNDED, border_style="blue"))

    if poller.unreproduced_obs:
        u_table = Table(
            title=f"Non-Reproduced Observations (held back, NOT published) — {len(poller.unreproduced_obs)}",
            box=box.ROUNDED,
            border_style="yellow",
            show_header=True,
            header_style="bold yellow",
        )
        u_table.add_column("Target", min_width=8)
        u_table.add_column("Oracle", min_width=9, no_wrap=True)
        u_table.add_column("CWE", min_width=7, no_wrap=True)
        u_table.add_column("Repro", min_width=12, no_wrap=True)
        u_table.add_column("Why held back", min_width=20)
        for o in poller.unreproduced_obs:
            rep = o.get("reproduction") or {}
            status = o.get("reproduction_status") or rep.get("status") or "-"
            m, c = rep.get("matches", 0), rep.get("comparable", 0)
            u_table.add_row(
                str(o.get("target_id") or "?"),
                short_oracle(o.get("oracle_triggered")),
                str(o.get("cwe") or "-"),
                f"{m}/{c} {status}",
                str(o.get("reason") or "-"),
            )
        con.print(u_table)
        con.print(Text(
            "  Held back = did not reproduce 3/3 under deterministic replay, so not "
            "published as a finding (recorded in triage/unreproduced_observations.json).",
            style="dim",
        ))

    art_table = Table(
        title="Output Artifacts",
        box=box.ROUNDED,
        border_style="green",
        show_header=False,
    )
    art_table.add_column("Artifact", style="bold cyan", no_wrap=True)
    art_table.add_column("Path / Detail")
    art_table.add_row("manifest", f"{out_dir / 'manifest.json'} ({b1_sum['target_count']} targets)")
    art_table.add_row("campaign", f"{out_dir / 'campaign' / 'findings_raw'} ({snap['merged_count'] or 0} merged reps)")
    art_table.add_row("findings", f"{out_dir / 'triage' / 'findings'} ({len(poller.findings)} triaged)")
    art_table.add_row("report", str(out_dir / "triage" / "report"))
    art_table.add_row("logs", str(state.logs_dir))
    if snap["bench_path"] is not None:
        art_table.add_row("benchmark", str(snap["bench_path"]))
    art_table.add_row("check-output", f"exit code {snap['check_output_rc']}")
    con.print(art_table)
    if str(out_dir).startswith("/app/output"):
        con.print(Text(
            "  Paths above are inside the container. On your host they are under the folder\n"
            f"  you mounted to /app/output (your -v target), e.g. ./results/{out_dir.name}/",
            style="dim",
        ))
