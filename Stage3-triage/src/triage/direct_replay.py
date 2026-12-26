"""Live Stage 2 --mode single-shot cold-boot replay and oracle-aware minimization."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import select
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .contract import validate
from .direct_contract import DIRECT_REQUEST, DIRECT_RESPONSE
from .storage import parse, sha

STAGE2_TO_TRIAGE_ORACLE = {
    "shadow_call_stack_mismatch": "shadow_call_stack_mismatch",
    "shadow_stack_mismatch": "shadow_call_stack_mismatch",
    "heap_oob_write": "allocator_shadow_table",
    "heap_uaf": "allocator_shadow_table",
    "heap_double_free": "allocator_shadow_table",
    "heap_invalid_free": "allocator_shadow_table",
    "uaf_read_write": "allocator_shadow_table",
    "double_free": "allocator_shadow_table",
    "cpu_loop_amplification": "cpu_loop_amplification",
    "loop_watchdog": "cpu_loop_amplification",
    "memory_exhaustion_oom": "memory_exhaustion",
    "oom_watchdog": "memory_exhaustion",
    "outbound_info_leak": "information_disclosure",
    "info_leak": "information_disclosure",
    "os_signal_crash": "guest_signal",
}


def normalize_rva(value: str | int | None) -> int | None:
    """Parse hex or integer RVA string into canonical integer for comparison."""
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 16) if text.startswith(("0x", "0X")) else int(text, 10)
        except ValueError:
            return None
    return None


def normalize_oracle_label(label: str | None) -> str | None:
    """Normalize known Stage 2 oracle synonyms."""
    if not isinstance(label, str) or not label:
        return None
    if label == "shadow_stack_mismatch":
        return "shadow_call_stack_mismatch"
    return label


def parse_verdict(stdout: str) -> dict | None:
    """Extract the SingleShotVerdict JSON line from engine stdout, bottom-up."""
    if not stdout:
        return None
    for raw_line in reversed(stdout.splitlines()):
        line = raw_line.strip()
        if not (line.startswith("{") and line.endswith("}")):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            isinstance(obj, dict)
            and isinstance(obj.get("triggered"), bool)
            and isinstance(obj.get("execution_outcome"), str)
        ):
            return obj
    return None


@dataclass(frozen=True)
class BugSignature:
    """Fault identity tuple used to enforce oracle- and location-preserving replay."""

    oracle: str | None
    fault_module: str | None
    fault_rva: int | None
    broad_category: str | None = None

    @classmethod
    def from_observation(cls, row: dict) -> "BugSignature":
        source = row.get("team_source") or {}
        raw_oracle = normalize_oracle_label(source.get("stage2_oracle"))
        category = row.get("oracle") or (STAGE2_TO_TRIAGE_ORACLE.get(raw_oracle) if raw_oracle else None)
        return cls(
            oracle=raw_oracle,
            fault_module=source.get("fault_module"),
            fault_rva=normalize_rva(source.get("fault_module_offset")),
            broad_category=category,
        )

    @classmethod
    def from_verdict(cls, verdict: dict) -> "BugSignature":
        oracle = normalize_oracle_label(verdict.get("oracle"))
        return cls(
            oracle=oracle,
            fault_module=verdict.get("fault_module"),
            fault_rva=normalize_rva(verdict.get("fault_rva")),
            broad_category=STAGE2_TO_TRIAGE_ORACLE.get(oracle) if oracle else None,
        )

    def refined_with_verdict(self, verdict: dict) -> "BugSignature":
        """Fill missing module/RVA components once a matching preliminary verdict runs."""
        return BugSignature(
            oracle=self.oracle or normalize_oracle_label(verdict.get("oracle")),
            fault_module=self.fault_module if self.fault_module is not None else verdict.get("fault_module"),
            fault_rva=self.fault_rva if self.fault_rva is not None else normalize_rva(verdict.get("fault_rva")),
            broad_category=self.broad_category or STAGE2_TO_TRIAGE_ORACLE.get(normalize_oracle_label(verdict.get("oracle")) or ""),
        )

    def matches(self, verdict: dict) -> tuple[bool, str]:
        """Verify whether verdict reproduces the exact expected bug without switching bugs."""
        if not verdict.get("triggered"):
            return False, "oracle not triggered"
        actual_oracle = normalize_oracle_label(verdict.get("oracle"))
        if self.oracle is not None:
            if actual_oracle != self.oracle:
                return False, f"different oracle: expected {self.oracle}, got {actual_oracle}"
        elif self.broad_category is not None:
            actual_cat = STAGE2_TO_TRIAGE_ORACLE.get(actual_oracle or "")
            if actual_cat != self.broad_category:
                return False, f"different oracle category: expected {self.broad_category}, got {actual_oracle}"

        actual_module = verdict.get("fault_module")
        if self.fault_module is not None and actual_module != self.fault_module:
            shown_module = actual_module if actual_module is not None else "null"
            return False, f"different fault_module: expected {self.fault_module}, got {shown_module}"

        if self.fault_rva is not None:
            actual_rva = normalize_rva(verdict.get("fault_rva"))
            if actual_rva != self.fault_rva:
                got = hex(actual_rva) if actual_rva is not None else "null"
                return False, f"different fault_rva: expected {hex(self.fault_rva)}, got {got}"
        return True, "matched expected oracle signature"


@dataclass(frozen=True)
class EngineResult:
    """Result of one cold-boot firmfuzz-engine --mode single-shot invocation."""

    state: str
    verdict: dict | None
    raw_bytes: bytes
    returncode: int | None
    reason: str
    setarch_disabled_aslr: bool
    environment: dict | None = None
    firmware_sha256: str | None = None
    binary_sha256: str | None = None


def sha256_file(path: Path | None) -> str | None:
    """Return lowercase SHA-256 hex digest of a regular file, or None if unreadable."""
    if path is None:
        return None
    try:
        if not path.is_file():
            return None
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return None


def resolve_target_binary_path(manifest: dict | None, target: dict | None, manifest_dir: Path | None = None) -> Path | None:
    """Resolve target ELF path on disk cleanly across uvf_root, relative manifest dirs, or host path.
        No fallback to host paths or manifest dirs when uvf_root is declared.
    """
    if not isinstance(target, dict):
        return None
    binary_path = target.get("binary_path")
    if not isinstance(binary_path, str) or not binary_path:
        return None
    uvf_root = manifest.get("uvf_root") if isinstance(manifest, dict) else None
    
    if isinstance(uvf_root, str) and uvf_root:
        uvf_root_path = Path(uvf_root)
        candidate = uvf_root_path / binary_path.lstrip("/")
        try:
            candidate_resolved = candidate.resolve()
            uvf_root_resolved = uvf_root_path.resolve()
            if candidate.is_file() and candidate_resolved.is_relative_to(uvf_root_resolved):
                return candidate
        except (OSError, ValueError):
            pass
        return None
    
    candidates: list[Path] = []
    if os.path.isabs(binary_path):
        candidates.append(Path(binary_path))
    elif manifest_dir is not None:
        candidates.append(manifest_dir / binary_path)
        candidates.append(manifest_dir.parent / binary_path)
        candidates.append(Path.cwd() / binary_path)
    else:
        candidates.append(Path(binary_path))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _hash_path_tree(path: Path, hasher: "hashlib._Hash") -> bool:
    """Deterministically feed a file or overlay directory tree into a SHA-256 hasher."""
    try:
        if path.is_file() and not path.is_symlink():
            hasher.update(b"\x00FILE\x00")
            with path.open("rb") as fh:
                while chunk := fh.read(1 << 16):
                    hasher.update(chunk)
            return True
        if path.is_dir() and not path.is_symlink():
            hasher.update(b"\x00DIR\x00")
            for child in sorted(path.rglob("*"), key=lambda p: p.relative_to(path).as_posix()):
                rel = child.relative_to(path).as_posix().encode("utf-8")
                if child.is_symlink():
                    hasher.update(b"\x00LNK\x00" + rel + b"\x00" + os.readlink(child).encode("utf-8", "surrogateescape"))
                elif child.is_dir():
                    hasher.update(b"\x00SUB\x00" + rel)
                elif child.is_file():
                    hasher.update(b"\x00ENT\x00" + rel + b"\x00")
                    with child.open("rb") as fh:
                        while chunk := fh.read(1 << 16):
                            hasher.update(chunk)
            return True
    except OSError:
        return False
    return False


def _resolve_target_cwd(manifest_path: Path, target_id: str) -> tuple[Path, str | None]:
    """Pick a working directory where relative target binary paths resolve cleanly."""
    manifest_abs = manifest_path.resolve()
    try:
        doc = parse(manifest_abs.read_bytes())
    except (OSError, ValueError):
        return manifest_abs.parent, None
    arch = None
    binary_path = None
    for target in doc.get("targets", []) if isinstance(doc, dict) else []:
        if isinstance(target, dict) and target.get("id") == target_id:
            arch = target.get("arch")
            binary_path = target.get("binary_path")
            break
    if isinstance(binary_path, str) and binary_path and not os.path.isabs(binary_path) and doc.get("uvf_root") is None:
        for base in (Path.cwd(), manifest_abs.parent, manifest_abs.parent.parent):
            if (base / binary_path).exists():
                return base, arch
    return manifest_abs.parent, arch


ENGINE_TOKENS: tuple[str, ...] = ("arm", "armeb", "mips", "mipsel", "i386", "ppc", "x86_64", "aarch64")


def arch_token(arch: str | None, endianness: str | None) -> str | None:
    """Engine arch token for a target's (arch, endianness), or None if unsupported.

    MUST stay in lockstep with orchestrator.py::arch_token and the Rust authority
    Stage2-engine/src/syscalls/syscall_nr.rs (`arch_token` / `Arch::from_manifest`).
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


def resolve_engine_bin(explicit: str | Path | None = None, arch: str | None = None) -> Path:
    """Locate firmfuzz-engine using CLI flag, env vars, and standard release paths."""
    if explicit is not None:
        candidate = Path(explicit)
        if not candidate.is_file():
            raise FileNotFoundError(f"firmfuzz-engine binary not found: {candidate}")
        return candidate

    candidates: list[Path] = []
    if env_bin := os.environ.get("FIRMFUZZ_ENGINE_BIN"):
        candidates.append(Path(env_bin))
    if cargo_target := os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(cargo_target) / "release" / "firmfuzz-engine")
    candidates.append(Path.home() / "firmfuzz-target" / "release" / "firmfuzz-engine")
    if arch:
        candidates.append(Path(f"/opt/firmfuzz/bin/engine-{arch}"))
    candidates.append(Path("/opt/firmfuzz/bin/firmfuzz-engine"))

    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    searched = ", ".join(str(p) for p in candidates)
    raise FileNotFoundError(f"Could not locate executable firmfuzz-engine; checked: {searched}")


class Stage2Runner:
    """Subprocess runner for deterministic Stage 2 --mode single-shot execution."""

    def __init__(
        self,
        manifest_path: Path,
        engine_bin: str | Path | None = None,
        *,
        timeout_ms: int = 5000,
        uvf_overlay: str | Path | None = None,
        engine_map: dict[str, "str | Path"] | None = None,
    ):
        if timeout_ms < 1:
            raise ValueError("timeout_ms must be >= 1")
        self.manifest_path = Path(manifest_path).resolve()
        self.explicit_engine_bin = engine_bin
        self.engine_map: dict[str, Path] = {k: Path(v) for k, v in (engine_map or {}).items()}
        self.timeout_ms = timeout_ms
        self.uvf_overlay = Path(uvf_overlay).resolve() if uvf_overlay is not None else None
        self._engine_cache: dict[str | None, Path] = {}
        self._setarch_bin = shutil.which("setarch")
        self._machine = platform.machine()
        self._setarch_ok: bool | None = None

    def _manifest_doc(self) -> dict | None:
        try:
            doc = parse(self.manifest_path.read_bytes())
            return doc if isinstance(doc, dict) else None
        except (OSError, ValueError):
            return None

    def _target_doc(self, target_id: str) -> dict | None:
        doc = self._manifest_doc()
        for target in (doc or {}).get("targets", ()):
            if isinstance(target, dict) and target.get("id") == target_id:
                return target
        return None

    def manifest_firmware_sha256(self) -> str | None:
        val = (self._manifest_doc() or {}).get("sha256")
        return val if isinstance(val, str) and len(val) == 64 else None

    def target_binary_info(self, target_id: str, *, require_measurement: bool = False) -> tuple[str | None, str | None]:
        """Measure target binary SHA-256 fresh on disk and detect manifest digest mismatches.
        
        Args:
            target_id: Target identifier
            require_measurement: If True, require actual file measurement (for live verification).
                                If False, accept declared hash when file missing (for evidence-only mode).
        
        Returns:
            (sha256_hash, error_message) tuple where error_message is None on success
        """
        manifest = self._manifest_doc()
        target: dict | None = None
        for entry in (manifest or {}).get("targets", ()):
            if isinstance(entry, dict) and entry.get("id") == target_id:
                target = entry
                break
        explicit = target.get("binary_sha256") if isinstance(target, dict) else None
        declared = explicit if isinstance(explicit, str) and len(explicit) == 64 else None
        bin_path = resolve_target_binary_path(manifest, target, self.manifest_path.parent)
        
        if bin_path is not None and bin_path.is_file():
            measured = sha256_file(bin_path)
            if declared is not None and measured != declared:
                return measured, f"manifest binary_sha256 mismatch (declared {declared}, measured {measured})"
            return measured, None
        
        if require_measurement:
            if declared is not None:
                return None, f"Target binary unavailable for verification (declared {declared}, file not found at {bin_path})"
            else:
                return None, None
        else:
            return declared, None

    def target_binary_sha256(self, target_id: str) -> str | None:
        return self.target_binary_info(target_id)[0]

    def binary_mismatch_reason(self, target_id: str) -> str | None:
        return self.target_binary_info(target_id)[1]

    def initial_state_sha256(self) -> str | None:
        hasher = hashlib.sha256()
        try:
            hasher.update(self.manifest_path.read_bytes())
        except OSError:
            return None
        if self.uvf_overlay is not None and not _hash_path_tree(self.uvf_overlay, hasher):
            return None
        return hasher.hexdigest()

    def cpu_for_target(self, target_id: str) -> str | None:
        target = self._target_doc(target_id)
        if not isinstance(target, dict):
            return None
        for key in ("cpu", "cpu_model", "qemu_cpu"):
            explicit = target.get(key)
            if isinstance(explicit, str) and explicit.strip():
                return explicit.strip()
        arch = target.get("arch")
        if not isinstance(arch, str) or not arch.strip():
            return None
        end = target.get("endianness")
        if isinstance(end, str) and end.strip():
            return f"{arch.strip()}/{end.strip()}"
        return arch.strip()

    def build_environment(
        self,
        target_id: str,
        *,
        setarch_disabled_aslr: bool,
        diagnostic_events: int = 0,
    ) -> dict | None:
        """Construct a schema-valid pinned environment record from measured execution artifacts."""
        try:
            engine_bin, _ = self.engine_for(target_id)
        except (OSError, FileNotFoundError, ValueError):
            engine_bin = None
        engine_sha = sha256_file(engine_bin) if engine_bin is not None else None
        base_env = {
            "harness_id": target_id,
            "harness_sha256": engine_sha,
            "emulator": f"firmfuzz-engine ({engine_sha})" if engine_sha else "firmfuzz-engine",
            "cpu": self.cpu_for_target(target_id),
            "initial_state_sha256": self.initial_state_sha256(),
            "aslr": "disabled" if setarch_disabled_aslr else None,
            "limits": {
                "timeout_ms": self.timeout_ms,
                "memory_bytes": None,
                "instruction_limit": None,
                "diagnostic_events": diagnostic_events,
            },
        }
        env_id = sha(json.dumps(base_env, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return {"environment_id": env_id, **base_env}

    def token_for(self, target_id: str) -> str | None:
        """Engine arch token for a target (arch+endianness), or None if unsupported."""
        t = self._target_doc(target_id) or {}
        return arch_token(t.get("arch"), t.get("endianness"))

    def has_engine_for(self, target_id: str) -> bool:
        """True if an engine is available to replay this target's arch.

        With an engine_map, availability is exact (token present). With only a single
        explicit engine or the path-search fallback, we assume availability — a wrong
        arch simply fails replay (engine self-guards, exits 2) rather than crashing.
        """
        if self.engine_map:
            tok = self.token_for(target_id)
            return tok is not None and tok in self.engine_map
        return True

    def engine_for(self, target_id: str) -> tuple[Path, Path]:
        cwd, arch = _resolve_target_cwd(self.manifest_path, target_id)
        if self.engine_map:
            tok = self.token_for(target_id)
            if tok is not None and tok in self.engine_map:
                return self.engine_map[tok], cwd
            raise FileNotFoundError(
                f"no engine for arch token {tok!r} (target {target_id!r}); "
                f"have: {', '.join(sorted(self.engine_map)) or 'none'}"
            )
        if arch not in self._engine_cache:
            self._engine_cache[arch] = resolve_engine_bin(self.explicit_engine_bin, arch)
        return self._engine_cache[arch], cwd

    _TARGET_BOOTSTRAP_TIMEOUT_SEC: dict[str, float] = {
        "minidlna": 120.0,
    }

    def _target_bootstrap_headroom_sec(self, target_id: str) -> float:
        return self._TARGET_BOOTSTRAP_TIMEOUT_SEC.get(target_id, 0.0)

    def _run_cmd(
        self,
        cmd: list[str],
        cwd: Path,
        env: dict[str, str] | None = None,
        extra_timeout_sec: float = 0.0,
    ) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
        timeout_sec = max(2.0, (self.timeout_ms / 1000.0) + 5.0) + max(0.0, extra_timeout_sec)
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_sec,
            )
            return proc, None
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
            proc = subprocess.CompletedProcess(cmd, 124, stdout=stdout, stderr="subprocess timeout expired")
            return proc, "subprocess timeout"
        except OSError as exc:
            return None, str(exc)

    def _is_setarch_eperm(self, proc: subprocess.CompletedProcess[str] | None) -> bool:
        if proc is None or proc.returncode in (0, 124) or (proc.returncode is not None and proc.returncode < 0) or parse_verdict(proc.stdout) is not None:
            return False
        err = (proc.stderr or "").lower()
        return "setarch" in err or "operation not permitted" in err or "personality" in err

    def _run_with_setarch(
        self,
        base_cmd: list[str],
        cwd: Path,
        env: dict[str, str] | None = None,
        extra_timeout_sec: float = 0.0,
    ) -> tuple[subprocess.CompletedProcess[str] | None, str | None, bool]:
        used_setarch = False
        if self._setarch_bin and self._setarch_ok is not False:
            used_setarch = True
            proc, err_msg = self._run_cmd(
                [self._setarch_bin, self._machine, "-R", *base_cmd],
                cwd,
                env=env,
                extra_timeout_sec=extra_timeout_sec,
            )
            if self._is_setarch_eperm(proc):
                self._setarch_ok = False
                used_setarch = False
                proc, err_msg = self._run_cmd(
                    base_cmd, cwd, env=env, extra_timeout_sec=extra_timeout_sec
                )
            elif proc is not None and err_msg is None and proc.returncode == 0:
                self._setarch_ok = True
            else:
                used_setarch = False
        else:
            proc, err_msg = self._run_cmd(
                base_cmd, cwd, env=env, extra_timeout_sec=extra_timeout_sec
            )
        return proc, err_msg, used_setarch

    def _finish_engine_result(
        self,
        proc: subprocess.CompletedProcess[str] | None,
        err_msg: str | None,
        used_setarch: bool,
        *,
        environment: dict | None = None,
        firmware_sha256: str | None = None,
        binary_sha256: str | None = None,
    ) -> EngineResult:
        if proc is None:
            payload = json.dumps({"error": err_msg or "execution failed"}, sort_keys=True).encode("utf-8")
            return EngineResult(
                "error", None, payload, None, err_msg or "execution failed", used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )

        timed_out = err_msg == "subprocess timeout" or proc.returncode == 124
        if timed_out:
            detail = (err_msg or proc.stderr or "subprocess timeout expired").strip()
            timeout_verdict = {"triggered": False, "oracle": None, "execution_outcome": "timeout"}
            payload = json.dumps(
                {
                    "error": detail,
                    "returncode": proc.returncode,
                    "execution_outcome": "timeout",
                    "triggered": False,
                    "stdout_tail": (proc.stdout or "")[-400:],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            return EngineResult(
                "timeout", timeout_verdict, payload, proc.returncode, detail, used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )

        if err_msg is not None or (proc.returncode is not None and proc.returncode != 0):
            detail = (err_msg or proc.stderr or f"subprocess failed (rc={proc.returncode})").strip()
            err_verdict = {"triggered": False, "oracle": None, "execution_outcome": "error"}
            payload = json.dumps(
                {
                    "error": detail,
                    "returncode": proc.returncode,
                    "execution_outcome": "error",
                    "triggered": False,
                    "stdout_tail": (proc.stdout or "")[-400:],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            return EngineResult(
                "error", err_verdict, payload, proc.returncode, detail, used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )

        verdict = parse_verdict(proc.stdout)
        if verdict is None:
            detail = (proc.stderr or err_msg or f"missing verdict JSON (rc={proc.returncode})").strip()
            payload = json.dumps(
                {"error": detail, "returncode": proc.returncode, "stdout_tail": proc.stdout[-400:]},
                sort_keys=True,
            ).encode("utf-8")
            return EngineResult(
                "error", None, payload, proc.returncode, detail, used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )

        outcome = verdict.get("execution_outcome")
        if outcome == "timeout":
            sanitized = {**verdict, "triggered": False, "oracle": None}
            raw_bytes = json.dumps(sanitized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return EngineResult(
                "timeout", sanitized, raw_bytes, proc.returncode, "single-shot timed out", used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )
        if outcome == "error":
            sanitized = {**verdict, "triggered": False, "oracle": None}
            raw_bytes = json.dumps(sanitized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return EngineResult(
                "error", sanitized, raw_bytes, proc.returncode, "engine reported error outcome", used_setarch,
                environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
            )
        raw_bytes = json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return EngineResult(
            "ok", verdict, raw_bytes, proc.returncode, outcome or "ok", used_setarch,
            environment=environment, firmware_sha256=firmware_sha256, binary_sha256=binary_sha256,
        )

    @staticmethod
    def _is_tmpfs(path: Path) -> bool:
        try:
            target_dev = os.stat(path).st_dev
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.split(" - ", 1)
                    if len(parts) != 2:
                        continue
                    fstype = parts[1].split()[0]
                    if fstype != "tmpfs":
                        continue
                    mnt = parts[0].split()[4]
                    try:
                        if os.stat(mnt).st_dev == target_dev:
                            return True
                    except OSError:
                        continue
        except OSError:
            pass
        return False

    def _overlay_tmp_base(self) -> str | None:
        """Use RAM tmpfs when /tmp is tmpfs; otherwise use a writable dir on the
        same filesystem as uvf_root so Stage 2's FICLONE/hardlink copy avoids EXDEV."""
        if self.uvf_overlay is not None:
            return None
        if self._is_tmpfs(Path(tempfile.gettempdir())):
            return None
        doc = self._manifest_doc() or {}
        uvf_raw = doc.get("uvf_root")
        if not isinstance(uvf_raw, str) or not uvf_raw:
            return None
        uvf_path = Path(uvf_raw)
        if not uvf_path.is_dir():
            return None
        parent = self.manifest_path.parent
        try:
            if not os.access(parent, os.W_OK):
                return None
            if os.stat(uvf_path).st_dev != os.stat(parent).st_dev:
                return None
            base = parent / ".stage3_ovl_tmp"
            base.mkdir(parents=True, exist_ok=True)
            return str(base)
        except OSError:
            return None

    def run_single_shot(self, target_id: str, input_bytes: bytes) -> EngineResult:
        """Execute one cold-boot single-shot replay against a fresh temp input file."""
        engine_bin, cwd = self.engine_for(target_id)
        with tempfile.TemporaryDirectory(prefix="stage3_shot_", dir=self._overlay_tmp_base()) as tmp_dir:
            input_file = Path(tmp_dir) / "input.bin"
            input_file.write_bytes(input_bytes)
            base_cmd = [
                str(engine_bin),
                "--mode", "single-shot",
                "--manifest", str(self.manifest_path),
                "--target-id", target_id,
                "--input", str(input_file),
                "--timeout-ms", str(self.timeout_ms),
            ]
            if self.uvf_overlay is not None:
                base_cmd.extend(["--uvf-overlay", str(self.uvf_overlay)])
                run_env = None
            else:
                ovl_tmp = Path(tmp_dir) / "tmp"
                ovl_tmp.mkdir(parents=True, exist_ok=True)
                run_env = {**os.environ, "TMPDIR": str(ovl_tmp)}
            proc, err_msg, used_setarch = self._run_with_setarch(
                base_cmd,
                cwd,
                env=run_env,
                extra_timeout_sec=self._target_bootstrap_headroom_sec(target_id),
            )
        env = self.build_environment(target_id, setarch_disabled_aslr=used_setarch, diagnostic_events=0)
        return self._finish_engine_result(
            proc, err_msg, used_setarch,
            environment=env,
            firmware_sha256=self.manifest_firmware_sha256(),
            binary_sha256=self.target_binary_sha256(target_id),
        )

    def run_trace_out(
        self,
        target_id: str,
        input_bytes: bytes,
        trace_file: Path,
        maps_file: Path | None = None,
    ) -> EngineResult:
        """Execute firmfuzz-engine --mode trace-out and write trace.bin and maps.json."""
        engine_bin, cwd = self.engine_for(target_id)
        trace_abs = Path(trace_file).resolve()
        trace_abs.parent.mkdir(parents=True, exist_ok=True)
        maps_abs = Path(maps_file).resolve() if maps_file is not None else None
        if maps_abs is not None:
            maps_abs.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="stage3_trace_", dir=self._overlay_tmp_base()) as tmp_dir:
            input_file = Path(tmp_dir) / "input.bin"
            input_file.write_bytes(input_bytes)
            base_cmd = [
                str(engine_bin),
                "--mode", "trace-out",
                "--manifest", str(self.manifest_path),
                "--target-id", target_id,
                "--input", str(input_file),
                "--trace-file", str(trace_abs),
                "--timeout-ms", str(self.timeout_ms),
            ]
            if maps_abs is not None:
                base_cmd.extend(["--maps-file", str(maps_abs)])
            if self.uvf_overlay is not None:
                base_cmd.extend(["--uvf-overlay", str(self.uvf_overlay)])
                run_env = None
            else:
                ovl_tmp = Path(tmp_dir) / "tmp"
                ovl_tmp.mkdir(parents=True, exist_ok=True)
                run_env = {**os.environ, "TMPDIR": str(ovl_tmp)}
            proc, err_msg, used_setarch = self._run_with_setarch(
                base_cmd,
                cwd,
                env=run_env,
                extra_timeout_sec=self._target_bootstrap_headroom_sec(target_id),
            )
        env = self.build_environment(target_id, setarch_disabled_aslr=used_setarch, diagnostic_events=1_000_000)
        return self._finish_engine_result(
            proc, err_msg, used_setarch,
            environment=env,
            firmware_sha256=self.manifest_firmware_sha256(),
            binary_sha256=self.target_binary_sha256(target_id),
        )

    def open_batch_session(self, target_id: str, bootstrap_input: bytes) -> "BatchReplaySession | None":
        """Launch a persistent --mode batch-replay snapshot worker for fast ddmin."""
        session = BatchReplaySession(self, target_id, bootstrap_input)
        if session.start():
            return session
        session.close()
        return None


class BatchReplaySession:
    """Persistent Stage 2 --mode batch-replay worker for fast CoW-snapshot ddmin."""

    def __init__(self, runner: Stage2Runner, target_id: str, bootstrap_input: bytes):
        self._runner = runner
        self._target_id = target_id
        self._bootstrap_input = bootstrap_input
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._buf = bytearray()
        self._used_setarch = False
        self._env: dict | None = None
        self._fw_sha: str | None = None
        self._bin_sha: str | None = None
        self._seq = 0

    def _readline_timeout(self, timeout_sec: float) -> str | None:
        if self._proc is None or self._proc.stdout is None:
            return None
        fd = self._proc.stdout.fileno()
        deadline = time.monotonic() + timeout_sec
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[:nl]).decode("utf-8", "replace")
                del self._buf[: nl + 1]
                return line
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            ready, _, _ = select.select([fd], [], [], rem)
            if not ready:
                return None
            chunk = os.read(fd, 65536)
            if not chunk:
                return None
            self._buf.extend(chunk)

    def start(self) -> bool:
        try:
            engine_bin, cwd = self._runner.engine_for(self._target_id)
        except (OSError, FileNotFoundError, ValueError):
            return False

        self._tmp = tempfile.TemporaryDirectory(
            prefix="stage3_batch_", dir=self._runner._overlay_tmp_base()
        )
        tmp_path = Path(self._tmp.name)
        boot_file = tmp_path / "bootstrap.bin"
        boot_file.write_bytes(self._bootstrap_input)

        base_cmd = [
            str(engine_bin),
            "--mode", "batch-replay",
            "--manifest", str(self._runner.manifest_path),
            "--target-id", self._target_id,
            "--input", str(boot_file),
            "--timeout-ms", str(self._runner.timeout_ms),
        ]
        if self._runner.uvf_overlay is not None:
            base_cmd.extend(["--uvf-overlay", str(self._runner.uvf_overlay)])
            run_env = None
        else:
            ovl_tmp = tmp_path / "tmp"
            ovl_tmp.mkdir(parents=True, exist_ok=True)
            run_env = {**os.environ, "TMPDIR": str(ovl_tmp)}

        use_setarch = bool(self._runner._setarch_bin and self._runner._setarch_ok is not False)
        cmd = (
            [self._runner._setarch_bin, self._runner._machine, "-R", *base_cmd]
            if use_setarch
            else base_cmd
        )
        self._used_setarch = use_setarch
        try:
            self._proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                env=run_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError:
            return False

        boot_deadline = (
            time.monotonic()
            + max(15.0, (self._runner.timeout_ms / 1000.0) + 10.0)
            + self._runner._target_bootstrap_headroom_sec(self._target_id)
        )
        while True:
            rem = boot_deadline - time.monotonic()
            if rem <= 0:
                return False
            line = self._readline_timeout(rem)
            if line is None:
                return False
            stripped = line.strip()
            if stripped == '{"batch_ready":true}':
                break
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    if json.loads(stripped).get("batch_ready") is True:
                        break
                except json.JSONDecodeError:
                    pass

        self._env = self._runner.build_environment(
            self._target_id,
            setarch_disabled_aslr=self._used_setarch,
            diagnostic_events=0,
        )
        self._fw_sha = self._runner.manifest_firmware_sha256()
        self._bin_sha = self._runner.target_binary_sha256(self._target_id)
        self._warmup()
        return True

    def _warmup(self, max_iters: int = 4) -> None:
        """Prime the snapshot worker before it is handed back for parity probing.

        The first execution(s) after boot run with a cold QEMU translation-block
        cache, so for a heavy target an exec can exceed the per-exec timeout and
        report a spurious "timeout" (no trigger) even on a known-crashing input --
        measured on minidlna: the first replay times out, every replay after it
        reproduces 100% of the time. Triage's batch parity probe runs the original
        exactly once; a cold-cache false negative there wrongly discards the whole
        session and falls back to per-candidate cold boots (orders of magnitude
        slower). Replay the bootstrap input until a run reaches its *triggered*
        outcome -- that forces QEMU to translate the entire crash path once -- so
        the parity probe and ddmin trials that follow run on a fully warm worker.
        Purely a warm-up: results are discarded and every candidate still restores
        the CoW snapshot, so this changes timing only, never a verdict.
        """
        for _ in range(max(1, max_iters)):
            res = self.run_candidate(self._bootstrap_input)
            if res is None:
                return
            verdict = res.verdict if isinstance(res.verdict, dict) else None
            if verdict is not None and verdict.get("triggered"):
                return

    def run_candidate(self, input_bytes: bytes) -> EngineResult | None:
        if self._proc is None or self._proc.stdin is None or self._proc.poll() is not None:
            return None
        try:
            if len(input_bytes) <= 65536:
                req = f"hex:{input_bytes.hex()}\n".encode("ascii")
            else:
                assert self._tmp is not None
                cand_file = Path(self._tmp.name) / f"cand_{self._seq}.bin"
                self._seq += 1
                cand_file.write_bytes(input_bytes)
                req = f"file:{cand_file}\n".encode("utf-8")
            self._proc.stdin.write(req)
            self._proc.stdin.flush()
        except OSError:
            return None

        deadline = time.monotonic() + max(2.0, (self._runner.timeout_ms / 1000.0) + 5.0)
        verdict = None
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            line = self._readline_timeout(rem)
            if line is None:
                return None
            verdict = parse_verdict(line)
            if verdict is not None:
                break

        fake_proc = subprocess.CompletedProcess(
            ["firmfuzz-engine", "--mode", "batch-replay"],
            0,
            stdout=json.dumps(verdict, sort_keys=True, separators=(",", ":")),
            stderr="",
        )
        return self._runner._finish_engine_result(
            fake_proc,
            None,
            self._used_setarch,
            environment=self._env,
            firmware_sha256=self._fw_sha,
            binary_sha256=self._bin_sha,
        )

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin is not None and not self._proc.stdin.closed:
                    self._proc.stdin.write(b"QUIT\n")
                    self._proc.stdin.flush()
                    self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                try:
                    self._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            if self._proc.stdout is not None:
                try:
                    self._proc.stdout.close()
                except OSError:
                    pass
            self._proc = None
        if self._tmp is not None:
            try:
                self._tmp.cleanup()
            except OSError:
                pass
            self._tmp = None


def _provenance_mismatches(
    row: dict,
    measured_env: dict | None,
    measured_fw: str | None,
    measured_bin: str | None,
    *,
    phase: str,
    strict_aslr_match: bool = False,
    extra_mismatches: tuple[str, ...] = (),
) -> list[str]:
    """Compare expected observation/reference provenance against measured replay provenance."""
    mismatches: list[str] = list(extra_mismatches)
    expected_fw = row.get("firmware_sha256")
    if expected_fw is not None and measured_fw != expected_fw:
        mismatches.append(f"firmware_sha256 mismatch (expected {expected_fw}, got {measured_fw})")
    expected_bin = row.get("binary_sha256")
    if expected_bin is not None and measured_bin != expected_bin:
        mismatches.append(f"binary_sha256 mismatch (expected {expected_bin}, got {measured_bin})")
    if (row.get("team_source") or {}).get("qemu_cpu") == "host":
        mismatches.append("expected qemu_cpu=='host' is not a pinned CPU model")

    expected_env = row.get("environment")
    if expected_env is not None:
        if measured_env is None:
            mismatches.append("measured environment is missing")
        else:
            for key in ("harness_id", "harness_sha256", "emulator", "cpu", "initial_state_sha256"):
                exp_val = expected_env.get(key)
                meas_val = measured_env.get(key)
                if exp_val is not None and meas_val != exp_val:
                    mismatches.append(f"environment.{key} mismatch (expected {exp_val}, got {meas_val})")
            exp_aslr = expected_env.get("aslr")
            meas_aslr = measured_env.get("aslr")
            if (strict_aslr_match or exp_aslr is not None) and meas_aslr != exp_aslr:
                mismatches.append(f"environment.aslr mismatch (expected {exp_aslr}, got {meas_aslr})")
            exp_limits = expected_env.get("limits")
            if isinstance(exp_limits, dict):
                meas_limits = measured_env.get("limits")
                if not isinstance(meas_limits, dict):
                    mismatches.append("environment.limits is missing")
                else:
                    limit_keys = ("timeout_ms", "memory_bytes", "instruction_limit")
                    if phase != "diagnostic":
                        limit_keys = (*limit_keys, "diagnostic_events")
                    for lkey in limit_keys:
                        if lkey in exp_limits and exp_limits[lkey] is not None and meas_limits.get(lkey) != exp_limits[lkey]:
                            mismatches.append(
                                f"environment.limits.{lkey} mismatch (expected {exp_limits[lkey]}, got {meas_limits.get(lkey)})"
                            )
    return mismatches


def _direct_request_record(
    row: dict,
    data: bytes,
    phase: str,
    attempt: int,
    *,
    environment: dict | None = None,
    firmware_sha256: str | None = None,
    binary_sha256: str | None = None,
) -> dict:
    request = {
        "schema_version": "1.0",
        "event_id": row["event_id"],
        "campaign_id": row.get("campaign_id"),
        "input_sha256": sha(data),
        "input_size": len(data),
        "target_id": row["target_id"],
        "firmware_sha256": firmware_sha256,
        "binary_sha256": binary_sha256,
        "origin": row.get("origin") or "recorded",
        "environment": environment,
        "clean_state_required": True,
        "diagnostic_level": "causal_summary" if phase == "diagnostic" else "basic",
        "attempt": attempt,
        "phase": phase,
    }
    request["request_id"] = sha(json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    validate(request, DIRECT_REQUEST)
    return request


def _direct_attempt_record(
    row: dict,
    data: bytes,
    phase: str,
    attempt_idx: int,
    expected: BugSignature,
    res: EngineResult,
    retain: Callable[[bytes], str] | None,
    *,
    environment: dict | None = None,
    firmware_sha256: str | None = None,
    binary_sha256: str | None = None,
    strict_aslr_match: bool = False,
    extra_mismatches: tuple[str, ...] = (),
) -> tuple[dict, bool]:
    measured_env = res.environment if res.environment is not None else environment
    measured_fw = res.firmware_sha256 if res.firmware_sha256 is not None else firmware_sha256
    measured_bin = res.binary_sha256 if res.binary_sha256 is not None else binary_sha256
    req = _direct_request_record(
        row, data, phase, attempt_idx,
        environment=measured_env, firmware_sha256=measured_fw, binary_sha256=measured_bin,
    )
    raw_sha = retain(res.raw_bytes) if retain is not None else sha(res.raw_bytes)

    mismatches = _provenance_mismatches(
        row,
        measured_env,
        measured_fw,
        measured_bin,
        phase=phase,
        strict_aslr_match=strict_aslr_match,
        extra_mismatches=extra_mismatches,
    )
    env = req["environment"]
    pinned = bool(
        not mismatches
        and res.setarch_disabled_aslr
        and env is not None
        and env.get("aslr") == "disabled"
        and env.get("cpu") not in (None, "host", "")
        and all(env.get(key) is not None for key in ("emulator", "harness_id", "harness_sha256", "initial_state_sha256"))
        and req["firmware_sha256"]
        and req["binary_sha256"]
    )

    if res.state in ("error", "timeout") or res.verdict is None:
        state = res.state
        resp_status = "error"
        matched = False
        reason = res.reason
        clean_observed = False if mismatches else None
    elif mismatches:
        state = "environment_or_target_changed"
        resp_status = "available"
        matched = False
        reason = "Replay provenance mismatch: " + "; ".join(mismatches)
        clean_observed = False
    else:
        matched, reason = expected.matches(res.verdict)
        state = "match" if matched else "miss"
        resp_status = "available"
        clean_observed = True if pinned else None
        if phase in ("final", "diagnostic") and not pinned:
            state = "clean_state_unverified"
            matched = False
            reason = "ASLR, target identity, or the pinned replay environment was unverified."

    response = {
        "schema_version": "1.0",
        "request_id": req["request_id"],
        "status": resp_status,
        "clean_state_observed": clean_observed,
        "reason": reason,
        "observation": res.verdict,
    }
    validate(response, DIRECT_RESPONSE)
    attempt = {
        "request": req,
        "state": state,
        "response": response,
        "raw_response_sha256": raw_sha,
    }
    return attempt, matched


def build_repro_script(
    manifest_path: Path,
    target_id: str,
    engine_bin: Path,
    timeout_ms: int,
    *,
    default_input_expr: str = "$SCRIPT_DIR/crash_input.bin",
    uvf_overlay: Path | None = None,
    work_dir: Path | None = None,
    input_sha256: str | None = None,
) -> str:
    """Build a portable standalone POSIX shell script replaying crash_input.bin via Stage 2."""
    default_workdir = str(work_dir) if work_dir is not None else ""
    default_overlay = str(uvf_overlay) if uvf_overlay is not None else ""
    sha_comment = f"# minimal-input-sha256: {input_sha256}\n" if input_sha256 else ""
    return (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        f"{sha_comment}"
        'SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
        f'INPUT_FILE="${{1:-{default_input_expr}}}"\n'
        'case "$INPUT_FILE" in\n'
        '    /*) ;;\n'
        '    *) INPUT_FILE="$(pwd)/$INPUT_FILE" ;;\n'
        "esac\n"
        f'ENGINE_BIN="${{FIRMFUZZ_ENGINE_BIN:-{engine_bin}}}"\n'
        f'MANIFEST="${{FIRMFUZZ_MANIFEST:-{manifest_path}}}"\n'
        f'WORKDIR="${{FIRMFUZZ_WORKDIR:-{default_workdir}}}"\n'
        f'UVF_OVERLAY="${{FIRMFUZZ_UVF_OVERLAY:-{default_overlay}}}"\n'
        'if [ -n "${FIRMFUZZ_WORKDIR:-}" ]; then\n'
        '    cd "$FIRMFUZZ_WORKDIR"\n'
        'elif [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then\n'
        '    cd "$WORKDIR"\n'
        "fi\n"
        'set -- --mode single-shot \\\n'
        '    --manifest "$MANIFEST" \\\n'
        f'    --target-id "{target_id}" \\\n'
        '    --input "$INPUT_FILE" \\\n'
        f"    --timeout-ms {timeout_ms}\n"
        'if [ -n "$UVF_OVERLAY" ]; then\n'
        '    set -- "$@" --uvf-overlay "$UVF_OVERLAY"\n'
        "fi\n"
        'if command -v setarch >/dev/null 2>&1 && setarch "$(uname -m)" -R /bin/true 2>/dev/null; then\n'
        '    exec setarch "$(uname -m)" -R "$ENGINE_BIN" "$@"\n'
        "fi\n"
        'exec "$ENGINE_BIN" "$@"\n'
    )


class LiveReplayVerifier:
    """Orchestrates oracle-aware minimization and 3x cold-boot verification."""

    def __init__(
        self,
        runner: Stage2Runner,
        *,
        minimize: bool = True,
        max_min_trials: int = 128,
        retain: Callable[[bytes], str] | None = None,
    ):
        self.runner = runner
        self.minimize = minimize
        self.max_min_trials = max(0, max_min_trials)
        self.retain = retain

    def _record_attempt(
        self,
        row: dict,
        data: bytes,
        phase: str,
        attempt_idx: int,
        expected: BugSignature,
        res: EngineResult,
        *,
        strict_aslr_match: bool = False,
        seen_exec_ids: set[str] | None = None,
    ) -> tuple[dict, bool]:
        extra: list[str] = []
        disk_mismatch = self.runner.binary_mismatch_reason(row["target_id"])
        if disk_mismatch:
            extra.append(disk_mismatch)
        if isinstance(res.verdict, dict):
            exec_id = res.verdict.get("execution_id")
            if isinstance(exec_id, str) and exec_id:
                if seen_exec_ids is not None:
                    if exec_id in seen_exec_ids:
                        extra.append(f"reused execution_id {exec_id}")
                    else:
                        seen_exec_ids.add(exec_id)
        return _direct_attempt_record(
            row,
            data,
            phase,
            attempt_idx,
            expected,
            res,
            self.retain,
            environment=res.environment,
            firmware_sha256=res.firmware_sha256,
            binary_sha256=res.binary_sha256,
            strict_aslr_match=strict_aslr_match,
            extra_mismatches=tuple(extra),
        )

    @staticmethod
    def _lock_reference_provenance(ref_row: dict, attempt: dict) -> tuple[dict, bool]:
        req = attempt.get("request") or {}
        locked = False
        updated = dict(ref_row)
        if updated.get("environment") is None and req.get("environment") is not None:
            updated["environment"] = dict(req["environment"])
            locked = True
        if updated.get("firmware_sha256") is None and req.get("firmware_sha256") is not None:
            updated["firmware_sha256"] = req["firmware_sha256"]
        if updated.get("binary_sha256") is None and req.get("binary_sha256") is not None:
            updated["binary_sha256"] = req["binary_sha256"]
        return updated, locked

    def _minimize(
        self,
        row: dict,
        original: bytes,
        expected: BugSignature,
        *,
        strict_aslr_match: bool = False,
        seen_exec_ids: set[str] | None = None,
        progress_cb: Callable[[str], None] | None = None,
        allow_batch: bool = True,
    ) -> tuple[bytes, dict]:
        trials: list[dict] = []
        memo: dict[bytes, bool] = {original: True}
        complete = True
        provenance_drifted = False
        effective_max_trials = self.max_min_trials
        if (
            effective_max_trials > 8
            and hasattr(self.runner, "_target_bootstrap_headroom_sec")
            and self.runner._target_bootstrap_headroom_sec(row["target_id"]) > 0
        ):
            effective_max_trials = 8

        batch_session: BatchReplaySession | None = None
        if allow_batch and effective_max_trials > 0 and hasattr(self.runner, "open_batch_session"):
            cand_batch = self.runner.open_batch_session(row["target_id"], original)
            if cand_batch is not None:
                for _probe in range(3):
                    probe_res = cand_batch.run_candidate(original)
                    if probe_res is None:
                        break
                    _, probe_ok = self._record_attempt(
                        row,
                        original,
                        "reduction",
                        0,
                        expected,
                        probe_res,
                        strict_aslr_match=strict_aslr_match,
                        seen_exec_ids=None,
                    )
                    if probe_ok:
                        batch_session = cand_batch
                        break
                if batch_session is None:
                    cand_batch.close()

        used_batch = batch_session is not None
        if progress_cb is not None and effective_max_trials > 0:
            mode_lbl = "batch-replay" if batch_session is not None else "cold-boot single-shot"
            progress_cb(f"minimizing {len(original)}B ({mode_lbl}, max {effective_max_trials} trials) ...")

        last_progress_emit = time.monotonic()

        def test_candidate(candidate: bytes) -> bool:
            nonlocal complete, provenance_drifted, batch_session, last_progress_emit
            if candidate in memo:
                return memo[candidate]
            if len(trials) >= effective_max_trials:
                complete = False
                return False
            res = None
            used_cold = False
            if batch_session is not None:
                res = batch_session.run_candidate(candidate)
                if res is None:
                    batch_session.close()
                    batch_session = None
            if res is None:
                used_cold = True
                res = self.runner.run_single_shot(row["target_id"], candidate)
            attempt_idx = len(trials)
            attempt, ok = self._record_attempt(
                row,
                candidate,
                "reduction",
                attempt_idx,
                expected,
                res,
                strict_aslr_match=strict_aslr_match,
                seen_exec_ids=seen_exec_ids,
            )
            if attempt["state"] == "environment_or_target_changed":
                provenance_drifted = True
            trials.append(attempt)
            memo[candidate] = ok
            now = time.monotonic()
            if progress_cb is not None and (ok or used_cold or (now - last_progress_emit) >= 1.0):
                last_progress_emit = now
                status_tag = f"reduced -> {len(candidate)}B" if ok else attempt["state"]
                progress_cb(f"ddmin trial {len(trials)}/{effective_max_trials} ({status_tag})")
            return ok

        current = original
        try:
            if len(current) > 1 and effective_max_trials > 0:
                n = 2
                while len(current) >= 2:
                    if len(trials) >= effective_max_trials:
                        complete = False
                        break
                    length = len(current)
                    step = length // n
                    rem = length % n
                    chunks = []
                    offset = 0
                    for idx in range(n):
                        end = offset + step + (1 if idx < rem else 0)
                        chunks.append((offset, end))
                        offset = end

                    reduced = False
                    for start, end in chunks:
                        if end <= start:
                            continue
                        candidate = current[:start] + current[end:]
                        if test_candidate(candidate):
                            current = candidate
                            n = max(n - 1, 2)
                            reduced = True
                            break
                    if not reduced:
                        if n >= len(current):
                            break
                        n = min(len(current), n * 2)

            if len(current) > 0:
                if effective_max_trials <= 0:
                    complete = False
                elif test_candidate(b""):
                    current = b""

            if complete and len(trials) < effective_max_trials and len(current) > 0:
                idx = 0
                while idx < len(current):
                    if current[idx] != 0:
                        if len(trials) >= effective_max_trials:
                            complete = False
                            break
                        candidate = current[:idx] + b"\x00" + current[idx + 1 :]
                        if test_candidate(candidate):
                            current = candidate
                    idx += 1
        finally:
            if batch_session is not None:
                batch_session.close()

        if used_batch and current != original:
            verify_res = self.runner.run_single_shot(row["target_id"], current)
            _, verify_ok = self._record_attempt(
                row,
                current,
                "reduction",
                len(trials),
                expected,
                verify_res,
                strict_aslr_match=strict_aslr_match,
                seen_exec_ids=None,
            )
            if not verify_ok:
                if progress_cb is not None:
                    progress_cb("batch-replay drift detected; falling back to cold-boot ddmin ...")
                return self._minimize(
                    row,
                    original,
                    expected,
                    strict_aslr_match=strict_aslr_match,
                    seen_exec_ids=seen_exec_ids,
                    progress_cb=progress_cb,
                    allow_batch=False,
                )

        if provenance_drifted:
            complete = False

        reduction = {
            "budget": effective_max_trials,
            "complete": complete,
            "size": len(current),
            "sha256": sha(current),
            "trials": trials,
        }
        return current, reduction

    def _trace_and_slice_with_receipt(
        self,
        row: dict,
        input_bytes: bytes,
        verdict_hint: dict | None = None,
        *,
        expected: BugSignature | None = None,
        target: dict | None = None,
        uvf_root: Path | None = None,
        strict_aslr_match: bool = False,
        seen_exec_ids: set[str] | None = None,
    ) -> tuple[dict | None, dict | None, dict]:
        """Run --mode trace-out, require a matching live pinned verdict, and perform backward slicing."""
        from .taint_slicer import slice_from_files

        del verdict_hint
        sig = expected or BugSignature.from_observation(row)
        target_id = row["target_id"]
        _, work_dir = self.runner.engine_for(target_id)
        with tempfile.TemporaryDirectory(prefix="stage3_slice_") as tmp_dir:
            tmp = Path(tmp_dir)
            trace_file = tmp / "trace.bin"
            maps_file = tmp / "maps.json"
            trace_res = self.runner.run_trace_out(target_id, input_bytes, trace_file, maps_file)
            diag_attempt, diag_ok = self._record_attempt(
                row,
                input_bytes,
                "diagnostic",
                0,
                sig,
                trace_res,
                strict_aslr_match=strict_aslr_match,
                seen_exec_ids=seen_exec_ids,
            )
            if not (trace_file.is_file() and maps_file.is_file()):
                return None, trace_res.verdict, diag_attempt
            if not diag_ok or trace_res.verdict is None or not trace_res.verdict.get("triggered"):
                return None, trace_res.verdict, diag_attempt
            try:
                slice_doc = slice_from_files(
                    trace_file,
                    maps_file,
                    target=target,
                    verdict=trace_res.verdict,
                    uvf_root=uvf_root,
                    base_dir=work_dir,
                    raw_id=row["event_id"],
                    target_id=target_id,
                    allow_partial=True,
                )
            except (OSError, ValueError):
                return None, trace_res.verdict, diag_attempt
            return slice_doc, trace_res.verdict, diag_attempt

    def trace_and_slice(
        self,
        row: dict,
        input_bytes: bytes,
        verdict_hint: dict | None = None,
        *,
        expected: BugSignature | None = None,
        target: dict | None = None,
        uvf_root: Path | None = None,
    ) -> tuple[dict | None, dict | None]:
        """Run --mode trace-out and Capstone backward taint slicing, failing open cleanly if trace unavailable."""
        slice_doc, trace_verdict, _ = self._trace_and_slice_with_receipt(
            row,
            input_bytes,
            verdict_hint,
            expected=expected,
            target=target,
            uvf_root=uvf_root,
        )
        return slice_doc, trace_verdict

    def verify_observation(
        self,
        row: dict,
        data: bytes,
        *,
        trace_slice: bool = False,
        target: dict | None = None,
        uvf_root: Path | None = None,
        progress_cb: Callable[[str], None] | None = None,
    ) -> dict:
        """Run preliminary check, optional minimization, 3x cold-boot verification, and optional trace slicing."""
        target_id = row["target_id"]
        
        binary_sha, binary_error = self.runner.target_binary_info(target_id, require_measurement=True)
        if binary_error is not None and "unavailable for verification" in binary_error:
            return {
                "reproduction": {
                    "status": "inconclusive",
                    "matches": 0,
                    "comparable": 0,
                    "attempts": [],
                    "preliminary": {
                        "request": {"target_id": target_id, "event_id": row.get("event_id")},
                        "state": "error",
                        "response": {
                            "status": "error",
                            "reason": binary_error,
                            "clean_state_observed": None,
                            "observation": None
                        },
                        "raw_response_sha256": None,
                    },
                    "reduction": None,
                    "evidence_origin": row.get("origin", "recorded"),
                    "binary_validation_error": binary_error,
                },
                "minimal_bytes": None,
                "repro_script": None,
                "signature": BugSignature.from_observation(row),
                "preliminary_verdict": None,
                "taint_slice": None,
                "trace_verdict": None,
                "diagnostic_receipt": None,
            }
        
        expected = BugSignature.from_observation(row)
        ref_row = dict(row)
        locked_from_attempt = False
        seen_exec_ids: set[str] = set()
        if isinstance(row.get("execution_id"), str) and row["execution_id"]:
            seen_exec_ids.add(row["execution_id"])

        if progress_cb is not None:
            progress_cb("preliminary cold-boot replay ...")
        prelim_res = self.runner.run_single_shot(target_id, data)
        prelim_attempt, prelim_ok = self._record_attempt(
            ref_row, data, "preliminary", 0, expected, prelim_res, seen_exec_ids=seen_exec_ids
        )
        prelim_state = prelim_attempt["state"]
        if prelim_res.state == "ok" and prelim_state in ("match", "miss"):
            ref_row, newly_locked = self._lock_reference_provenance(ref_row, prelim_attempt)
            locked_from_attempt = locked_from_attempt or newly_locked

        reduction = None
        candidate_data = data
        if prelim_ok and prelim_res.verdict is not None:
            expected = expected.refined_with_verdict(prelim_res.verdict)
            if self.minimize and self.max_min_trials > 0:
                candidate_data, reduction = self._minimize(
                    ref_row,
                    data,
                    expected,
                    strict_aslr_match=locked_from_attempt,
                    seen_exec_ids=seen_exec_ids,
                    progress_cb=progress_cb,
                )

        attempts: list[dict] = []
        last_match_verdict = None
        for idx in range(3):
            if progress_cb is not None:
                progress_cb(f"final cold-boot replay {idx + 1}/3 ({len(candidate_data)}B) ...")
            res = self.runner.run_single_shot(target_id, candidate_data)
            attempt, matched = self._record_attempt(
                ref_row,
                candidate_data,
                "final",
                idx,
                expected,
                res,
                strict_aslr_match=locked_from_attempt,
                seen_exec_ids=seen_exec_ids,
            )
            if attempt["state"] in ("match", "miss"):
                ref_row, newly_locked = self._lock_reference_provenance(ref_row, attempt)
                locked_from_attempt = locked_from_attempt or newly_locked
            if matched and res.verdict is not None:
                last_match_verdict = res.verdict
            attempts.append(attempt)

        hits = sum(a["state"] == "match" for a in attempts)
        misses = sum(a["state"] == "miss" for a in attempts)
        status = "inconclusive"
        if prelim_state in ("error", "timeout") and hits == 0 and misses == 0:
            status = "inconclusive"
        elif hits and (misses or prelim_state == "miss"):
            status = "intermittent"
        elif hits == 3:
            status = "stable" if prelim_state == "match" else "intermittent"
        elif misses == 3:
            status = "unreproduced"
        elif hits > 0:
            status = "intermittent"

        repro = {
            "status": status,
            "preliminary": prelim_attempt,
            "matches": hits,
            "comparable": hits + misses,
            "attempts": attempts,
            "reduction": reduction,
            "evidence_origin": row["origin"],
        }

        repro_script = None
        minimal_bytes = None
        taint_slice_doc = None
        trace_verdict = None
        diagnostic_receipt = None
        if status == "stable":
            engine_bin, work_dir = self.runner.engine_for(target_id)
            minimal_bytes = candidate_data
            repro_script = build_repro_script(
                self.runner.manifest_path,
                target_id,
                engine_bin,
                self.runner.timeout_ms,
                default_input_expr="$SCRIPT_DIR/crash_input.bin",
                uvf_overlay=self.runner.uvf_overlay,
                work_dir=work_dir,
                input_sha256=sha(candidate_data),
            )
            if trace_slice:
                if progress_cb is not None:
                    progress_cb("running trace-out & taint-slice ...")
                taint_slice_doc, trace_verdict, diagnostic_receipt = self._trace_and_slice_with_receipt(
                    ref_row,
                    candidate_data,
                    last_match_verdict or prelim_res.verdict,
                    expected=expected,
                    target=target,
                    uvf_root=uvf_root,
                    strict_aslr_match=locked_from_attempt,
                    seen_exec_ids=seen_exec_ids,
                )

        return {
            "reproduction": repro,
            "minimal_bytes": minimal_bytes,
            "repro_script": repro_script,
            "signature": expected,
            "preliminary_verdict": prelim_res.verdict,
            "taint_slice": taint_slice_doc,
            "trace_verdict": trace_verdict,
            "diagnostic_receipt": diagnostic_receipt,
        }
