"""Conservative CWE hints for native observations with no mechanism evidence."""
from __future__ import annotations

from .direct_replay import normalize_oracle_label
from .team_assessment import classification


ORACLE_PRIMARY_CWE = {
    "shadow_call_stack_mismatch": "CWE-121",
    "heap_oob_write": "CWE-122",
    "heap_uaf": "CWE-416",
    "heap_double_free": "CWE-415",
    "heap_invalid_free": "CWE-763",
    "cpu_loop_amplification": "CWE-407",
    "loop_watchdog": "CWE-407",
    "memory_exhaustion_oom": "CWE-400",
    "oom_watchdog": "CWE-400",
    "outbound_info_leak": "CWE-200",
    "os_signal_crash": "CWE-119",
}

ORACLE_CWE_ALTERNATIVES = {
    "shadow_call_stack_mismatch": ["CWE-787"],
    "heap_oob_write": ["CWE-787"],
    "heap_uaf": [],
    "heap_double_free": [],
    "heap_invalid_free": ["CWE-590"],
    "cpu_loop_amplification": ["CWE-835"],
    "loop_watchdog": ["CWE-835"],
    "memory_exhaustion_oom": ["CWE-770", "CWE-789"],
    "oom_watchdog": ["CWE-770", "CWE-789"],
    "outbound_info_leak": ["CWE-125", "CWE-908"],
    "os_signal_crash": ["CWE-787", "CWE-125"],
}

ORACLE_CWE_CANDIDATES = {
    oracle: [ORACLE_PRIMARY_CWE[oracle]] + ORACLE_CWE_ALTERNATIVES.get(oracle, [])
    for oracle in ORACLE_PRIMARY_CWE
}

_NULL_PAGE_LIMIT = 0x1000
_WRITE_MNEMONIC_PREFIXES = ("str", "stm", "vst", "stos", "push")
_READ_MNEMONIC_PREFIXES = ("ldr", "ldm", "vld", "lods", "pop")


def _parse_fault_addr(live_obs: dict, team_source: dict, taint_slice: dict) -> tuple[int | None, str | None]:
    anchor = taint_slice.get("anchor") or {}
    for candidate in (
        live_obs.get("fault_addr"),
        team_source.get("fault_addr"),
        anchor.get("fault_addr"),
    ):
        if candidate is None:
            continue
        text = str(candidate).strip()
        if not text:
            continue
        try:
            addr_int = int(text, 0)
            return addr_int, f"0x{addr_int:x}"
        except ValueError:
            return None, text
    return None, None


def _infer_access_type(live_obs: dict, team_source: dict, taint_slice: dict) -> str | None:
    for candidate in (live_obs.get("access_type"), team_source.get("access_type")):
        if isinstance(candidate, str) and candidate.strip().lower() in ("read", "write"):
            return candidate.strip().lower()

    steps = taint_slice.get("backward_slice") or ()
    if steps:
        first_op = steps[0].get("mem_op")
        if first_op in ("read", "write"):
            return first_op

    anchor = taint_slice.get("anchor") or {}
    disasm = anchor.get("disassembly")
    if not disasm and steps:
        disasm = f"{steps[0].get('mnemonic', '')} {steps[0].get('op_str', '')}".strip()
    if not isinstance(disasm, str) or not disasm.strip():
        return None

    parts = disasm.strip().lower().split(None, 1)
    mn = parts[0]
    ops = parts[1] if len(parts) > 1 else ""
    if mn.startswith(_WRITE_MNEMONIC_PREFIXES) or (mn in ("sb", "sh", "sw", "sd", "swl", "swr", "sc", "stb", "sth", "stw", "std", "stwu")):
        return "write"
    if mn.startswith(_READ_MNEMONIC_PREFIXES) or (mn in ("lb", "lbu", "lh", "lhu", "lw", "lwl", "lwr", "ld", "ll", "lbz", "lhz", "lwz", "lwzu")):
        return "read"
    if mn.startswith("mov") and "," in ops:
        dst, src = ops.split(",", 1)
        if "[" in dst:
            return "write"
        if "[" in src:
            return "read"
    return None


def _is_tight_loop(live_obs: dict, team_source: dict) -> bool:
    if team_source.get("loop_backedge_pc"):
        return True
    detail = f"{live_obs.get('detail') or ''} {team_source.get('oracle_detail') or ''}".lower()
    return any(
        token in detail
        for token in ("tight back-edge", "back-edge loop", "infinite loop", "unreachable exit")
    )


def _select_live_observation(live_out: dict | None, replay: dict | None) -> tuple[dict, dict, bool]:
    repro = replay if replay is not None else ((live_out or {}).get("reproduction") or {})
    trace_obs = (live_out or {}).get("trace_verdict") or {}
    prelim_obs = (
        (live_out or {}).get("preliminary_verdict")
        or ((repro.get("preliminary") or {}).get("response") or {}).get("observation")
        or {}
    )
    attempt_obs = next(
        (
            ((a.get("response") or {}).get("observation") or {})
            for a in (repro.get("attempts") or ())
            if ((a.get("response") or {}).get("observation") or {}).get("triggered") is True
        ),
        {},
    )
    live_obs = (
        trace_obs if trace_obs.get("triggered") is True else (
            prelim_obs if prelim_obs.get("triggered") is True else attempt_obs
        )
    )
    live_confirmed = (
        repro.get("status") in ("stable", "intermittent")
        and live_obs.get("triggered") is True
    )
    return repro, live_obs, live_confirmed


def direct_classification(row, trace, db, *, live_out=None, replay=None, evidence_artifacts=None):
    """Evidence-backed CWE classification for direct Stage 2 findings."""
    result = classification(row, trace, db)
    if result["cwe_status"] != "unknown":
        return result

    team_source = row.get("team_source") or {}
    taint_slice = (live_out or {}).get("taint_slice") or {}
    repro, live_obs, live_confirmed = _select_live_observation(live_out, replay)
    fault_origin_verified = row["outcome"]["fault_origin"] == "guest" or live_confirmed
    if not fault_origin_verified:
        return result

    raw_oracle = live_obs.get("oracle") or team_source.get("stage2_oracle") or row.get("oracle")
    oracle = normalize_oracle_label(raw_oracle)

    fault_addr_int, fault_addr_hex = _parse_fault_addr(live_obs, team_source, taint_slice)
    access_type = _infer_access_type(live_obs, team_source, taint_slice)

    if oracle == "os_signal_crash":
        if fault_addr_int is not None and fault_addr_int < _NULL_PAGE_LIMIT:
            primary, alternatives = "CWE-476", ["CWE-119"]
        elif access_type == "write":
            primary, alternatives = "CWE-787", ["CWE-119"]
        elif access_type == "read":
            primary, alternatives = "CWE-125", ["CWE-119"]
        else:
            primary, alternatives = "CWE-119", ["CWE-787", "CWE-125"]
    elif oracle in ("cpu_loop_amplification", "loop_watchdog"):
        if _is_tight_loop(live_obs, team_source):
            primary, alternatives = "CWE-835", ["CWE-407"]
        else:
            primary, alternatives = "CWE-407", ["CWE-835"]
    else:
        primary = ORACLE_PRIMARY_CWE.get(oracle)
        alternatives = list(ORACLE_CWE_ALTERNATIVES.get(oracle, ()))

    if not primary:
        return result

    catalog_version = None
    primary_in_catalog = False
    if db is not None:
        versions = db.execute("SELECT version FROM cwe WHERE version IS NOT NULL LIMIT 1").fetchone()
        catalog_version = versions[0] if versions else None
        entry = db.execute("SELECT id FROM cwe WHERE id=?", (primary,)).fetchone()
        primary_in_catalog = entry is not None

    evidence_items = []
    seen_evidence = set()
    candidates_list = []
    if row.get("diagnostic_trace"):
        candidates_list.append(row["diagnostic_trace"])
    candidates_list.extend(row.get("oracle_evidence") or ())
    if evidence_artifacts:
        candidates_list.extend(evidence_artifacts)
    for item in candidates_list:
        if isinstance(item, dict) and {"path", "sha256", "size"} <= item.keys():
            key = (item["path"], item["sha256"])
            if key not in seen_evidence:
                seen_evidence.add(key)
                evidence_items.append({"path": item["path"], "sha256": item["sha256"], "size": item["size"]})

    parts = [f"Stage 2 reported {oracle}."]
    mod = live_obs.get("fault_module") or team_source.get("fault_module")
    rva = live_obs.get("fault_rva") or team_source.get("fault_module_offset")
    if mod and rva:
        parts.append(f"Fault site: {mod}+{rva}.")
    elif mod:
        parts.append(f"Fault module: {mod}.")
    elif rva:
        parts.append(f"Fault RVA: {rva}.")

    if fault_addr_hex is not None or access_type is not None:
        addr_desc = f"fault_addr={fault_addr_hex}" if fault_addr_hex is not None else "fault_addr=unknown"
        op_desc = f"access_type={access_type}" if access_type is not None else "access_type=unknown"
        parts.append(f"Memory access: {op_desc}, {addr_desc}.")

    if live_confirmed:
        matches = repro.get("matches", 0)
        comparable = repro.get("comparable", 0)
        parts.append(f"Live replay: {repro.get('status')} ({matches}/{comparable} matches).")
    elif row["outcome"]["fault_origin"] == "guest":
        parts.append("Producer attributed fault to guest execution.")

    slice_hash = taint_slice.get("root_cause_slice_hash")
    if slice_hash:
        step_count = len(taint_slice.get("normalized_slice") or ())
        parts.append(f"Backward taint slice: {step_count} steps (hash={slice_hash[:12]}).")

    alt_desc = f"Alternative classifications: {', '.join(alternatives)}." if alternatives else "No alternative classifications."
    parts.append(f"Classification: {primary} (primary). {alt_desc}")

    has_mechanism_slice = bool(live_confirmed and slice_hash)
    if db is not None and primary_in_catalog and has_mechanism_slice:
        cwe_status = "supported"
        missing_evidence = []
    else:
        cwe_status = "candidate"
        missing_evidence = []
        if not has_mechanism_slice:
            missing_evidence.append("diagnostic trace with weakness mechanism proof")
        if db is not None and not primary_in_catalog:
            missing_evidence.append(f"local catalog entry for {primary}")

    result.update(
        cwe=primary,
        cwe_candidates=alternatives,
        cwe_status=cwe_status,
        cwe_justification=" ".join(parts),
        cwe_catalog_version=catalog_version,
        cwe_missing_evidence=missing_evidence,
        cwe_evidence=evidence_items,
    )
    return result

