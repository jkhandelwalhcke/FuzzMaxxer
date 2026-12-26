"""Private report shapes for observations read from the team handoff."""
from .contract import FLAG, HASH, N, S, array, nullable, obj
from .team_contract import (
    ATTEMPT, BAG, CAUSAL_DIAGNOSTIC, EDGE, ENV, FAULT_MEMBER, FINDING, NUMBER, PROVENANCE, RAW,
    REACHABILITY, REDUCTION, REPORT_SCHEMAS, REPRO, REQUEST, RESPONSE, SARIF_RESULT, SARIF_RUN, SUMMARY, TARGET_COUNTS,
    TARGET_METRICS, V, enum, record,
)


def replace_fields(schema, **fields):
    return {**schema, "properties": {**schema["properties"], **fields}}


MAPPED_MODULE = record(
    path=nullable(S),
    base_addr=S,
    end_addr=S,
)
STATIC_PATH_NODE = obj(
    {
        "id": S,
        "kind": S,
        "proto": nullable(S),
        "port": nullable(N),
        "rva": nullable(S),
        "unauthenticated": nullable(FLAG),
        "auth_evidence": nullable(S),
    },
    ("id", "kind"),
)
DYNAMIC_RVA_ENTRY = record(module=S, rva=S)

TEAM_SOURCE_METADATA = {
    "stage2_oracle": S,
    "requested_reachability_node_id": S,
    "fault_module": S,
    "fault_module_offset": S,
    "fault_addr": S,
    "access_type": S,
    "loop_backedge_pc": S,
    "oracle_detail": S,
    "call_stack_pcs": array(S),
    "mapped_modules": array(MAPPED_MODULE),
    "timestamp_sec": NUMBER,
    "cpu_seconds_elapsed": NUMBER,
    "harness_mode": S,
    "qemu_cpu": S,
}
TEAM_SOURCE = replace_fields(
    record(raw_sha256=HASH, trace_sha256=nullable(HASH), reachability_node_id=nullable(S),
           replay=array(record(request_id=S, request_sha256=HASH, response_sha256=HASH)), limitations=array(S)),
    **TEAM_SOURCE_METADATA,
)
IDENTITY = {"campaign_id": nullable(S), "target_id": S,
            "firmware_sha256": nullable(HASH), "binary_sha256": nullable(HASH)}
DIRECT_RAW = replace_fields(
    RAW, **IDENTITY, event_id=S, execution_id=S, environment={"type": "null"}, team_source=TEAM_SOURCE,
)
DIRECT_RAW["required"] = [*RAW["required"], "team_source"]
DIRECT_EDGE = replace_fields(EDGE, source=S, destination=S)
DIRECT_REACHABILITY = replace_fields(
    REACHABILITY,
    call_chain=nullable(array(S)),
    static_possible_path=nullable(array(S)),
    static_relationships=array(DIRECT_EDGE),
    static_path=array(STATIC_PATH_NODE),
    dynamic_call_chain_rvas=array(DYNAMIC_RVA_ENTRY),
    unauthenticated=nullable(FLAG),
    auth_evidence=nullable(S),
    confidence=enum("high", "medium", "low"),
    crash_function=nullable(S),
    attacker_path_to_crash=nullable(array(STATIC_PATH_NODE)),
)
DIRECT_REQUEST = replace_fields(
    REQUEST,
    event_id=S,
    campaign_id=nullable(S),
    target_id=S,
    firmware_sha256=nullable(HASH),
    binary_sha256=nullable(HASH),
    environment=nullable(ENV),
)
DIRECT_RESPONSE = replace_fields(
    RESPONSE,
    observation=nullable(BAG),
)
DIRECT_ATTEMPT = replace_fields(
    ATTEMPT,
    request=DIRECT_REQUEST,
    response=nullable(DIRECT_RESPONSE),
)
DIRECT_REDUCTION = replace_fields(
    REDUCTION,
    trials=array(DIRECT_ATTEMPT),
)
DIRECT_REPRO = replace_fields(
    REPRO,
    preliminary=nullable(DIRECT_ATTEMPT),
    attempts={**array(DIRECT_ATTEMPT), "maxItems": 3},
    reduction=nullable(DIRECT_REDUCTION),
)
DIRECT_SUMMARY = replace_fields(
    SUMMARY,
    binary_sha256=nullable(HASH),
)
DIRECT_CAUSAL_DIAGNOSTIC = replace_fields(
    CAUSAL_DIAGNOSTIC,
    summary=nullable(DIRECT_SUMMARY),
    receipt=nullable(DIRECT_ATTEMPT),
)
DIRECT_FINDING = replace_fields(
    FINDING, **IDENTITY, event_ids={**array(S), "minItems": 1},
    reproduction=DIRECT_REPRO,
    reachability_evidence=DIRECT_REACHABILITY,
    provenance=replace_fields(PROVENANCE, representative=S,
                              binary_identity=enum("producer_reported", "unavailable")),
)
DIRECT_TARGET_METRICS = replace_fields(TARGET_METRICS, targets=array(replace_fields(TARGET_COUNTS, target_id=S)))
DIRECT_SLICE_STEP = record(
    module=S,
    rva=S,
    mnemonic=S,
    op_str={"type": "string"},
    op=S,
    tainted_regs=array(S),
    mem_op=nullable(enum("read", "write")),
    mem_addr=nullable(S),
)
DIRECT_SLICE_ANCHOR = record(
    module=S,
    fault_rva=nullable(S),
    fault_addr=nullable(S),
    target_reg=S,
    disassembly=nullable(S),
)
DIRECT_TAINT_SLICE = record(
    schema_version=V,
    finding_id=S,
    raw_id=S,
    target_id=S,
    oracle=nullable(S),
    root_cause_slice_hash=nullable(HASH),
    slice_hash=nullable(HASH),
    anchor=DIRECT_SLICE_ANCHOR,
    backward_slice=array(DIRECT_SLICE_STEP),
    normalized_slice=array({**array(S), "minItems": 2, "maxItems": 2}),
    trace_event_count=N,
    window_truncated=FLAG,
)
DIRECT_SARIF_RESULT = replace_fields(
    SARIF_RESULT, properties=replace_fields(SARIF_RESULT["properties"]["properties"], finding_id=S),
)
DIRECT_SARIF = replace_fields(
    REPORT_SCHEMAS["findings_sarif"],
    runs={**REPORT_SCHEMAS["findings_sarif"]["properties"]["runs"],
          "items": replace_fields(SARIF_RUN, results=array(DIRECT_SARIF_RESULT))},
)
DIRECT_REPORT_SCHEMAS = {
    **REPORT_SCHEMAS,
    "findings_sarif": DIRECT_SARIF,
    "campaign_summary": replace_fields(REPORT_SCHEMAS["campaign_summary"], input_format={"const": "team"}),
    "ingestion": array(replace_fields(REPORT_SCHEMAS["ingestion"]["items"], event_id=S)),
    "infrastructure": array(replace_fields(
        REPORT_SCHEMAS["infrastructure"]["items"], row=DIRECT_RAW, replay=DIRECT_REPRO, reachability=DIRECT_REACHABILITY)),
    "finding_environment": {"type": "object", "additionalProperties": {"type": "null"}},
    "finding_reproduction": {"type": "object", "additionalProperties": DIRECT_REPRO},
    "fault_evidence": {"type": "object", "additionalProperties": replace_fields(
        FAULT_MEMBER,
        row=DIRECT_RAW,
        replay=DIRECT_REPRO,
        reachability=DIRECT_REACHABILITY,
        causal_diagnostic=DIRECT_CAUSAL_DIAGNOSTIC,
    )},
    "finding_reachability": {"type": "object", "additionalProperties": DIRECT_REACHABILITY},
}
