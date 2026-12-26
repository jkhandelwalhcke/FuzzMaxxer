"""Wire contracts. Exported schemas have no remote references."""
from .contract import FLAG, HASH, ID, N, S, array, artifact, enum, evidence, nullable, obj

V = {"const": "1.0"}
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
TARGET_METRICS_PATH = "report/target_metrics.json"
BAG = {"type": "object"}
SIZE = {**N, "maximum": 16 << 20}
NUMBER = {"type": "number", "minimum": 0}


def record(**fields):
    return obj(fields, fields)


def extensions(fields, required):
    return {**obj(fields, required), "additionalProperties": True}


LIMITS = record(timeout_ms={**N, "minimum": 1}, memory_bytes=nullable(N),
                instruction_limit=nullable(N), diagnostic_events={**N, "maximum": 1_000_000})
ENV = record(environment_id=ID, harness_id=ID, harness_sha256=nullable(HASH),
             emulator=nullable(S), cpu=nullable(S), initial_state_sha256=nullable(HASH),
             aslr=nullable(enum("enabled", "disabled")), limits=LIMITS)
ORACLES = enum("shadow_call_stack_mismatch", "allocator_shadow_table", "cpu_loop_amplification",
               "memory_exhaustion", "information_disclosure", "guest_signal", "worksheet_check")
OUTCOME = record(kind=enum("normal", "abnormal", "failed", "unknown"),
                 fault_origin=nullable(enum("guest", "emulator", "harness", "host")),
                 guest_signal=nullable(S), duration_ms=nullable(NUMBER), detail=nullable(S))
RESOURCE = record(guest_peak_bytes=nullable(N), host_peak_bytes=nullable(N),
                  guest_instructions=nullable(N), progress_delta=nullable(N))
RAW = record(schema_version=V, event_id=ID, execution_id=ID, campaign_id=ID, target_id=ID,
             origin=enum("recorded", "synthetic"), producer=S, firmware_sha256=HASH, binary_sha256=HASH,
             environment=ENV, input={**artifact, "properties": {**artifact["properties"], "size": SIZE}},
             oracle=nullable(ORACLES), outcome=OUTCOME, resources=RESOURCE,
             oracle_evidence=array(artifact), diagnostic_trace=nullable(artifact))
TARGET = extensions({
    "id": ID, "binary_path": S, "binary_sha256": nullable(HASH), "target_library": nullable(S),
    "arch": S, "endianness": enum("big", "little"), "bits": {**N, "enum": [32, 64]},
    "harness_mode": S, "candidate_seams": array(BAG), "allocator_hooks": nullable(BAG),
    "linkage": nullable(S), "dict_path": nullable(S), "seeds_dir": nullable(S),
    "diff_priority_blocks": array(S), "vendor": nullable(S), "product": nullable(S),
    "version": nullable(S)
}, ("id", "binary_path", "arch", "endianness", "bits", "harness_mode"))
MANIFEST = extensions({
    "schema_version": V, "firmware_id": S, "sha256": HASH, "uvf_root": S, "targets": array(TARGET),
    "vendor": nullable(S), "product": nullable(S), "version": nullable(S)
}, ("firmware_id", "sha256", "uvf_root", "targets"))
LOCATION = record(module_sha256=HASH, file_offset=N)
MAPPING = record(module_sha256=HASH, start=N, end=N, file_offset=N)
ROUTE = record(node_ids={**array(ID), "minItems": 2}, service=S, input_influence=FLAG,
               authentication=nullable(enum("required", "none")), configuration=nullable(S))
SUMMARY = record(input_sha256=HASH, binary_sha256=HASH, method=ID, method_version=ID,
                 source=S, quality=enum("supported", "partial", "conflicting"),
                 complete=nullable(FLAG), window_events={**N, "maximum": 1_000_000},
                 observed_events={**N, "maximum": 1_000_000},
                 normalized_digest=nullable(HASH))
METRIC = record(value=S, basis=S)
WEAKNESS = enum("stack_buffer_overflow", "heap_buffer_overflow", "oob_read", "oob_write",
                "use_after_free", "double_free", "proven_no_exit", "algorithmic_amplification",
                "unbounded_resources", "uncontrolled_allocation", "unauthorized_disclosure",
                "divide_by_zero")
TRACE = record(schema_version=V, event_id=ID, execution_id=ID, input_sha256=HASH,
               binary_sha256=HASH, producer=S, completeness=enum("complete", "partial", "truncated", "unknown"),
               capabilities={**array(enum("locations", "stack", "context", "weakness", "route", "severity", "causal_summary")), "maxItems": 7},
               fault_location=nullable(LOCATION), raw_pc=nullable(N), mappings=nullable(array(MAPPING)),
               stack=nullable({**array(LOCATION), "maxItems": 256}), unwind=nullable(enum("reliable", "partial", "heuristic")),
               identity=nullable(evidence(ID)), coverage=nullable(evidence({**array(ID), "maxItems": 4096})),
               weakness=nullable(evidence(WEAKNESS)), route=nullable(evidence(ROUTE)),
               severity=nullable(evidence({"type": "object", "additionalProperties": METRIC})),
               causal_summary=nullable(artifact))
NODE = record(id=ID, kind=enum("external_service", "component", "entry", "harness"),
              binary_sha256=nullable(HASH), target_id=nullable(ID), description=S)
EDGE = record(source=ID, destination=ID, state=enum("static_possible", "unresolved", "contradictory"),
              evidence_refs=array(artifact), authentication=nullable(enum("required", "none")),
              configuration=nullable(S))
GRAPH = record(schema_version=V, firmware_sha256=HASH, nodes=array(NODE), relationships=array(EDGE))
REQUEST = record(schema_version=V, request_id=HASH, event_id=ID, campaign_id=ID, input_sha256=HASH, input_size=SIZE,
                 target_id=ID, firmware_sha256=HASH, binary_sha256=HASH, origin=enum("recorded", "synthetic"),
                 environment=ENV, clean_state_required={"const": True},
                 diagnostic_level=enum("basic", "causal_summary"), attempt=N,
                 phase=enum("preliminary", "reduction", "final", "diagnostic"))
RESPONSE = record(schema_version=V, request_id=HASH, status=enum("available", "unsupported", "error"),
                  clean_state_observed=nullable(FLAG), reason=S, observation=nullable(RAW))
ATTEMPT = record(request=REQUEST, state=S, response=nullable(RESPONSE), raw_response_sha256=nullable(HASH))
REDUCTION = record(budget=N, complete=FLAG, size=SIZE, sha256=HASH, trials=array(ATTEMPT))
REPRO = record(status=enum("stable", "intermittent", "unreproduced", "inconclusive", "not_applicable"),
               preliminary=nullable(ATTEMPT), matches={**N, "maximum": 3}, comparable={**N, "maximum": 3},
               attempts={**array(ATTEMPT), "maxItems": 3}, reduction=nullable(REDUCTION),
               evidence_origin=enum("synthetic", "recorded"))
COUNTS = {"type": "object", "additionalProperties": N}
METRICS = record(schema_version=V, inputs=N, accepted=N, rejected=N, duplicate_events=N, duplicate_inputs=N,
                 infrastructure=N, findings=N, grouping_method=S, replay_requests=N,
                 diagnostic_requests=N, diagnostic_events=N, pair_comparisons=N,
                 pair_budget_exhausted=FLAG, reproduction_status_counts=COUNTS, group_status_counts=COUNTS)
TARGET_COUNTS = record(target_id=ID, origin=enum("recorded", "synthetic"), accepted_observations=N,
                       raw_triggers_total=N, infrastructure=N, findings=N, confirmed_defects=N,
                       reviewer_confirmed_vulnerabilities=N, unresolved_candidates_total=N,
                       flaky_candidates_total=N, findings_by_cwe=COUNTS)
TARGET_METRICS = record(schema_version=V, targets=array(TARGET_COUNTS))
ROOT_STATUS = enum("supported_root_cause_group", "likely_duplicate", "distinct_candidate",
                   "unresolved_group", "contradictory_evidence")
PAIR = record(peer=ID, status=ROOT_STATUS, supporting=array(S), contradictory=array(S), missing=array(S))
GROUPING = record(method=S, decisions={"type": "object", "additionalProperties": array(PAIR)},
                  pair_evidence_count=N)
CVSS = record(version={"const": "3.1"}, status=enum("pending", "provisional"),
              score=nullable({**NUMBER, "maximum": 10}), vector=nullable(S),
              severity=nullable(enum("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")),
              metrics=record(**{key: nullable(METRIC) for key in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")}),
              missing=array(S), derivation_basis=array(S), source=nullable(S))
REACHABILITY = record(status=enum("unknown", "static_possible", "harness_only", "runtime_observed",
                                 "service_level_supported", "synthetic_service_path", "contradictory"),
                      network_ingress=nullable(S), call_chain=nullable(array(ID)),
                      dynamic_trace_verified=nullable(FLAG), static_possible_path=nullable(array(ID)),
                      static_relationships=array(EDGE), runtime_relationships=array(EDGE),
                      runtime_route=nullable(ROUTE), authentication=nullable(enum("required", "none")),
                      configuration=nullable(S), limitations=array(S))
PATH = artifact["properties"]["path"]
OUTPUT_ARTIFACTS = record(original_blob=PATH, original_input=nullable(PATH), minimal_input=nullable(PATH),
                          minimal_input_bytes=nullable(SIZE), repro_script=nullable(PATH), taint_slice=nullable(PATH),
                          reproduction=PATH, environment=PATH, fault_evidence=PATH, reachability=PATH,
                          unavailable={"type": "object", "additionalProperties": S})
PROVENANCE = record(representative=ID, manifest_sha256=HASH, reachability_sha256=nullable(HASH), input_sha256=HASH,
                    binary_identity=enum("manifest_matched", "producer_reported"),
                    raw_events={"type": "object", "additionalProperties": HASH},
                    review=nullable(BAG), intelligence=nullable(BAG))
CWE = {**S, "pattern": r"^CWE-[1-9][0-9]*$"}
FINDING = record(
    schema_version=V, finding_id=ID, campaign_id=ID, target_id=ID, firmware_sha256=HASH, binary_sha256=HASH,
    event_ids={**array(ID), "minItems": 1}, origin=enum("synthetic", "recorded"), oracle_triggered=nullable(ORACLES),
    root_cause_slice_hash=nullable(HASH), root_cause_status=ROOT_STATUS,
    grouping_confidence=enum("supported", "likely", "unknown"), grouping=GROUPING,
    status=enum("stable_observation", "intermittent_observation", "inconclusive_observation",
                "unreproduced_observation", "unverified_observation", "confirmed_defect"),
    security_status=enum("unverified", "reviewer_confirmed_vulnerability"),
    cwe=nullable(CWE), cwe_candidates=array(CWE), cwe_status=enum("unknown", "candidate", "supported", "contradictory"),
    cwe_justification=S, cwe_evidence=array(artifact), cwe_missing_evidence=array(S), cwe_catalog_version=nullable(S),
    cve_status=enum("database_unavailable", "cve_dataset_unavailable", "insufficient_information", "no_local_match",
                    "potential_correlation", "independently_verified_correlation"),
    cve_candidates=array(BAG), provisional_cvss_v31=CVSS, factual_primitives=BAG,
    reproduction=REPRO, reachability_evidence=REACHABILITY, artifacts=OUTPUT_ARTIFACTS,
    limitations=array(S), provenance=PROVENANCE, disclosure=enum("confidential"),
)
REVIEW = record(schema_version=V, event_id=ID, input_sha256=HASH, reviewer=S,
                defect_basis=S, vulnerability_basis=nullable(S),
                cve_id=nullable({**S, "pattern": r"^CVE-\d{4}-\d{4,}$"}), cve_basis=nullable(S))
SCHEMAS = {
    "manifest": MANIFEST, "raw_finding": RAW, "reachability": GRAPH, "diagnostic_trace": TRACE,
    "replay_request": REQUEST, "replay_response": RESPONSE, "causal_summary": SUMMARY,
    "team_finding": FINDING, "triage_metrics": METRICS, "target_metrics": TARGET_METRICS, "team_review": REVIEW,
}

SUMMARY_FIELDS = record(
    schema_version=V, campaign_id=nullable(ID), findings=N, ingestion=COUNTS, infrastructure=N,
    origins=COUNTS, reviewer_confirmed_vulnerabilities=N, intelligence=nullable(BAG),
)["properties"]
CAMPAIGN_REPORT = obj(
    {**SUMMARY_FIELDS, "target_metrics": {"const": TARGET_METRICS_PATH}}, SUMMARY_FIELDS,
)
INGESTION_RECEIPT = obj(
    {"bundle": S, "status": enum("accepted", "duplicate", "rejected"), "raw_sha256": nullable(HASH),
     "event_id": ID, "duplicate_input": FLAG, "reason": S},
    ("bundle", "status", "raw_sha256"),
)
CLASSIFICATION_FIELDS = ("cwe", "cwe_candidates", "cwe_status", "cwe_justification", "cwe_evidence",
                         "cwe_missing_evidence", "cwe_catalog_version")
CLASSIFICATION = record(**{key: FINDING["properties"][key] for key in CLASSIFICATION_FIELDS})
MEMBER_FIELDS = {"row": RAW, "trace": nullable(TRACE), "replay": REPRO, "reachability": REACHABILITY,
                 "classification": CLASSIFICATION, "raw_sha256": HASH}
CAUSAL_DIAGNOSTIC = record(status=S, summary=nullable(SUMMARY), receipt=nullable(ATTEMPT))
REVIEW_RECEIPT = record(**REVIEW["properties"], receipt_sha256=HASH)
FAULT_MEMBER = obj(
    {**MEMBER_FIELDS, "causal_diagnostic": CAUSAL_DIAGNOSTIC, "review": REVIEW_RECEIPT},
    (*MEMBER_FIELDS, "causal_diagnostic"),
)
SARIF_TEXT = record(text=S)
SARIF_RESULT = record(
    ruleId=S, kind={"const": "review"}, level=enum("none", "note", "warning", "error"), message=SARIF_TEXT,
    locations={**array(record(physicalLocation=record(artifactLocation=record(uri=S)))),
               "minItems": 1, "maxItems": 1},
    properties=record(findingId=ID, origin=RAW["properties"]["origin"],
                      securityStatus=FINDING["properties"]["security_status"], confidential={"const": True}),
)
SARIF_RUN = record(
    tool=record(driver=record(name={"const": "Triage"}, version=V,
                              rules=array(record(id=S, shortDescription=SARIF_TEXT)))),
    results=array(SARIF_RESULT),
)
REPORT_SCHEMAS = {
    "campaign_summary": CAMPAIGN_REPORT,
    "ingestion": array(INGESTION_RECEIPT),
    "infrastructure": array(record(**MEMBER_FIELDS)),
    "finding_environment": {"type": "object", "additionalProperties": ENV},
    "finding_reproduction": {"type": "object", "additionalProperties": REPRO},
    "finding_reachability": {"type": "object", "additionalProperties": REACHABILITY},
    "fault_evidence": {"type": "object", "additionalProperties": FAULT_MEMBER},
    "findings_sarif": record(**{"$schema": {"const": SARIF_SCHEMA}, "version": {"const": "2.1.0"},
                                "runs": {**array(SARIF_RUN), "minItems": 1, "maxItems": 1}}),
}
ARCHIVE_SCHEMAS = {**SCHEMAS, **REPORT_SCHEMAS}


def wire_schema(name):
    """Keep each exported schema standalone while sharing repeated structures."""
    reusable = {"artifact": artifact, "environment": ENV, "rawFinding": RAW,
                "replayRequest": REQUEST, "replayResponse": RESPONSE, "attempt": ATTEMPT,
                "location": LOCATION, "relationship": EDGE}
    keys = {id(schema): key for key, schema in reusable.items()}
    definitions = {}

    def encode(node, *, inline=False):
        if isinstance(node, dict):
            key = keys.get(id(node))
            if key and not inline:
                if key not in definitions:
                    definitions[key] = encode(node, inline=True)
                return {"$ref": f"#/$defs/{key}"}
            return {k: encode(value) for k, value in node.items()}
        if isinstance(node, list):
            return [encode(value) for value in node]
        return node

    result = {"$schema": "https://json-schema.org/draft/2020-12/schema",
              **encode(ARCHIVE_SCHEMAS[name], inline=True)}
    if definitions:
        result["$defs"] = definitions
    return result
