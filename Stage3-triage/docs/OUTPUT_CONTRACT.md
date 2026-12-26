# Output contracts · version 1.0

Stage 3 publishes a new private directory to Stage 4 in one rename after analysis completes. Artifact paths in findings are relative to that output directory.

```text
output/
  blobs/<sha256>
  ingestion.json
  infrastructure.json
  findings/FF-001/
    finding.json
    reproduction.json
    environment.json
    fault_evidence.json
    reachability.json
    report.md
  report/
    campaign_summary.json
    triage_metrics.json
    target_metrics.json
    findings.sarif
```

## Finding

[team_finding-1.0.json](../schemas/team_finding-1.0.json) defines every required field. `finding-1.0.json` remains the schema of the legacy single-event report. The new team report preserves the key names in Final Pipeline Contract B.

| Fields | Meaning |
| --- | --- |
| `finding_id`, `campaign_id`, `target_id`, `firmware_sha256`, `binary_sha256`, `event_ids`, `origin` | Identity, group membership, and provenance boundary. IDs are assigned in sorted campaign order. They are scoped to one publication. Join across runs using source IDs and retained hashes. |
| `oracle_triggered`, `root_cause_slice_hash`, `root_cause_status`, `grouping_confidence`, `grouping` | Oracle and explained group decision. Group status is supported_root_cause_group, likely_duplicate, distinct_candidate, unresolved_group, or contradictory_evidence. Confidence is supported, likely, or unknown. A hash is present only for a mutually supported group and is the supplied method-qualified digest. A finding's evidence records preserve the method and source. |
| `status`, `security_status` | Stable, intermittent, unreproduced, inconclusive, unverified observation, or confirmed defect. A validated reviewer statement with vulnerability evidence is required for reviewer_confirmed_vulnerability. |
| `cwe`, `cwe_candidates`, `cwe_status`, `cwe_justification`, `cwe_evidence`, `cwe_missing_evidence`, `cwe_catalog_version` | Nullable primary ID, alternatives, classification status, evidence basis, missing evidence and catalog provenance. An oracle trigger alone is insufficient to label its mechanism. |
| `cve_status`, `cve_candidates` | Database unavailable, dataset unavailable, insufficient information, no local match, potential correlation, or independently verified correlation. Candidate records carry IDs, basis, and source. A local miss supplies no novelty conclusion. |
| `provisional_cvss_v31` | Version 3.1, pending or provisional status, nullable vector and base score (0–10), eight per-metric values or nulls, individual justifications, and source. Missing metrics keep both vector and score null. |
| `factual_primitives`, `reproduction`, `reachability_evidence` | Guest resources and supported observations, preliminary/final receipts, directional static and observed route evidence, and authentication/configuration assumptions. The finding carries one representative. Per-event files preserve differences within a group. |
| `artifacts`, `limitations`, `provenance`, `disclosure` | Relative paths, constraints, source digests and representative, and confidential disclosure marker. `artifacts.unavailable` explains each absent optional file. `taint_slice` is null because supplied causal summaries remain source evidence. |

A recorded original remains available via `artifacts.original_blob`. Private review records include the event/input identity, reviewer, defect basis, optional vulnerability basis, and optional independent CVE basis. [Review schema](../schemas/team_review-1.0.json)

## Campaign metrics and SARIF

[triage_metrics-1.0.json](../schemas/triage_metrics-1.0.json) has a schema version, counts of accepted/rejected/duplicate input and event records, infrastructure and findings, grouping method, basic replay and diagnostic lookup counts, observed diagnostic events, pair comparisons, pair budget status, and per-status counts. Counts are integers. A missing lookup can count as a request with no observed diagnostic events.

[target_metrics-1.0.json](../schemas/target_metrics-1.0.json) defines `report/target_metrics.json`. Each row covers one observed target and origin. It counts accepted observations, raw triggers eligible for assessment, infrastructure failures, grouped findings, confirmed defects, reviewer-confirmed vulnerabilities, unresolved groups, intermittent representatives, and findings by primary CWE. The report is deterministic. Stage 4 joins source events to engine timing when it needs CPU-seconds. [Field definitions](../../contracts/ARCHIVE.md#per-target-counts)

`campaign_summary.json` reports source coverage, ingestion counts, infrastructure, findings, reviewer-confirmed vulnerabilities, local intelligence snapshot, and the `target_metrics` path relative to the output root. `findings.sarif` emits a review note per finding with origin and confidentiality properties and relative finding locations. `check-output` verifies schemas, references, finding and event counts, retained hashes, the target report from its source observations and findings, and SARIF references. Older bundles without the target report and reference remain readable. [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os.html)

Use a fresh output directory for a rerun. If any raw record is rejected, the CLI publishes receipts and exits with status 1. A fatal campaign error exits with status 2.

The shared archive lists the published schemas for ingestion receipts, infrastructure records, per-finding sidecars, campaign summary, and the emitted SARIF shape. [Shared output schemas](../../contracts/ARCHIVE.md#stage-3-to-stage-4)
