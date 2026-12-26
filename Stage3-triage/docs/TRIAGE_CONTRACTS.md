# Stage 3 versioned archive contracts

For native producer records, follow the [team integration guide](INTEGRATION.md). To read a versioned archive, run `triage/run.sh team CAMPAIGN OUTPUT` with one archive directory and a fresh output path. Stage 3 requires Stage 1's `manifest.json`, a `findings_raw/` directory, and one `raw_finding.json` plus valid artifact references for each Stage 2 observation. A campaign can ingest observations without reachability, diagnostics, a replay ledger, reviews, or an intelligence database. [CLI](../src/triage/cli.py) · [Ingestion](../src/triage/team_ingestion.py)

## Files to exchange

| Owner | Path or record | Required when | Schema |
| --- | --- | --- | --- |
| Stage 1 · Recon | `manifest.json` | Every campaign | [manifest](../schemas/manifest-1.0.json) |
| Stage 1 · Recon | `reachability.json` | Supplying the static graph | [reachability](../schemas/reachability-1.0.json) |
| Stage 2 · Engine | `findings_raw/<bundle>/raw_finding.json` and the referenced input file | Every observation | [raw_finding](../schemas/raw_finding-1.0.json) |
| Stage 2 · Engine | Referenced diagnostic JSON, e.g. `diagnostics/<execution_id>.json` | Supplying structured diagnostics | [diagnostic_trace](../schemas/diagnostic_trace-1.0.json) |
| Stage 2 · Engine | Referenced causal summary JSON | Supplying a normalized causal digest | [causal_summary](../schemas/causal_summary-1.0.json) |
| Stage 3 · Triage | Replay request object | Looking up a receipt | [replay_request](../schemas/replay_request-1.0.json) |
| Stage 2 · Engine | `replay_responses.jsonl`, one response per line | Supplying replay evidence | [replay_response](../schemas/replay_response-1.0.json) |
| Reviewer | JSON array passed via `--reviews` | Confirming a defect, vulnerability, or independent CVE correlation | [team_review (per item)](../schemas/team_review-1.0.json) |
| Stage 3 · Triage | `findings/<finding_id>/finding.json` | One per published finding | [team_finding](../schemas/team_finding-1.0.json) |
| Stage 3 · Triage | `report/triage_metrics.json` | Every published campaign | [triage_metrics](../schemas/triage_metrics-1.0.json) |
| Stage 3 · Triage | `report/target_metrics.json` | Every new publication | [target_metrics](../schemas/target_metrics-1.0.json) |

The table covers the `team` CLI. The `analyze` CLI takes a separate legacy event format. The JSON Schemas define field types. The runtime additionally checks file integrity, cross-record identity, and whether supplied evidence supports the resulting status. [Schema definitions](../src/triage/team_contract.py) · [CLI](../src/triage/cli.py)

## Wire rules

- Include every key listed as required by its schema, even when the value is nullable. Use `null` for an unavailable nullable measurement and `[]` when no items were supplied for a non-nullable array. Versioned records use the string `"1.0"`. The manifest version is optional. The causal summary object has no `schema_version` key.
- IDs match `^[A-Za-z0-9_.-]{1,100}$`. SHA-256 values are 64 lowercase hexadecimal characters. Strings have at least one character. Counts and offsets are nonnegative integers. JSON objects must have unique keys. Records reject unknown keys except where the schema allows them, including the manifest and its target entries.
- Every artifact reference is `{ "path": "<campaign-relative POSIX path>", "sha256": "<digest of file bytes>", "size": <exact byte count> }`. This applies to input bytes, oracle evidence, diagnostics, causal summaries, and graph evidence. Supply regular files with no symlink components. Paths may contain ordinary directory segments. Absolute paths, drive prefixes, URL-style paths, backslashes, empty segments, and `.` or `..` segments are rejected when opening artifacts. Manifest paths such as `uvf_root` and `binary_path` are upstream metadata.
- The limits are 10,000 entries under `findings_raw/`, 1 MiB per structured input record or replay line, 8 MiB for the reachability graph, 16 MiB per referenced artifact, and 512 MiB of unique retained bytes. The replay ledger has separate limits of 64 MiB and 50,000 records.

[Wire types](../src/triage/contract.py) · [Storage](../src/triage/storage.py) · [Ingestion](../src/triage/team_ingestion.py) · [Replay ledger](../src/triage/team_replay.py)

## Stage 1 → Stage 3

### `manifest.json`

| Object | Required keys | Optional keys supported by Stage 3 |
| --- | --- | --- |
| Manifest | `firmware_id`, `sha256`, `uvf_root`, `targets` | `schema_version`, nullable `vendor`, `product`, `version` |
| Each target | `id`, `binary_path`, `arch`, `endianness` (`big` or `little`), `bits` (`32` or `64`), `harness_mode` | Nullable `binary_sha256`, `target_library`, `linkage`, `allocator_hooks`, `dict_path`, `seeds_dir`, `vendor`, `product`, `version`. `candidate_seams` is an array of objects and `diff_priority_blocks` is an array of strings. |

Target IDs are unique. Every raw observation's `firmware_sha256` equals manifest `sha256`, and its `target_id` names one target. Supply the SHA-256 of that target's binary as `targets[].binary_sha256` to let Stage 3 verify Stage 2's binary identity. With the hash omitted or null, Stage 3 marks that identity `producer_reported`. A matching manifest binary hash is mandatory for reviewer confirmation. Target-level `vendor`, `product`, and `version` can fall back to firmware-level metadata for local CVE correlation. [Manifest schema](../schemas/manifest-1.0.json) · [Ingestion](../src/triage/team_ingestion.py) · [Review validation](../src/triage/team_pipeline.py)

### `reachability.json`

- Root keys are `schema_version`, `firmware_sha256`, `nodes`, and `relationships`. Its firmware hash must equal the manifest hash.
- Each node contains a unique `id`, `kind` (`external_service`, `component`, `entry`, or `harness`), nullable `binary_sha256` and `target_id`, and `description`. A non-null target ID must exist in the manifest. When a node and its manifest target both declare binary hashes, those hashes must agree.
- Each directed relationship contains `source` and `destination` node IDs, `state` (`static_possible`, `unresolved`, or `contradictory`), `evidence_refs` (artifact array), nullable `authentication` (`required` or `none`), and nullable `configuration` (string).
- For Stage 3 to associate a graph node with a raw observation, both the node's `target_id` and `binary_sha256` must match the observation.

[Graph schema](../schemas/reachability-1.0.json) · [Graph ingestion](../src/triage/team_ingestion.py) · [Reachability assessment](../src/triage/team_assessment.py)

## Stage 2 → Stage 3

### `findings_raw/<bundle>/raw_finding.json`

| Required keys | Type and values |
| --- | --- |
| `schema_version` | `"1.0"` |
| `event_id`, `execution_id`, `campaign_id`, `target_id` | IDs. Use one campaign ID per archive. Assign a distinct execution ID for every observation. |
| `origin`, `producer` | Origin is `recorded` or `synthetic`. Producer is a string. |
| `firmware_sha256`, `binary_sha256` | Hashes agreeing with the manifest wherever the manifest declares them. |
| `input`, `oracle_evidence`, `diagnostic_trace` | One input artifact reference, an array of evidence references, and one trace reference or null. The input path is resolved from the campaign root. |
| `oracle` | Null or `shadow_call_stack_mismatch`, `allocator_shadow_table`, `cpu_loop_amplification`, `memory_exhaustion`, `information_disclosure`, `guest_signal`, `worksheet_check`. |
| `environment` | `environment_id` and `harness_id` as IDs. Nullable hashes `harness_sha256` and `initial_state_sha256`. Nullable strings `emulator` and `cpu`. Nullable `aslr` with values `enabled` or `disabled`. Required `limits` object. |
| `environment.limits` | `timeout_ms` (integer ≥ 1), nullable integer `memory_bytes` and `instruction_limit`, and integer `diagnostic_events` from 0 to 1,000,000. |
| `outcome` | `kind` (`normal`, `abnormal`, `failed`, or `unknown`), nullable `fault_origin` (`guest`, `emulator`, `harness`, or `host`), nullable strings `guest_signal` and `detail`, nullable nonnegative number `duration_ms`. |
| `resources` | Nullable integers `guest_peak_bytes`, `host_peak_bytes`, `guest_instructions`, and `progress_delta` (producer-defined work units). |

Keep the whole `environment` object identical wherever its `environment_id` recurs. Identical records reusing an event ID count as duplicate events. A changed record reusing that ID is rejected. Reused input bytes count separately by origin, target, environment ID, and input hash. Normal outcomes count in ingestion. Abnormal or failed outcomes attributed to the emulator, harness, or host appear in `infrastructure.json`. Other non-normal outcomes enter finding assessment. [Raw schema](../schemas/raw_finding-1.0.json) · [Ingestion](../src/triage/team_ingestion.py) · [Pipeline](../src/triage/team_pipeline.py)

### Referenced diagnostic trace

| Required keys | Type and values |
| --- | --- |
| `schema_version`, `event_id`, `execution_id`, `input_sha256`, `binary_sha256`, `producer` | Version and producer string. The IDs and hashes must match the raw observation referencing the trace. |
| `completeness`, `capabilities` | Completeness is `complete`, `partial`, `truncated`, or `unknown`. Supply up to seven capability entries from `locations`, `stack`, `context`, `weakness`, `route`, `severity`, `causal_summary`. |
| `fault_location`, `raw_pc`, `mappings` | Nullable. Location is `{module_sha256, file_offset}` with a byte offset. A raw PC is an integer guest address. Each mapping has `module_sha256`, `start`, `end`, and `file_offset`, with `start < end`. |
| `stack`, `unwind` | Nullable. Stack has up to 256 ordered module-relative locations. Unwind is `reliable`, `partial`, or `heuristic`. Grouping uses a stack fingerprint when unwind is `reliable`. |
| `identity`, `coverage`, `weakness`, `route`, `severity` | Nullable evidence envelopes described below. |
| `causal_summary` | Nullable artifact reference to a causal summary record. |

An explicit `fault_location` takes precedence. A raw PC resolves only when exactly one mapping covers it in the half-open interval `[start, end)`. The resulting offset is `file_offset + raw_pc - start`. [Trace schema](../schemas/diagnostic_trace-1.0.json) · [Location validation](../src/triage/team_ingestion.py)

Each evidence envelope contains `value`, `source`, `quality`, and `note`. Source and note are strings. Quality is `observed`, `inferred`, `unavailable`, or `conflicting`. Exactly the `unavailable` quality requires a null value. The other qualities require the type below. [Evidence types](../src/triage/team_contract.py)

| Envelope | Non-null `value` |
| --- | --- |
| `identity` | Stable diagnostic ID within the pinned environment. |
| `coverage` | Array of up to 4,096 stable token IDs. |
| `weakness` | `stack_buffer_overflow`, `heap_buffer_overflow`, `oob_read`, `oob_write`, `use_after_free`, `double_free`, `proven_no_exit`, `algorithmic_amplification`, `unbounded_resources`, `uncontrolled_allocation`, `unauthorized_disclosure`, or `divide_by_zero`. |
| `route` | Ordered `node_ids` (at least two), `service` (string), `input_influence` (boolean), nullable `authentication` (`required` or `none`), nullable `configuration` (string). |
| `severity` | Map of metrics to `{value, basis}` string pairs. CVSS v3.1 accepts `AV` = N/A/L/P, `AC` = L/H, `PR` = N/L/H, `UI` = N/R, `S` = U/C, and `C`, `I`, `A` = H/L/N each. Each supplied metric needs a nonblank basis to count. |

For `service_level_supported`, a recorded observation needs an observed route with `input_influence: true` from an external service to a matching target node, with a corroborating `static_possible` edge at every hop and no contradiction. CWE support needs an observed mechanism compatible with the guest outcome and oracle, supporting oracle evidence or the `weakness` capability, and a matching local catalog entry. Provisional CVSS requires all eight supported metrics in observed severity evidence for a guest-attributed outcome. [Assessment](../src/triage/team_assessment.py)

### Referenced causal summary

Supply `input_sha256`, `binary_sha256`, `method` (ID), `method_version` (ID), `source` (string), `quality` (`supported`, `partial`, or `conflicting`), nullable boolean `complete`, `window_events`, `observed_events`, and nullable `normalized_digest` (SHA-256). Bind both hashes to the observation and keep `observed_events ≤ window_events ≤ environment.limits.diagnostic_events`. A supported summary needs a complete trace declaring `causal_summary`, `quality: "supported"`, `complete: true`, at least one observed event, and a non-null digest. Stage 3 compares the method, method version, and digest when supporting a root-cause group. Under the default `adaptive` method, Stage 3 considers causal evidence for stable, ambiguous candidates that declare the capability, subject to diagnostic budgets. [Causal summary schema](../schemas/causal_summary-1.0.json) · [Validation](../src/triage/team_ingestion.py) · [Grouping](../src/triage/team_grouping.py)

## Stage 2 ↔ Stage 3 replay receipts

Stage 3 derives requests in memory and includes those it checked in the output evidence. The archive supplies responses as JSON Lines at `replay_responses.jsonl`. The `team` command processes local receipts. [Request and receipt handling](../src/triage/team_replay.py)

| Record | Required keys |
| --- | --- |
| Request | `schema_version`, `request_id`, `event_id` (original observation), `campaign_id`, `target_id`, `firmware_sha256`, `binary_sha256`, `origin`, `input_sha256`, `input_size` (bytes), original `environment`, `clean_state_required` (true), `phase`, `attempt`, `diagnostic_level`. |
| Response | `schema_version`, matching `request_id`, `status` (`available`, `unsupported`, or `error`), `clean_state_observed` (boolean or null), `reason` (string), `observation` (full raw observation for `available`, null otherwise). |

- Compute `request_id` as SHA-256 over the UTF-8 JSON bytes of the request before adding `request_id`. Use sorted keys at every nesting level, ASCII escapes, no trailing newline, and compact separators `(",", ":")`, equivalent to Python's `json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")`. Duplicate request IDs invalidate the ledger. Missing IDs resolve to `unsupported`.
- For a recorded observation eligible for replay, the basic requests use `phase: "preliminary"` with attempt 0 and `phase: "final"` with attempts 0, 1, 2. These use the original input hash and length. An eligible diagnostic request uses `phase: "diagnostic"`, attempt 0, and `diagnostic_level: "causal_summary"`. The other phases use `diagnostic_level: "basic"`.
- Use the same campaign, target, firmware, binary, origin, full environment, input hash, and input size in the response observation. Keep `execution_id` unique across original and replay observations in the campaign. The response observation has its own event ID. Any referenced trace binds to the response observation's event and execution IDs. Supply `clean_state_observed: true` and non-null `harness_sha256`, `emulator`, `cpu`, `initial_state_sha256`, and `aslr` in the shared environment for a comparable receipt.
- A guest-abnormal original requires a non-null oracle plus an observed diagnostic identity or a normalized fault location to reach basic lookup. A conflicting identity blocks that lookup. A matching abnormal reply has the same oracle and identity. Stable status requires three matching final receipts. An unsupported, error, or budget-exhausted preliminary attempt ends replay classification as `inconclusive`. A preliminary miss followed by three final matches on the original is `intermittent`.

[Request schema](../schemas/replay_request-1.0.json) · [Response schema](../schemas/replay_response-1.0.json) · [Matching rules](../src/triage/team_replay.py) · [Diagnostic eligibility](../src/triage/team_grouping.py)

## Optional review and intelligence inputs

Pass `--reviews PATH` with a JSON array. Each item requires `schema_version`, `event_id`, `input_sha256`, `reviewer`, nonblank `defect_basis`, nullable `vulnerability_basis`, nullable `cve_id`, and nullable `cve_basis`. Allow at most one review per event. The event must be recorded, stable, and bound to the matching manifest binary hash and original input hash. A supplied vulnerability basis must be nonblank. A supplied CVE ID needs a matching local candidate and nonblank independent `cve_basis`. Supply the optional local SQLite snapshot with `--db PATH`. [Review schema](../schemas/team_review-1.0.json) · [Review validation](../src/triage/team_pipeline.py) · [CVE correlation](../src/triage/team_assessment.py) · [Datasets](DATASETS.md)

## Stage 3 → Stage 4

| Output path | Contract |
| --- | --- |
| `findings/<finding_id>/finding.json` | Versioned representative report with source event IDs, hashes, group and observation statuses, security status, CWE and CVE evidence, provisional CVSS, reproduction, reachability, artifact references, limitations, provenance, and `disclosure: "confidential"`. |
| `findings/<finding_id>/{reproduction,environment,fault_evidence,reachability}.json` | Objects keyed by every member's `event_id`. The finding uses one representative. These files preserve each member's evidence. |
| `findings/<finding_id>/report.md` | Human-readable confidential finding report. |
| `blobs/<sha256>` | Retained raw bytes. Resolve `finding.artifacts.original_blob` from the output directory to recover the representative input. |
| `ingestion.json`, `infrastructure.json` | Ingestion receipt array with `accepted`, `duplicate`, or `rejected` decisions and an array of infrastructure observations. |
| `report/triage_metrics.json` | `schema_version`, `inputs`, `accepted`, `rejected`, `duplicate_events`, `duplicate_inputs`, `infrastructure`, `findings`, `grouping_method`, `replay_requests`, `diagnostic_requests`, `diagnostic_events`, `pair_comparisons`, `pair_budget_exhausted`, `reproduction_status_counts`, `group_status_counts`. |
| `report/target_metrics.json` | Versioned `targets` array with per-target, per-origin counts. [Field definitions](../../contracts/ARCHIVE.md#per-target-counts) |
| `report/campaign_summary.json` | `schema_version`, nullable `campaign_id`, `findings`, `ingestion`, `infrastructure`, `origins`, `reviewer_confirmed_vulnerabilities`, nullable `intelligence`, and `target_metrics` (relative path, present in new publications). |
| `report/findings.sarif` | SARIF 2.1.0 with one review note per finding. Each location URI is `../findings/<finding_id>/finding.json`, relative to `report/`. |

`finding.artifacts` paths are relative to the output root. Consumers must accept null optional paths with explanations in `artifacts.unavailable`. For recorded observations, use the original blob and receipt evidence. `taint_slice` is null, and a non-null `root_cause_slice_hash` identifies a supported producer summary digest. Finding IDs such as `FF-001` are scoped to one publication. [Finding schema](../schemas/team_finding-1.0.json) · [Writer](../src/triage/team_reporting.py) · [Output contract](OUTPUT_CONTRACT.md)

## Verify the handoff

Run from the workspace root with Python 3.11 or later. `OUTPUT` must be a new path.

```sh
triage/run.sh team "$CAMPAIGN" "$OUTPUT"
triage/run.sh check-output "$OUTPUT"
```

`team` exits 0 for a published campaign without rejected raw records, 1 when it publishes with raw-record rejections, and 2 on a fatal input or configuration error. Inspect `ingestion.json` for per-bundle errors. `check-output` verifies the published schemas, references, event membership, retained hashes, and report counts. [Verifier](../src/triage/team_reporting.py)
