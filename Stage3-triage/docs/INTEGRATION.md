# Stage 3 integration

## Read the team handoff

Point Stage 3 at the campaign directory containing Stage 2's `findings_raw/` and the Stage 1 directory containing `manifest.json` and optional `reachability.json`. Both arguments may refer to the same directory when the files are colocated.

```sh
triage/run.sh team CAMPAIGN OUTPUT --recon STAGE1_DIR
triage/run.sh check-output OUTPUT
```

- The reader joins `target_id` to `manifest.targets[].id` and opens `findings_raw/<raw_id>/raw_finding.json` directly. It carries `raw_id` through to `finding.json.event_ids`.
- `inputs.payload_file` resolves from the raw record's directory. Stage 3 calculates the input size and hash and verifies any supplied `payload_len` and `payload_sha256`. Unknown producer keys are retained in the original evidence.
- `seam.reachability_node_id` must match a Stage 1 node for the selected target. A supplied seam with no match stays unresolved. `diagnostic_trace_ref` resolves from the campaign root and binds to the same `raw_id` and `target_id`. Native trace files are retained as producer evidence. Use the versioned archive for structured mechanism, severity, and dynamic route evidence.
- To include optional archived replay records, pass `--replay-requests FILE --replay-responses FILE`. Each file may contain a JSON object, JSON array, or JSON Lines. Stage 3 joins requests and responses by `raw_id` and `request_id` and checks supplied target IDs and original input hashes before associating a pair with a finding. The pairs remain producer evidence.
- The per-event `fault_evidence.json` records joined evidence hashes and the graph node ID under `row.team_source`. The review and classification statuses reflect the evidence supplied. Missing digests are null, and a recorded observation carries no environment when the team fields cannot establish a pinned one.
- Stage 3 keeps the producer's oracle label, timestamp, elapsed CPU time, harness mode, and CPU model in `row.team_source` when supplied and valid. A valid instruction count appears under `row.resources.guest_instructions`. The `error` outcome maps to `failed`. Legacy files may omit the version and origin. An explicit invalid version, origin, or address convention is rejected.

## Versioned archive handoff

For a producer exporting the versioned archive format, `team CAMPAIGN OUTPUT` reads the manifest and versioned observations together. `check-contracts ARCHIVE` checks the supplied archive schemas against the runtime definitions. [Archive fields](TRIAGE_CONTRACTS.md)

### Archived evidence providers

The archive reader accepts a supplied replay receipt ledger. Its `ReceiptProvider.lookup(request) -> Receipt` interface returns stored observations and their original bytes when available. The archive verifier checks execution IDs, state attestations, and hashes before counting a receipt as comparable. [Archive inputs](INPUT_CONTRACT.md)

For AFL++ archives, `./run.sh adapt afl INSTANCE ARTIFACT_ROOT` matches existing `crashes/id:*` and `hangs/id:*` files to adjacent `.json` sidecars with the raw finding contract. The adapter checks the input path and hash. `./run.sh adapt custom OBSERVATIONS ARTIFACT_ROOT` validates custom-engine JSON or JSONL exports and emits accepted raw JSON lines. Both commands write structured errors on stderr. Publish these records into `findings_raw/<bundle>/raw_finding.json` for complete campaign validation.

## Stage 4 · Bench & Ship

Run `triage/run.sh team CAMPAIGN OUTPUT --recon STAGE1_DIR` from your offline image. Use `check-output` as a bundle verification step. Use `triage_metrics.json` for campaign counters and `target_metrics.json` for counts by target and origin. Preserve the confidential finding/report scope when staging submission artifacts. [Output contract](OUTPUT_CONTRACT.md) · [Disclosure template](DISCLOSURE_TEMPLATE.md)

## Final Pipeline contract reconciliation

| Final Pipeline choice | Stage 3 behavior |
| --- | --- |
| Minimize first while the same oracle fires | Stage 3 preserves the original input and verifies identities from supplied archive receipts. |
| Three clean replays, pinned CPU and ASLR off | A stable verdict requires a comparable preliminary match and three distinct, matching final observations with ASLR disabled and the replay environment pinned. Incomplete native attestations produce an inconclusive observation. |
| Concrete-memory trace and slice hash | A digest appears only with compatible, complete, producer-supplied evidence. Unknown traces leave the digest null. A 100,000–1,000,000 event window is supported as metadata. |
| Oracle maps directly to CWE and CVSS | Require mechanism evidence for CWE and explicit rationale for every CVSS v3.1 metric. Repetition supplies no AC decision. |
| Prove attacker reachability by combining paths | Distinguish directed static possibility, runtime route, harness-only execution, service-level input influence, and contradictions. Record the configuration and authentication context. |
| Standalone per-target repro artifacts | The bundle retains the original bytes by hash and records the availability of execution evidence. |

The competition's same-target AFL++ QEMU comparison and organizer-firmware end-to-end demonstration remain team deliverables. [Official problem statement compliance](PS_COMPLIANCE.md)
