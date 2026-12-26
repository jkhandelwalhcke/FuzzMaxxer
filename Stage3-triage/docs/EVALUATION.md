# Stage 3 regression coverage

Run from the Stage 3 directory. Keep recorded inputs outside this checkout. Use the same recordings across revisions so a change in the producer data can be distinguished from a change in Stage 3.

```sh
./run.sh test "$RECON_DIR" "$CAMPAIGN_DIR"
```

| Inputs | Checks |
| --- | --- |
| Shipped schemas and published CVSS vectors | The archive schemas agree with the runtime definitions. The scoring functions return the reference CVSS 3.1 and 4.0 scores. |
| Stage 1 manifest and optional graph | Ingestion retains the graph bytes and target links. Keyword edges remain unresolved. Publishing an empty intake twice produces identical files. The verifier detects a changed evidence blob. A manifest can be used on its own. |
| Matching Stage 2 campaign containing a finding | The real CLI publishes the incoming records. The suite compares evidence hashes and event membership with the original files, separates infrastructure events, and runs the Stage 4 bundle verifier. Omitting a referenced input from a temporary copy of a record must give a rejection receipt. |
| Optional `TRIAGE_TEST_EXPECTED_BUNDLE` with the same recorded handoff | Compares the published file set and every file digest with a previously reviewed Stage 4 bundle produced with the default options. This covers changes in grouping, assessment, reports, and retained evidence for that campaign. |
| Optional `TRIAGE_TEST_INTEL_MANIFEST` | The CLI can import the same supplied snapshot twice and preserve its date and source checksums. |

A partial run lists skipped checks. For release verification use recorded data with the outcomes you intend to cover. Counts and file integrity alone cannot establish whether the underlying firmware diagnosis was correct.
