# Offline intelligence datasets

Runtime opens a local SQLite snapshot read-only. Network acquisition is a separate setup task. Missing CVE or NVD data leaves the remaining pipeline available.

| Source | Use in Stage 3 | Acquisition and terms |
| --- | --- | --- |
| MITRE CWE | The supplied catalog provides weakness definitions. | Core profile downloads the official complete XML archive. The index extracts catalog identity, weakness definitions and relations, and view/category IDs. CWE is a trademark of MITRE. [Downloads](https://cwe.mitre.org/data/downloads) · [Terms](https://cwe.mitre.org/about/termsofuse.html) |
| CVE List V5 | A supplied snapshot provides affected product and version records. | Full profile acquires a caller-pinned 40-hex Git commit. The index keeps published IDs, English descriptions, and affected product/version statements. [Official repository](https://github.com/CVEProject/cvelistV5) · [CVE terms](https://www.cve.org/Legal/TermsOfUse) |
| NVD CVE JSON 2.0 | Optional feeds provide weakness and configuration context. | Full profile downloads calendar year feeds. Publisher META SHA-256 validates uncompressed data. NVD weakness and configuration metadata enrich matching CNA records. This product uses data from the NVD API but is neither endorsed nor certified by the NVD. [NVD feeds](https://nvd.nist.gov/vuln/data-feeds) · [NVD developer guidance](https://nvd.nist.gov/developers/start-here) |
| CPE | Optional standalone dictionary and automated applicability evaluation are future work. | NVD configuration JSON can be retained as context. [NVD data feeds](https://nvd.nist.gov/vuln/data-feeds) |
| FIRST CVSS | Offline Decimal implementation of 3.1 base scoring, tested against FIRST's examples. The legacy review command retains its vendored CVSS 4 dependency and license. | When publishing a CVSS score include its vector. CVSS is owned and managed by FIRST.Org, Inc. [Specification](https://www.first.org/cvss/v3-1/specification-document) · [Examples](https://www.first.org/cvss/v3-1/examples) |

## Acquisition and local import

On a connected setup machine:

```sh
python3 scripts/acquire_data.py snapshots/core --profile core
./run.sh build-db output/core.sqlite --manifest snapshots/core/manifest.json

python3 scripts/acquire_data.py snapshots/full --profile full --cve-commit "$CVELIST_COMMIT"
./run.sh build-db output/full.sqlite --manifest snapshots/full/manifest.json
```

Provide a full CVE List V5 commit SHA. A custom snapshot can select `--cve-commit` and individual `--nvd-year` flags. Use `--cwe-sha256` when an independent checksum is available. Acquisition writes a UTC snapshot timestamp, profile, source URLs, compressed artifact size/hash, and upstream hash/version where provided. Import resolves the XML catalog version and verifies manifest digests. Keep the snapshot archive for provenance. Copy a published snapshot and import it without network access for offline updates.

The importer streams CVE records from the archive and NVD entries from gzip. It builds a replacement SQLite file privately before an atomic update. Reimporting the same snapshot produces the same indexed metadata without duplicate rows. The database indexes affected vendor/product pairs. Explicit exact unaffected releases are filtered. Exact affected releases rank above ambiguous product-only or free-form version statements. NVD context and weakness overlap can support a candidate. An independent review statement is required to verify correlation. Dataset coverage, insufficient evidence, and a local miss have separate states.

Set `TRIAGE_TEST_INTEL_MANIFEST` to the acquired manifest to include the importer in the regression run.
