# Triage design

## Evidence flow

1. Validate manifest and graph identity. Read raw bundles in stable order. Retain originals, diagnostic artifacts, rejected raw JSON, and used receipt bytes by content digest. Isolate infrastructure events from candidate groups.
2. Match a preliminary receipt using the oracle and observed failure site or diagnostic identity. Discard comparability when the input, campaign, target, pinned environment, or execution identity changes.
3. Look up three final clean observations of the original input with independent IDs. A receipt with missing identity or clean-state evidence yields inconclusive status. Comparable hits and misses for the same input expose intermittence.
4. Group recorded and synthetic observations in disjoint scope keys. Assess weakness mechanism, local CVE applicability, static and runtime reachability, and CVSS independently. Publish a complete private bundle in a fresh directory.

## Adaptive Causal Triage

**Level 1.** Module SHA-256 plus file offset forms the location baseline. The stack baseline needs reliable normalized ordered frames. Mapping fallback requires a unique interval. The current scope includes provenance, target, binary, oracle, and environment.

**Level 2.** Index candidate peers by location, identity, or reliable stack. Compare context, stack, location, and coverage similarity at Jaccard ≥0.75. Require stable observations and at least two agreeing channels for a likely duplicate. A producer conflict or incompatible observed mechanism can prevent a merge. The output carries bounded witnesses with supporting, contradictory, and missing evidence.

**Level 3.** For stable observations with shared candidates, request diagnostics when cheaper evidence is unresolved or apparently similar candidates lack agreeing reliable stacks. Reuse an attached summary if present. Check provenance, input/binary binding, completeness, capability, and the window budget before interpreting a digest. Comparable methods with equal qualified digests support a group. Different qualified digests supply distinct-candidate evidence. Partially observed or truncated windows may inform later review. Memory-access logs alone provide insufficient dependency evidence.

Partition candidates by deterministic complete-link comparison. Every member pair needs support, avoiding accidental transitive merges. The first matching block wins when multiple blocks qualify. Groups with a mix of likely and supported links remain likely. The comparison budget is 50,000 per campaign. The default budget is 64 diagnostic lookups with 8 million observed events and a maximum per-observation window of 1 million. Scheduling reserves the declared window before reading its response. A failed or missing receipt may have unmeasured acquisition cost upstream.

## Trade-offs

Indexed candidate discovery is near linear on sparse buckets. Dense buckets and complete-link comparisons can approach quadratic work, bounded by the configured pair cap. The sorted greedy partition depends on which evidence arrives in the archive and on its stable event ordering. Signatures that drift across oracle, build, or environment boundaries may split true causes. Context and coverage can correlate with duplication without explaining a mechanism. Unsupported comparisons can remain unresolved even when the two observations share a cause.

We considered exact tuple grouping, coverage-only clustering, unconditional diagnostic acquisition, single-link merges, and a learned value-of-information policy. Cheap exact keys are useful baselines. Coverage alone can favor common execution paths. Unconditional acquisition provides a cost ablation. Single-link can join contradictory peers through an intermediary. A learned policy would require more labeled, independently measured evidence than the current dataset supplies.
