# CVSS Intelligence Layer - Virtual Sanitizer Evidence Extraction

## Overview

Stage 3's CVSS Intelligence Layer implements automated CVSS v3.1 metric assessment by treating Stage 2's oracle outputs as "virtual sanitizer" results. This approach extracts vulnerability impact evidence from factual primitives and assigns confidence-weighted CVSS metrics without requiring actual ASan/MSan/UBSan instrumentation.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Stage 2 Findings (findings_raw/)                             │
│  - Oracle outputs (shadow_stack, heap_alloc, info_leak)     │
│  - Crash evidence (signals, fault addresses)                │
│  - Resource metrics (DoS amplification, OOM)                │
│  - Factual primitives (pc_tainted, arbitrary_write)         │
└──────────────────────┬──────────────────────────────────────┘
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  CVSS Evidence Extractor                                    │
│  Treats oracles as virtual sanitizer reports:               │
│  - ShadowCallStackOracle    → ASan-like detection          │
│  - AllocTableOracle         → Heap checking                │
│  - InfoLeakOracle           → MSan-like uninitialized read │
│  - LoopDosOracle            → Performance sanitizer        │
│  - OomWatchOracle           → Resource sanitizer           │
└──────────────────────┬──────────────────────────────────────┘
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  CVSS Metric Assessor                                       │
│  Multi-tier confidence scoring:                             │
│  - Tier 1 (0.8-1.0): Direct oracle confirmation            │
│  - Tier 2 (0.5-0.8): Heuristics with supporting evidence   │
│  - Tier 3 (0.3-0.5): Conservative assumptions              │
└──────────────────────┬──────────────────────────────────────┘
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  Official CVSS v3.1 Calculator                              │
│  - FIRST base score formula                                 │
│  - Severity rating                                          │
│  - Vector string generation                                 │
│  - Overall confidence scoring                               │
└──────────────────────┬──────────────────────────────────────┘
                       ▼
              Enhanced Finding Output
```

## Virtual Sanitizer Mapping

### Oracle → Sanitizer Equivalence

| Stage 2 Oracle | Virtual Sanitizer | Detection Type | Confidence |
|--------------|-------------------|----------------|------------|
| `shadow_call_stack_mismatch` | ASan stack checking | Return address corruption | High (0.8) |
| `heap_oob_write` | ASan heap checking | Out-of-bounds write | High (0.8) |
| `heap_uaf` | ASan quarantine | Use-after-free | Definitive (1.0) |
| `heap_double_free` | ASan free checking | Double-free | Definitive (1.0) |
| `outbound_info_leak` | MSan uninitialized | Information disclosure | High (0.8) |
| `cpu_loop_amplification` | Performance sanitizer | DoS amplification | High (0.9) |
| `memory_exhaustion_oom` | Resource sanitizer | Memory exhaustion | High (0.9) |

### Factual Primitive → Impact Mapping

| Factual Primitive | CVSS Impact | Confidence | Method |
|-------------------|-------------|------------|--------|
| `pc_tainted=true` | I:High (code execution) | 0.95 | Oracle |
| `arbitrary_write=true` | I:High (memory corruption) | 0.90 | Oracle |
| `dos_amplification_ratio>10` | A:High (DoS confirmed) | 0.95 | Oracle |
| `oom_delta_bytes>10MB` | A:High (memory exhaustion) | 0.95 | Oracle |
| `guest_crashed=true` | A:High (service unavailable) | 0.90 | Oracle |
| `info_leak_detected=true` | C:High (disclosure) | 0.95 | Oracle |

## CVSS Metric Assessment

### High-Confidence Metrics (Oracle-Based)

**Confidentiality (C):**
- **H (High)**: Info leak oracle detected OR control flow hijacked
- **L (Low)**: Arbitrary write without code execution
- **N (None)**: No information disclosure detected
- **Confidence**: 0.85-0.95 (oracle-based)

**Integrity (I):**
- **H (High)**: PC tainted OR arbitrary write primitive confirmed
- **L (Low)**: Memory corruption without confirmed write primitive
- **N (None)**: No integrity impact
- **Confidence**: 0.75-0.95 (oracle-based)

**Availability (A):**
- **H (High)**: DoS amplification >10x OR OOM >10MB OR guest crashed
- **L (Low)**: Moderate DoS amplification (2-10x)
- **N (None)**: No availability impact
- **Confidence**: 0.85-0.95 (oracle-based)

### Medium-Confidence Metrics (Heuristic)

**Attack Vector (AV):**
- **N (Network)**: Dynamic trace confirmed OR static path exists
- **L (Local)**: No network evidence
- **Confidence**: 0.65-0.95 (depends on evidence)

**Attack Complexity (AC):**
- **L (Low)**: Deterministic crash (3/3 replay success)
- **H (High)**: Intermittent crash (race condition)
- **Confidence**: 0.60-0.85 (replay-based)

**Privileges Required (PR):**
- **N (None)**: Authentication explicitly not required
- **L (Low)**: Authentication required OR unknown
- **Confidence**: 0.50-0.90 (static analysis)

**User Interaction (UI):**
- **N (None)**: Network service with deterministic crash
- **R (Required)**: Insufficient evidence
- **Confidence**: 0.55-0.80 (heuristic)

### Low-Confidence Metrics (Conservative Default)

**Scope (S):**
- **U (Unchanged)**: Always (no privilege boundary analysis)
- **Confidence**: 0.50 (conservative default)

## Confidence Scoring System

### Per-Metric Confidence

```python
confidence = {
    "definitive": 1.00,  # UAF, double-free (allocator proof)
    "high": 0.90,        # Oracle confirmation + supporting evidence
    "medium": 0.70,      # Heuristic with partial evidence
    "low": 0.50,         # Conservative assumption
    "very_low": 0.30     # Guesswork
}
```

### Overall Confidence

```python
overall_confidence = sum(metric.confidence for metric in all_metrics) / 8
```

**Thresholds:**
- **≥0.70**: High confidence - use automated score
- **0.50-0.70**: Medium confidence - flag for review
- **<0.50**: Low confidence - manual assessment required

## Output Format

### Finding Enhancement

```json
{
  "provisional_cvss_v31": {
    "version": "3.1",
    "status": "automated_with_confidence",
    "score": 8.8,
    "severity": "HIGH",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
    "overall_confidence": 0.78,
    "metrics": {
      "AV": {"value": "N", "confidence": 0.95, "basis": "...", "method": "static"},
      "AC": {"value": "L", "confidence": 0.85, "basis": "...", "method": "replay"},
      "PR": {"value": "N", "confidence": 0.70, "basis": "...", "method": "heuristic"},
      "UI": {"value": "N", "confidence": 0.60, "basis": "...", "method": "heuristic"},
      "S": {"value": "U", "confidence": 0.50, "basis": "...", "method": "heuristic"},
      "C": {"value": "N", "confidence": 0.95, "basis": "...", "method": "oracle"},
      "I": {"value": "H", "confidence": 0.95, "basis": "...", "method": "oracle"},
      "A": {"value": "H", "confidence": 0.90, "basis": "...", "method": "oracle"}
    },
    "derivation_basis": [
      "AV:N Network reachability confirmed by static analysis",
      "AC:L Deterministic crash with 3/3 replay success",
      "..."
    ],
    "high_confidence_metrics": ["AV", "AC", "C", "I", "A"],
    "low_confidence_metrics": ["PR", "UI", "S"]
  },
  "cvss_evidence": {
    "extraction_method": "virtual_sanitizer",
    "oracle_confidence": "high",
    "evidence_summary": {
      "memory_safety": true,
      "control_flow": true,
      "info_disclosure": false,
      "availability": true,
      "network_reachable": true,
      "replay_stable": true
    }
  }
}
```

## Usage

### Pipeline Integration

The CVSS intelligence layer is automatically invoked in `team_pipeline.py`:

```python
from triage.cvss_intelligence import assess_cvss_automated

# During finding analysis
fact_prims = compute_factual_primitives(row, trace, replay, reach, verdict=verdict)
cvss_evidence, cvss_automated = assess_cvss_automated(row, trace, replay, reach, fact_prims)

# Use automated CVSS if confidence threshold met
if cvss_automated["overall_confidence"] >= 0.5:
    finding["provisional_cvss_v31"] = cvss_automated
```

### Standalone Usage

```python
from triage.cvss_intelligence import assess_cvss_automated

# Prepare inputs
row = {...}  # Raw finding from Stage 2
trace = {...}  # Diagnostic trace (if available)
replay = {...}  # Replay verification results
reach = {...}  # Reachability assessment
primitives = {...}  # Factual primitives

# Assess CVSS
evidence, cvss_result = assess_cvss_automated(row, trace, replay, reach, primitives)

# Check confidence
if cvss_result["overall_confidence"] >= 0.7:
    print(f"High-confidence CVSS: {cvss_result['score']} ({cvss_result['severity']})")
    print(f"Vector: {cvss_result['vector']}")
else:
    print(f"Low confidence ({cvss_result['overall_confidence']:.2f}) - manual review recommended")
```

## Validation and Review

### Automated Validation Gates

1. **Metric Completeness**: All 8 metrics must have values
2. **Evidence Consistency**: Metrics must not contradict oracle findings
3. **Confidence Threshold**: Overall confidence ≥0.5 for automated scoring
4. **Vector Validity**: CVSS vector string must parse correctly

### Review Workflow

**Low Confidence (<0.6):**
- Flag for manual CVSS assessment
- Include suggested values as starting point
- Document which metrics need review

**Medium Confidence (0.6-0.8):**
- Use automated score with disclaimer
- Highlight low-confidence metrics
- Recommend expert validation for critical findings

**High Confidence (≥0.8):**
- Use automated score directly
- Document evidence chain
- Minimal manual review needed

## Limitations

### Cannot Determine Without Human Judgment

1. **Attack Complexity (AC)**: Race conditions vs. simple bugs
2. **Privileges Required (PR)**: Actual privilege levels
3. **User Interaction (UI)**: Whether user action is needed
4. **Scope (S)**: Privilege boundary crossings

### Oracle Limitations

1. **False Negatives**: Bugs missed by oracles
2. **Partial Coverage**: Not all vulnerability classes detectable
3. **Configuration Dependent**: Results vary with oracle settings

### Conservative Bias

The system is intentionally conservative:
- When uncertain, assumes **lower severity**
- Prefers **leaving metrics blank** over guessing
- Flags **low confidence** rather than hiding uncertainty

## Future Enhancements

### CVSS v4.0 Support

```python
class CVSSv40Calculator:
    """CVSS v4.0 with expanded metrics."""
    
    def calculate_v40(self, base_metrics, threat_metrics, env_metrics):
        # 39 total metrics vs 8 in v3.1
        # Threat Metrics: Exploit Maturity, etc.
        # Environmental Metrics: Modified Base metrics
        # Supplemental Metrics: Safety, Automation, etc.
        pass
```

### Enhanced Evidence Sources

- **Static analysis results**: Control flow graphs, data flow
- **Dynamic instrumentation**: Taint tracking, coverage
- **Threat intelligence**: Known exploits, CVE correlation
- **Configuration analysis**: Authentication, network exposure

### Machine Learning Integration

- **Confidence calibration**: Learn from expert reviews
- **Metric prediction**: Train on labeled vulnerability dataset
- **Anomaly detection**: Identify unusual oracle patterns

## References

- **CVSS v3.1 Specification**: https://www.first.org/cvss/v3.1/specification-document
- **CVSS v4.0 Specification**: https://www.first.org/cvss/v4.0/specification-document
- **ASan Documentation**: https://clang.llvm.org/docs/AddressSanitizer.html
- **MSan Documentation**: https://clang.llvm.org/docs/MemorySanitizer.html

## Contact

For questions about the CVSS Intelligence Layer, see the main Stage 3 documentation or the implementation in `src/triage/cvss_intelligence.py`.
