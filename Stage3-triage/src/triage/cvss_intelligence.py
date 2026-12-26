"""
CVSS Intelligence Layer - Virtual Sanitizer-Inspired Evidence Extraction and Scoring.

This module implements automated CVSS v3.1 and v4.0 metric assessment by treating
Stage 2's oracle outputs as "virtual sanitizer" results. It extracts vulnerability
impact evidence from factual primitives and assigns confidence-weighted metrics.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP, localcontext
from typing import Dict, List, Optional, Tuple


@dataclass
class CVSSEvidence:
    """
    Extracted evidence from Stage 2 oracles for CVSS metric inference.
    
    This acts as a "virtual sanitizer report" synthesized from:
    - Oracle outputs (shadow stack, heap allocator, info leak, DoS, OOM)
    - Factual primitives (pc_tainted, arbitrary_write, etc.)
    - Reachability analysis (network paths, authentication)
    - Replay stability (determinism, reproducibility)
    """
    
    stack_corruption: bool = False
    heap_corruption: bool = False
    oob_write_detected: bool = False
    use_after_free: bool = False
    double_free: bool = False
    
    control_flow_hijacked: bool = False
    pc_tainted: bool = False
    arbitrary_write_primitive: bool = False
    
    info_leak_detected: bool = False
    uninitialized_read: bool = False
    
    guest_crashed: bool = False
    dos_amplification: Optional[float] = None
    memory_exhaustion_mb: Optional[float] = None
    
    network_reachable: bool = False
    authenticated: Optional[bool] = None
    external_service: Optional[str] = None
    static_path_exists: bool = False
    dynamic_trace_verified: bool = False
    
    replay_stable: bool = False
    replay_attempts: int = 0
    replay_matches: int = 0
    
    oracle_name: Optional[str] = None
    oracle_confidence: str = "unknown"
    guest_signal: Optional[str] = None
    
    source_primitives: Dict = field(default_factory=dict)


@dataclass
class CVSSMetricAssessment:
    """Single CVSS metric with value, confidence, evidence basis, and automation method."""
    value: str
    confidence: float
    basis: str
    method: str
    evidence_items: List[str] = field(default_factory=list)


class CVSSEvidenceExtractor:
    """
    Extract CVSS-relevant evidence from Stage 2 findings and Stage 1 reachability.
    
    Treats oracle outputs as "virtual sanitizer" results:
    - ShadowCallStackOracle → ASan-like stack corruption detection
    - AllocTableOracle → ASan-like heap checking
    - InfoLeakOracle → MSan-like uninitialized memory detection
    - LoopDosOracle → Performance sanitizer (TSan/PSan-like)
    - OomWatchOracle → Resource sanitizer
    """
    
    def extract(self, row: dict, trace: dict, replay: dict, reach: dict, 
                primitives: dict) -> CVSSEvidence:
        """
        Extract all CVSS-relevant evidence from available data sources.
        
        Args:
            row: Raw finding row from Stage 2
            trace: Diagnostic trace (if available)
            replay: Replay verification results
            reach: Reachability assessment
            primitives: Factual primitives from compute_factual_primitives()
            
        Returns:
            CVSSEvidence object with all extracted indicators
        """
        evidence = CVSSEvidence()
        
        evidence.source_primitives = primitives
        
        source = row.get("team_source", {})
        oracle = source.get("stage2_oracle")
        evidence.oracle_name = oracle
        
        outcome = row.get("outcome", {})
        
        if oracle == "shadow_call_stack_mismatch":
            evidence.stack_corruption = True
            evidence.oracle_confidence = "high"
        elif oracle == "heap_oob_write":
            evidence.heap_corruption = True
            evidence.oob_write_detected = True
            evidence.oracle_confidence = "high"
        elif oracle == "heap_uaf":
            evidence.heap_corruption = True
            evidence.use_after_free = True
            evidence.oracle_confidence = "definitive"
        elif oracle == "heap_double_free":
            evidence.heap_corruption = True
            evidence.double_free = True
            evidence.oracle_confidence = "definitive"
        
        evidence.pc_tainted = primitives.get("pc_tainted") is True
        evidence.control_flow_hijacked = evidence.pc_tainted
        evidence.arbitrary_write_primitive = primitives.get("arbitrary_write") is True
        
        if oracle == "outbound_info_leak":
            evidence.info_leak_detected = True
            evidence.uninitialized_read = True
            evidence.oracle_confidence = "high"
        
        repro_status = replay.get("status")
        matches = replay.get("matches", 0)
        prelim_obs = ((replay.get("preliminary") or {}).get("response") or {}).get("observation") or {}
        live_guest_confirmed = repro_status in ("stable", "intermittent") and matches > 0
        evidence.guest_crashed = (
            outcome.get("fault_origin") == "guest"
            or (
                live_guest_confirmed
                and (
                    prelim_obs.get("triggered") is True
                    or prelim_obs.get("execution_outcome") == "crashed"
                )
            )
        )
        evidence.guest_signal = outcome.get("guest_signal")
        
        if oracle in ["cpu_loop_amplification", "loop_watchdog"]:
            evidence.dos_amplification = primitives.get("dos_amplification_ratio")
        
        oom_bytes = primitives.get("oom_delta_bytes")
        if oom_bytes and oom_bytes > 0:
            evidence.memory_exhaustion_mb = oom_bytes / (1024 * 1024)
        
        reach_status = reach.get("status", "unknown")
        evidence.network_reachable = reach_status not in ["unknown", "harness_only", "contradictory"]
        evidence.static_path_exists = (
            reach_status == "static_possible"
            or (reach_status == "runtime_observed" and bool(reach.get("static_possible_path")))
        )
        evidence.dynamic_trace_verified = reach_status in [
            "service_level_supported", 
            "synthetic_service_path"
        ]
        evidence.external_service = reach.get("network_ingress")
        
        auth = reach.get("authentication")
        if auth == "none":
            evidence.authenticated = False
        elif auth == "required":
            evidence.authenticated = True
        
        evidence.replay_attempts = replay.get("comparable", 0)
        evidence.replay_matches = replay.get("matches", 0)
        evidence.replay_stable = (
            evidence.replay_attempts == 3 and 
            evidence.replay_matches == 3
        )
        
        return evidence


class CVSSMetricAssessor:
    """
    Assess CVSS v3.1 metrics from extracted evidence with confidence scoring.
    
    Uses a multi-tier approach:
    - Tier 1 (High confidence 0.8-1.0): Direct oracle confirmation
    - Tier 2 (Medium confidence 0.5-0.8): Heuristics with supporting evidence
    - Tier 3 (Low confidence 0.3-0.5): Conservative assumptions
    """
    
    def assess_all_v31(self, evidence: CVSSEvidence) -> Dict[str, CVSSMetricAssessment]:
        """Assess all 8 CVSS v3.1 base metrics."""
        return {
            "AV": self._assess_attack_vector(evidence),
            "AC": self._assess_attack_complexity(evidence),
            "PR": self._assess_privileges_required(evidence),
            "UI": self._assess_user_interaction(evidence),
            "S": self._assess_scope(evidence),
            "C": self._assess_confidentiality(evidence),
            "I": self._assess_integrity(evidence),
            "A": self._assess_availability(evidence),
        }
    
    def _assess_attack_vector(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """AV: Network(N)/Adjacent(A)/Local(L)/Physical(P)"""
        
        if e.dynamic_trace_verified and e.external_service:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.95,
                basis=f"Dynamic trace confirmed network service: {e.external_service}",
                method="oracle",
                evidence_items=["dynamic_route_trace", "external_service_identified"]
            )
        elif e.network_reachable and e.static_path_exists:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.80,
                basis="Static analysis indicates network-accessible path",
                method="static",
                evidence_items=["static_reachability_path"]
            )
        elif e.network_reachable:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.65,
                basis="Network reachability inferred from target type",
                method="heuristic",
                evidence_items=["target_is_network_service"]
            )
        else:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.60,
                basis="No network reachability evidence; assuming local access required",
                method="heuristic",
                evidence_items=["no_network_evidence"]
            )
    
    def _assess_attack_complexity(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """AC: Low(L)/High(H)"""
        
        if e.replay_stable and e.oracle_confidence in ["high", "definitive"]:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.85,
                basis=f"Deterministic crash with {e.replay_matches}/{e.replay_attempts} replay success",
                method="replay",
                evidence_items=["deterministic_crash", "stable_reproduction"]
            )
        elif not e.replay_stable and e.replay_attempts > 0:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.75,
                basis=f"Intermittent crash ({e.replay_matches}/{e.replay_attempts}) suggests timing dependency",
                method="replay",
                evidence_items=["intermittent_crash", "race_condition_likely"]
            )
        else:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.60,
                basis="No indicators of high complexity; conservative default",
                method="heuristic",
                evidence_items=["insufficient_replay_data"]
            )
    
    def _assess_privileges_required(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """PR: None(N)/Low(L)/High(H)"""
        
        if e.authenticated is False:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.90,
                basis="Reachability analysis confirms no authentication required",
                method="static",
                evidence_items=["unauthenticated_path_confirmed"]
            )
        elif e.authenticated is True:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.70,
                basis="Authentication required but privilege level unknown; assuming low-privilege account",
                method="heuristic",
                evidence_items=["authentication_required", "privilege_level_unknown"]
            )
        else:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.50,
                basis="Authentication context unknown; conservatively assuming low privilege required",
                method="heuristic",
                evidence_items=["auth_context_unknown"]
            )
    
    def _assess_user_interaction(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """UI: None(N)/Required(R)"""
        
        if e.network_reachable and e.replay_stable:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.80,
                basis="Network service with deterministic crash; automated exploitation feasible",
                method="heuristic",
                evidence_items=["network_service", "deterministic_crash"]
            )
        elif e.network_reachable:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.65,
                basis="Network service typically exploitable without user interaction",
                method="heuristic",
                evidence_items=["network_service"]
            )
        else:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.55,
                basis="Assuming no user interaction required (conservative default)",
                method="heuristic",
                evidence_items=["insufficient_service_context"]
            )
    
    def _assess_scope(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """S: Unchanged(U)/Changed(C)"""
        
        return CVSSMetricAssessment(
            value="U",
            confidence=0.50,
            basis="Privilege/sandbox boundary analysis unavailable; conservatively assuming unchanged scope",
            method="heuristic",
            evidence_items=["scope_analysis_unavailable"]
        )
    
    def _assess_confidentiality(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """C: High(H)/Low(L)/None(N)"""
        
        if e.info_leak_detected:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.95,
                basis=f"Information disclosure oracle detected sensitive data leakage (oracle: {e.oracle_name})",
                method="oracle",
                evidence_items=["info_leak_oracle", "uninitialized_memory_disclosure"]
            )
        elif e.control_flow_hijacked or e.pc_tainted:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.75,
                basis="Control flow hijack enables arbitrary memory reads",
                method="oracle",
                evidence_items=["pc_tainted", "arbitrary_read_possible"]
            )
        elif e.arbitrary_write_primitive:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.60,
                basis="Arbitrary write may enable limited information disclosure",
                method="heuristic",
                evidence_items=["arbitrary_write_primitive"]
            )
        else:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.85,
                basis="No information disclosure detected by oracles",
                method="oracle",
                evidence_items=["no_info_leak_detected"]
            )
    
    def _assess_integrity(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """I: High(H)/Low(L)/None(N)"""
        
        if e.control_flow_hijacked or e.pc_tainted:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.95,
                basis="Control flow hijack detected - arbitrary code execution possible",
                method="oracle",
                evidence_items=["pc_tainted_confirmed", "code_execution_primitive"]
            )
        elif e.arbitrary_write_primitive:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.90,
                basis="Arbitrary write primitive confirmed - memory corruption controllable",
                method="oracle",
                evidence_items=["arbitrary_write_confirmed"]
            )
        elif e.stack_corruption or e.heap_corruption:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.75,
                basis=f"Memory corruption detected ({e.oracle_name}) without confirmed write primitive",
                method="oracle",
                evidence_items=["memory_corruption_detected", "write_primitive_unconfirmed"]
            )
        elif e.use_after_free or e.double_free:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.70,
                basis=f"{e.oracle_name} detected - potential for memory manipulation",
                method="oracle",
                evidence_items=["heap_safety_violation"]
            )
        else:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.80,
                basis="No integrity impact detected by oracles",
                method="oracle",
                evidence_items=["no_integrity_violation"]
            )
    
    def _assess_availability(self, e: CVSSEvidence) -> CVSSMetricAssessment:
        """A: High(H)/Low(L)/None(N)"""
        
        if e.dos_amplification and e.dos_amplification > 10:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.95,
                basis=f"CPU amplification DoS confirmed: {e.dos_amplification:.1f}x ratio (oracle: {e.oracle_name})",
                method="oracle",
                evidence_items=["dos_amplification_measured", f"amplification_ratio_{e.dos_amplification:.1f}x"]
            )
        elif e.memory_exhaustion_mb and e.memory_exhaustion_mb > 10:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.95,
                basis=f"Memory exhaustion confirmed: {e.memory_exhaustion_mb:.1f} MB leaked (oracle: {e.oracle_name})",
                method="oracle",
                evidence_items=["memory_exhaustion_measured", f"oom_delta_{e.memory_exhaustion_mb:.1f}mb"]
            )
        elif e.guest_crashed:
            return CVSSMetricAssessment(
                value="H",
                confidence=0.90,
                basis=f"Device crash confirmed (signal: {e.guest_signal or 'unknown'}) - service unavailable",
                method="oracle",
                evidence_items=["guest_crash_confirmed", f"signal_{e.guest_signal}"]
            )
        elif e.dos_amplification and e.dos_amplification > 2:
            return CVSSMetricAssessment(
                value="L",
                confidence=0.75,
                basis=f"Moderate CPU amplification: {e.dos_amplification:.1f}x ratio",
                method="oracle",
                evidence_items=["moderate_dos_amplification"]
            )
        else:
            return CVSSMetricAssessment(
                value="N",
                confidence=0.85,
                basis="No availability impact detected by oracles",
                method="oracle",
                evidence_items=["no_availability_impact"]
            )


class CVSSCalculator:
    """CVSS v3.1 score calculator using official FIRST equations."""
    
    VALUES = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
              "C": "HLN", "I": "HLN", "A": "HLN"}
    
    def calculate_v31(self, metrics: Dict[str, CVSSMetricAssessment]) -> Dict:
        """
        Calculate CVSS v3.1 base score from assessed metrics.
        
        Returns dict with score, vector, severity, and overall confidence.
        """
        values = {k: metrics[k].value for k in self.VALUES}
        
        formatted_metrics = {}
        missing = []
        for k in self.VALUES:
            if metrics[k].value:
                formatted_metrics[k] = {
                    "value": metrics[k].value,
                    "basis": metrics[k].basis
                }
            else:
                formatted_metrics[k] = None
                missing.append(k)
        
        if not all(values.values()):
            return {
                "version": "3.1",
                "status": "pending",
                "score": None,
                "vector": None,
                "metrics": formatted_metrics,
                "missing": missing,
                "source": None,
                "derivation_basis": [],
                "overall_confidence": 0.0
            }
        
        score = self._cvss_base_formula(values)
        
        confidences = [metrics[k].confidence for k in self.VALUES]
        overall_confidence = sum(confidences) / len(confidences)
        
        severity = self._severity_rating(score)
        
        vector = "CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in values.items())
        
        derivation_basis = [
            f"{k}:{metrics[k].value} from {metrics[k].basis}" for k in self.VALUES
        ]
        
        return {
            "version": "3.1",
            "status": "provisional",
            "score": score,
            "vector": vector,
            "metrics": formatted_metrics,
            "missing": [],
            "source": "stage3_cvss_intelligence_v1",
            "derivation_basis": derivation_basis,
            "_metadata": {
                "overall_confidence": overall_confidence,
                "severity": severity,
                "low_confidence_metrics": [
                    k for k in self.VALUES if metrics[k].confidence < 0.6
                ],
                "high_confidence_metrics": [
                    k for k in self.VALUES if metrics[k].confidence >= 0.8
                ]
            }
        }
    
    def _cvss_base_formula(self, values: dict) -> float:
        """FIRST CVSS 3.1 base equations, sections 7.1 and 7.4."""
        av, ac, pr, ui, scope, c, i, a = (values[k] for k in self.VALUES)
        changed = scope == "C"
        impacts = {"H": Decimal(".56"), "L": Decimal(".22"), "N": Decimal(0)}
        
        with localcontext() as ctx:
            ctx.prec = 48
            iss = 1 - (1 - impacts[c]) * (1 - impacts[i]) * (1 - impacts[a])
            impact = (Decimal("7.52") * (iss - Decimal(".029")) - Decimal("3.25") * (iss - Decimal(".02")) ** 15
                      if changed else Decimal("6.42") * iss)
            if impact <= 0:
                return 0.0
            pr_values = ("0.85", "0.68", "0.50") if changed else ("0.85", "0.62", "0.27")
            exploitability = Decimal("8.22") * Decimal(dict(zip("NALP", (".85", ".62", ".55", ".2")))[av])
            exploitability *= Decimal(".77" if ac == "L" else ".44") * Decimal(dict(zip("NLH", pr_values))[pr])
            exploitability *= Decimal(".85" if ui == "N" else ".62")
            score = min((impact + exploitability) * (Decimal("1.08") if changed else 1), Decimal(10))
            normalized = score.quantize(Decimal(".00001"), rounding=ROUND_HALF_UP)
            return float(normalized.quantize(Decimal(".1"), rounding=ROUND_CEILING))
    
    def _severity_rating(self, score: float) -> str:
        """Convert CVSS score to severity rating."""
        if score == 0.0:
            return "NONE"
        elif score < 4.0:
            return "LOW"
        elif score < 7.0:
            return "MEDIUM"
        elif score < 9.0:
            return "HIGH"
        else:
            return "CRITICAL"


def has_verified_guest_evidence(row: dict, replay: dict) -> bool:
    """Require verified guest attribution or positive replay matches before provisional CVSS scoring."""
    repro_status = replay.get("status")
    matches = replay.get("matches", 0)
    fault_origin = (row.get("outcome") or {}).get("fault_origin")
    if repro_status in ("inconclusive", "unreproduced"):
        return False
    if repro_status in ("stable", "intermittent"):
        return fault_origin == "guest" or matches > 0
    if fault_origin == "guest":
        return matches > 0 or not replay
    return False


def assess_cvss_automated(row: dict, trace: dict, replay: dict, reach: dict, 
                         primitives: dict) -> Tuple[CVSSEvidence, Dict]:
    """
    Main entry point for automated CVSS assessment.
    
    Args:
        row: Raw finding row from Stage 2
        trace: Diagnostic trace (if available)
        replay: Replay verification results
        reach: Reachability assessment
        primitives: Factual primitives
        
    Returns:
        Tuple of (CVSSEvidence, cvss_result_dict)
    """
    extractor = CVSSEvidenceExtractor()
    evidence = extractor.extract(row, trace, replay, reach, primitives)

    if not has_verified_guest_evidence(row, replay):
        pending_metrics = {k: None for k in CVSSCalculator.VALUES}
        return evidence, {
            "version": "3.1",
            "status": "pending",
            "score": None,
            "vector": None,
            "metrics": pending_metrics,
            "missing": list(CVSSCalculator.VALUES),
            "derivation_basis": [],
            "source": "stage3_cvss_intelligence_v1",
            "_metadata": {
                "overall_confidence": 0.0,
                "severity": "NONE",
                "low_confidence_metrics": list(CVSSCalculator.VALUES),
                "high_confidence_metrics": [],
            },
        }
    
    assessor = CVSSMetricAssessor()
    metrics = assessor.assess_all_v31(evidence)
    
    calculator = CVSSCalculator()
    cvss_result = calculator.calculate_v31(metrics)
    
    return evidence, cvss_result
