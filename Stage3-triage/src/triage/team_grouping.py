"""Budgeted grouping of supplied diagnostic summaries with explicit abstention."""
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Protocol

from .team_ingestion import location, observed
from .team_replay import signature

METHODS = ("location", "stack", "multi", "adaptive", "all_causal")
PAIR_LIMIT = 50_000


class CausalEvidenceBackend(Protocol):
    def causal(self, row: dict, trace: dict | None) -> tuple[dict | None, str]: ...


def _reason(peer_id: str, verdict: tuple) -> dict:
    status, support, contrary, missing = verdict
    return {
        "peer": peer_id,
        "status": status,
        "supporting": support,
        "contradictory": contrary,
        "missing": missing,
    }


def _coverage_matches(left: frozenset, right: frozenset) -> bool:
    """Check Jaccard overlap >= 0.75 without allocating a union frozenset."""
    if left is right:
        return True
    len_a, len_b = len(left), len(right)
    if len_a > len_b:
        left, right = right, left
        len_a, len_b = len_b, len_a
    if 4 * len_a < 3 * len_b:
        return False
    inter = len(left & right)
    return 7 * inter >= 3 * (len_a + len_b)


def _core_key(item: "Diagnostic", method: str):
    """Hashable equivalence signature excluding the coverage frozenset."""
    if method == "location":
        return (bool(item.location), item.location)
    if method == "stack":
        return (bool(item.stack), item.stack)
    return (
        item.location,
        item.stack,
        item.context,
        bool(item.coverage),
        item._weakness,
        item.conflicting,
        item.causal_state,
        item.causal,
        item.status == "stable",
    )


def _equivalence_key(item: "Diagnostic", method: str):
    """Full hashable equivalence signature including `coverage`."""
    if method in ("location", "stack"):
        return _core_key(item, method)
    return (
        item.location,
        item.stack,
        item.context,
        item.coverage,
        item._weakness,
        item.conflicting,
        item.causal_state,
        item.causal,
        item.status == "stable",
    )


@dataclass
class Diagnostic:
    row: dict
    trace: dict | None
    status: str
    location: tuple | None
    stack: tuple
    context: str | None
    coverage: frozenset
    conflicting: bool
    causal: tuple | None = None
    summary: dict | None = None
    causal_state: str = "not_requested"
    receipt: dict | None = None
    _id: str = field(init=False, repr=False)
    _scope: tuple = field(init=False, repr=False)
    _weakness: str | None = field(init=False, repr=False)
    _loc_keys: list = field(init=False, repr=False)
    _stack_keys: list = field(init=False, repr=False)
    _base_multi_keys: list = field(init=False, repr=False)

    def __post_init__(self):
        row = self.row
        self._id = row["event_id"]
        env = row.get("environment")
        env_id = env.get("environment_id") if isinstance(env, dict) else None
        scope = (row["origin"], row["target_id"], row["binary_sha256"], row["oracle"], env_id)
        self._scope = scope
        self._weakness = observed(self.trace, "weakness")
        self._loc_keys = [(scope, "location", self.location)] if self.location else []
        self._stack_keys = [(scope, "stack", self.stack)] if self.stack else []
        multi = []
        if self.location:
            multi.append((scope, "location", self.location))
        if self.context:
            multi.append((scope, "context", self.context))
        if self.stack:
            multi.append((scope, "stack", self.stack))
        self._base_multi_keys = multi

    @classmethod
    def from_record(cls, row, trace, status):
        tr = trace or {}
        reliable = bool(trace) and tr.get("unwind") == "reliable"
        stack = tuple((x["module_sha256"], x["file_offset"]) for x in tr.get("stack") or ()) if reliable else ()
        ident = tr.get("identity")
        cov = tr.get("coverage")
        weak = tr.get("weakness")
        conflict = (
            (isinstance(ident, dict) and ident.get("quality") == "conflicting")
            or (isinstance(cov, dict) and cov.get("quality") == "conflicting")
            or (isinstance(weak, dict) and weak.get("quality") == "conflicting")
        )
        context = ident["value"] if isinstance(ident, dict) and ident.get("quality") == "observed" else None
        cov_val = cov["value"] if isinstance(cov, dict) and cov.get("quality") == "observed" else None
        return cls(row, trace, status, location(trace), stack, context, frozenset(cov_val or ()), conflict)

    @property
    def id(self):
        return self._id

    @property
    def scope(self):
        return self._scope

    def keys(self, method):
        if method == "location":
            return self._loc_keys
        if method == "stack":
            return self._stack_keys
        if self.causal:
            return [*self._base_multi_keys, (self._scope, "causal", self.causal)]
        return self._base_multi_keys

    def decision(self, other, method):
        if method == "location":
            left, right = self.location, other.location
            return ("likely_duplicate", ["location"], [], []) if left and left == right else (
                "unresolved_group", [], [], ["location"])
        if method == "stack":
            left, right = self.stack, other.stack
            return ("likely_duplicate", ["stack"], [], []) if left and left == right else (
                "unresolved_group", [], [], ["stack"])

        support, contradiction, missing = [], [], []
        if not self.location or not other.location:
            missing.append("location")
        elif self.location == other.location:
            support.append("location")

        if not self.stack or not other.stack:
            missing.append("stack")
        elif self.stack == other.stack:
            support.append("stack")

        ctx_a, ctx_b = self.context, other.context
        if not ctx_a or not ctx_b:
            missing.append("context")
        elif ctx_a == ctx_b:
            support.append("context")
        else:
            contradiction.append("context")

        cov_a, cov_b = self.coverage, other.coverage
        if not cov_a or not cov_b:
            missing.append("coverage")
        elif _coverage_matches(cov_a, cov_b):
            support.append("coverage")

        if self._weakness and other._weakness and self._weakness != other._weakness:
            contradiction.append("weakness")
        if self.conflicting or other.conflicting or self.causal_state == "conflicting" or other.causal_state == "conflicting":
            return "contradictory_evidence", support, [*contradiction, "producer conflict"], missing
        if self.causal and other.causal and self.causal[:2] == other.causal[:2]:
            if self.causal == other.causal:
                if contradiction:
                    return "contradictory_evidence", [*support, "causal summary"], contradiction, missing
                return "supported_root_cause_group", [*support, "causal summary"], [], missing
            return "distinct_candidate", support, [*contradiction, "causal digest mismatch"], missing
        missing.append("comparable causal summaries")
        if contradiction:
            return "contradictory_evidence", support, contradiction, missing
        if self.status == other.status == "stable" and len(support) >= 2 and (
            "stack" in support or "context" in support or "location" in support
        ):
            return "likely_duplicate", support, [], missing
        return "unresolved_group", support, [], missing

    def _non_cov_matches(self, other: "Diagnostic") -> int:
        return (
            int(bool(self.location and self.location == other.location))
            + int(bool(self.stack and self.stack == other.stack))
            + int(bool(self.context and self.context == other.context))
        )

    def _decision_status(self, other: "Diagnostic", method: str) -> str:
        """Compute only the decision status label, skipping list builds and needless coverage ops."""
        if method == "location":
            return "likely_duplicate" if self.location and self.location == other.location else "unresolved_group"
        if method == "stack":
            return "likely_duplicate" if self.stack and self.stack == other.stack else "unresolved_group"

        contradict = bool(
            (self.context and other.context and self.context != other.context)
            or (self._weakness and other._weakness and self._weakness != other._weakness)
        )
        if self.conflicting or other.conflicting or self.causal_state == "conflicting" or other.causal_state == "conflicting":
            return "contradictory_evidence"
        if self.causal and other.causal and self.causal[:2] == other.causal[:2]:
            if self.causal == other.causal:
                return "contradictory_evidence" if contradict else "supported_root_cause_group"
            return "distinct_candidate"
        if contradict:
            return "contradictory_evidence"
        if self.status != "stable" or other.status != "stable":
            return "unresolved_group"

        non_cov = self._non_cov_matches(other)
        if non_cov >= 2:
            return "likely_duplicate"
        if non_cov == 1 and self.coverage and other.coverage and _coverage_matches(self.coverage, other.coverage):
            return "likely_duplicate"
        return "unresolved_group"

    def _cov_relevant_for_status(self, other: "Diagnostic", method: str) -> bool:
        """True only when `coverage` similarity could change `_decision_status(self, other, method)`."""
        if method in ("location", "stack"):
            return False
        if self.conflicting or other.conflicting or self.causal_state == "conflicting" or other.causal_state == "conflicting":
            return False
        if self.causal and other.causal and self.causal[:2] == other.causal[:2]:
            return False
        if self.status != "stable" or other.status != "stable" or not self.coverage or not other.coverage:
            return False
        return self._non_cov_matches(other) == 1


def collect(diagnostics, verifier, backend: CausalEvidenceBackend, method, max_requests, event_budget):
    buckets = defaultdict(list)
    keys_list = [d.keys("multi") for d in diagnostics]
    for diagnostic, dkeys in zip(diagnostics, keys_list):
        for key in dkeys:
            buckets[key].append(diagnostic)
    bucket_ambiguity = {}
    spent = 0
    for diagnostic, dkeys in zip(diagnostics, keys_list):
        if diagnostic.status != "stable" or diagnostic.conflicting:
            continue
        trace = diagnostic.trace
        if "causal_summary" not in (trace or {}).get("capabilities", ()):
            continue
        diag_sig = _equivalence_key(diagnostic, "multi")
        ambiguous = False
        for key in dkeys:
            bucket = buckets[key]
            if len(bucket) <= 1:
                continue
            if len(bucket) > 32:
                ambiguous = True
                break
            cache_key = (id(bucket), diag_sig)
            cached = bucket_ambiguity.get(cache_key)
            if cached is None:
                seen_other = {}
                cached = False
                for other in bucket:
                    if other is diagnostic:
                        continue
                    other_sig = _equivalence_key(other, "multi")
                    ok = seen_other.get(other_sig)
                    if ok is None:
                        ok = (
                            bool(diagnostic.stack)
                            and diagnostic.stack == other.stack
                            and diagnostic.decision(other, "multi")[0] == "likely_duplicate"
                        )
                        seen_other[other_sig] = ok
                    if not ok:
                        cached = True
                        break
                bucket_ambiguity[cache_key] = cached
            if cached:
                ambiguous = True
                break
        if method != "all_causal" and not ambiguous and not trace["causal_summary"]:
            continue
        row = diagnostic.row
        window = row["environment"]["limits"]["diagnostic_events"]
        if not window or spent + window > event_budget:
            diagnostic.causal_state = "budget_exhausted"
            continue
        try:
            if not trace["causal_summary"]:
                if verifier.diagnostic_calls >= max_requests:
                    diagnostic.causal_state = "budget_exhausted"
                    continue
                data = (verifier.campaign.blobs / row["input"]["sha256"]).read_bytes()
                receipt, trace = verifier.attempt(row, data, "diagnostic", 0, signature(row, trace))
                diagnostic.receipt = receipt
                if receipt["state"] != "match":
                    diagnostic.causal_state = receipt["state"]
                    continue
            summary, status = backend.causal(row, trace)
        except (ValueError, OSError, RecursionError):
            diagnostic.causal_state = "invalid_summary"
            continue
        diagnostic.summary, diagnostic.causal_state = summary, status
        if summary:
            spent += summary["observed_events"]
        if status == "supported":
            diagnostic.causal = (summary["method"], summary["method_version"], summary["normalized_digest"])
    return spent


def partition(diagnostics, method, pair_limit=PAIR_LIMIT):
    groups, index, comparisons = [], defaultdict(set), 0
    group_homog_sig = []
    group_core_sig = []
    sigs = [_equivalence_key(item, method) for item in diagnostics]
    cores = [_core_key(item, method) for item in diagnostics]
    sig_by_obj = {id(item): sig for item, sig in zip(diagnostics, sigs)}

    for item, item_sig, item_core in zip(diagnostics, sigs, cores):
        keys = item.keys(method)
        if not keys:
            candidates = ()
        elif len(keys) == 1:
            candidates = sorted(index[keys[0]])
        else:
            candidates = sorted(set().union(*(index[key] for key in keys)))

        reasons_head = None
        reasons_count = 0
        all_supported = True
        matched_gi = None
        flags = set()
        witnesses = []
        if item.conflicting or item.causal_state == "conflicting":
            flags.add("contradictory_evidence")

        for gi in candidates:
            if comparisons >= pair_limit:
                break
            comparisons += 1
            entries = groups[gi]["entries"]
            n_entries = len(entries)
            homog_sig = group_homog_sig[gi]

            if homog_sig is not None:
                if len(witnesses) >= 8:
                    status = item._decision_status(entries[0], method)
                    flags.add(status)
                    if status not in ("likely_duplicate", "supported_root_cause_group"):
                        continue
                verdict = item.decision(entries[0], method)
                status = verdict[0]
                flags.add(status)
                if status not in ("likely_duplicate", "supported_root_cause_group"):
                    if len(witnesses) < 8:
                        witnesses.append(_reason(entries[0]._id, verdict))
                    continue
                extra = min(n_entries - 1, pair_limit - comparisons)
                comparisons += extra
                matched_n = 1 + extra
                if len(witnesses) < 8:
                    need = min(matched_n, 8 - len(witnesses))
                    for m in entries[:need]:
                        witnesses.append(_reason(m._id, verdict))
                if matched_n == n_entries:
                    reasons_count = n_entries
                    reasons_head = [_reason(m._id, verdict) for m in entries[:8]]
                    all_supported = status == "supported_root_cause_group"
                    matched_gi = gi
                    break
                continue

            if len(witnesses) >= 8:
                st0 = item._decision_status(entries[0], method)
                if st0 not in ("likely_duplicate", "supported_root_cause_group"):
                    flags.add(st0)
                    continue

            sig_cache = {}
            head = []
            matched_n = 0
            group_supported = True
            head_limit = min(8, n_entries)
            head_ok = True
            for other_i in range(head_limit):
                other = entries[other_i]
                if other_i:
                    if comparisons >= pair_limit:
                        head_ok = False
                        break
                    comparisons += 1
                osig = sig_by_obj[id(other)]
                verdict = sig_cache.get(osig)
                if verdict is None:
                    verdict = item.decision(other, method)
                    sig_cache[osig] = verdict
                status = verdict[0]
                flags.add(status)
                reason = _reason(other._id, verdict)
                if len(witnesses) < 8:
                    witnesses.append(reason)
                head.append(reason)
                matched_n += 1
                if status not in ("likely_duplicate", "supported_root_cause_group"):
                    head_ok = False
                    break
                if status != "supported_root_cause_group":
                    group_supported = False

            if not head_ok:
                continue

            if n_entries > 8:
                if (
                    group_core_sig[gi] is not None
                    and len(witnesses) >= 8
                    and not item._cov_relevant_for_status(entries[8], method)
                ):
                    if comparisons >= pair_limit:
                        continue
                    comparisons += 1
                    st_tail = item._decision_status(entries[8], method)
                    flags.add(st_tail)
                    if st_tail not in ("likely_duplicate", "supported_root_cause_group"):
                        continue
                    extra = min(n_entries - 9, pair_limit - comparisons)
                    comparisons += extra
                    if extra == n_entries - 9:
                        matched_n = n_entries
                        if st_tail != "supported_root_cause_group":
                            group_supported = False
                else:
                    status_cache = {}
                    for other_i in range(8, n_entries):
                        if comparisons >= pair_limit:
                            break
                        comparisons += 1
                        other = entries[other_i]
                        osig = sig_by_obj[id(other)]
                        if len(witnesses) < 8:
                            verdict = sig_cache.get(osig)
                            if verdict is None:
                                verdict = item.decision(other, method)
                                sig_cache[osig] = verdict
                            status = verdict[0]
                            witnesses.append(_reason(other._id, verdict))
                        else:
                            status = status_cache.get(osig)
                            if status is None:
                                status = item._decision_status(other, method)
                                status_cache[osig] = status
                        flags.add(status)
                        matched_n += 1
                        if status not in ("likely_duplicate", "supported_root_cause_group"):
                            break
                        if status != "supported_root_cause_group":
                            group_supported = False

            if matched_n == n_entries:
                reasons_head = head
                reasons_count = n_entries
                all_supported = group_supported
                matched_gi = gi
                break

        if matched_gi is not None:
            gi = matched_gi
            group = groups[gi]
            if group["status"] == "likely_duplicate" or not all_supported:
                group["status"] = "likely_duplicate"
            else:
                group["status"] = "supported_root_cause_group"
            if len(reasons_head) < 8:
                reason_peers = {r["peer"] for r in reasons_head}
                combined = (reasons_head + [r for r in witnesses if r["peer"] not in reason_peers])[:8]
            else:
                combined = reasons_head
            group["entries"].append(item)
            group["decisions"][item._id] = combined
            group["pair_evidence_count"] += reasons_count
            if group_homog_sig[gi] is not None and item_sig != group_homog_sig[gi]:
                group_homog_sig[gi] = None
            if group_core_sig[gi] is not None and item_core != group_core_sig[gi]:
                group_core_sig[gi] = None
        else:
            gi = len(groups)
            if item.causal is not None and item.causal_state == "supported" and not item.conflicting and not flags:
                status = "supported_root_cause_group"
            else:
                status = next((flag for flag in ("contradictory_evidence", "distinct_candidate") if flag in flags),
                              "unresolved_group")
            groups.append({"entries": [item], "status": status, "decisions": {item._id: witnesses},
                           "pair_evidence_count": 0})
            group_homog_sig.append(item_sig)
            group_core_sig.append(item_core)

        for key in keys:
            index[key].add(gi)

    return groups, comparisons
