"""Review replay receipts supplied in the campaign archive."""
import json
from dataclasses import dataclass
from typing import Protocol

from .contract import validate
from .storage import MAX_CAMPAIGN_RECORDS, parse, records, sha
from .team_contract import REQUEST, RESPONSE
from .team_ingestion import location, observed

REPLAY_LIMIT = 30_000


def request_for(row, data, phase, attempt):
    request = {
        "schema_version": "1.0", "event_id": row["event_id"], "input_sha256": sha(data),
        "input_size": len(data), "clean_state_required": True, "attempt": attempt,
        "phase": phase, "diagnostic_level": "causal_summary" if phase == "diagnostic" else "basic",
    }
    for key in ("campaign_id", "target_id", "firmware_sha256", "binary_sha256", "origin", "environment"):
        request[key] = row[key]
    request["request_id"] = sha(json.dumps(request, sort_keys=True, separators=(",", ":")).encode())
    validate(request, REQUEST)
    return request


def response_for(request, observation=None, *, clean=None, reason="receipt unavailable"):
    return {"schema_version": "1.0", "request_id": request["request_id"],
            "status": "available" if observation else "unsupported", "observation": observation,
            "clean_state_observed": clean, "reason": reason}


@dataclass(frozen=True)
class Receipt:
    response: dict
    raw: bytes | None = None


class ReceiptProvider(Protocol):
    def lookup(self, request: dict) -> Receipt: ...


class RecordedExecutionProvider:
    def __init__(self, path):
        self.index = {}
        total_bytes = 0
        for index, raw in enumerate(records(path)):
            total_bytes += len(raw)
            if total_bytes > 64 << 20:
                raise ValueError("replay ledger exceeds 64 MiB")
            if index >= MAX_CAMPAIGN_RECORDS * 5:
                raise ValueError("replay ledger exceeds record limit")
            response = parse(raw)
            validate(response, RESPONSE)
            key = response["request_id"]
            if key in self.index:
                raise ValueError("duplicate replay request ID in ledger")
            self.index[key] = Receipt(response, raw)

    def lookup(self, request):
        return self.index.get(request["request_id"]) or Receipt(response_for(request))


def infrastructure(row):
    return (row["outcome"]["fault_origin"] in ("emulator", "harness", "host")
            and row["outcome"]["kind"] in ("failed", "abnormal"))


def signature(row, trace):
    if (row["outcome"]["kind"] != "abnormal" or row["outcome"]["fault_origin"] != "guest"
            or not row["oracle"]):
        return None
    if trace and trace["identity"] and trace["identity"]["quality"] == "conflicting":
        return None
    identity = observed(trace, "identity") or location(trace)
    return (row["oracle"], identity) if identity else None


class Verification:
    def __init__(self, campaign, provider):
        self.campaign = campaign
        self.provider = provider
        self.basic_calls = 0
        self.diagnostic_calls = 0
        self.seen = set()

    def attempt(self, row, data, phase, i, original_signature):
        rq = request_for(row, data, phase, i)
        if self.basic_calls + self.diagnostic_calls >= REPLAY_LIMIT:
            return {"request": rq, "state": "budget_exhausted", "response": None, "raw_response_sha256": None}, None
        if phase == "diagnostic":
            self.diagnostic_calls += 1
        else:
            self.basic_calls += 1
        raw_sha = None
        if self.provider:
            receipt = self.provider.lookup(rq)
            reply = receipt.response
            if receipt.raw is not None:
                raw_sha = self.campaign.keep(receipt.raw)
        else:
            reply = response_for(rq)
        state = "invalid_observation"
        trace = None
        try:
            validate(reply, RESPONSE)
            if reply["request_id"] != rq["request_id"]:
                raise ValueError("wrong request ID")
            observation = reply["observation"]
            if (reply["status"] == "available") != (observation is not None):
                raise ValueError("receipt status and observation disagree")
            state = reply["status"]
            if state == "available":
                state, trace = self.match(rq, reply, observation, original_signature)
        except (ValueError, OSError, RecursionError):
            state = "invalid_observation"
        return {"request": rq, "state": state, "response": reply, "raw_response_sha256": raw_sha}, trace

    def match(self, request, reply, result, original_signature):
        if any(result[k] != request[k] for k in ("campaign_id", "target_id", "firmware_sha256", "binary_sha256", "origin", "environment")):
            return "environment_or_target_changed", None
        if (result["input"]["sha256"], result["input"]["size"]) != (request["input_sha256"], request["input_size"]):
            return "input_mismatch", None
        if infrastructure(result):
            return "infrastructure", None
        env = result["environment"]
        pinned = all(env[k] is not None for k in ("harness_sha256", "emulator", "cpu", "initial_state_sha256", "aslr"))
        if reply["clean_state_observed"] is not True or not pinned or env["aslr"] != "disabled":
            return "clean_state_unverified", None
        if result["execution_id"] in self.seen:
            return "reused_execution", None
        self.seen.add(result["execution_id"])
        _, trace = self.campaign.assess_record(result)
        if result["outcome"]["kind"] == "normal":
            return "miss", trace
        if result["outcome"]["fault_origin"] != "guest" or result["outcome"]["kind"] != "abnormal":
            return "inconclusive", trace
        actual = signature(result, trace)
        if original_signature is None or actual is None:
            return "insufficient_identity", trace
        return ("match" if actual == original_signature else "miss"), trace

    def verify(self, row, data, trace):
        result = dict(status="not_applicable", preliminary=None, matches=0, comparable=0, attempts=[],
                      reduction=None, evidence_origin=row["origin"])
        if infrastructure(row) or row["outcome"]["kind"] == "normal":
            return result
        identity = signature(row, trace)
        if identity is None:
            result["status"] = "inconclusive"
            return result
        prelim, _ = self.attempt(row, data, "preliminary", 0, identity)
        result["preliminary"] = prelim
        if prelim["state"] in ("unsupported", "error", "budget_exhausted"):
            result["status"] = "inconclusive"
            return result
        attempts = [self.attempt(row, data, "final", i, identity)[0] for i in range(3)]
        states = [a["state"] for a in attempts]
        hits = states.count("match")
        misses = states.count("miss")
        status = "inconclusive"
        if hits and (misses or prelim["state"] == "miss"):
            status = "intermittent"
        elif hits == 3 and prelim["state"] == "match":
            status = "stable"
        elif misses == 3:
            status = "intermittent" if prelim["state"] == "match" else "unreproduced"
        result.update(status=status, matches=hits, comparable=hits + misses, attempts=attempts)
        return result
