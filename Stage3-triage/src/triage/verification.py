from .assessment import normalize
from .contract import event,observed
from .providers import Request
from .storage import sha


def signature(row):
    if row["outcome"]["kind"]!="abnormal":
        return None
    oracle = observed(row,"oracle")
    site = observed(row,"site") or normalize(row)["module_file_location"]
    return (oracle,site) if oracle and site else None


def compare(original, result, data):
    if result is None:
        return "unsupported"
    try:
        event(result)
    except ValueError:
        return "invalid_observation"
    if result["input"]["sha256"]!=sha(data) or result["input"]["size"]!=len(data):
        return "input_mismatch"
    if any(original[k]!=result[k] for k in ("environment","target","campaign","origin")):
        return "environment_changed"
    if not original["target"]["binary"]:
        return "insufficient_identity"
    kind = result["outcome"]["kind"]
    if kind in ("infra","unknown"):
        return kind
    if kind=="normal":
        return "miss"
    if not signature(original) or not signature(result):
        return "insufficient_identity"
    return "match" if signature(original)==signature(result) else "miss"


def verify(row, data, provider, budget=3, offset=0):
    attempts, used = [], {row["execution_id"]}
    for i in range(offset,offset+budget):
        reply = provider.observe(Request(row,data,i))
        result = reply.event
        state = compare(row,result,data)
        if result:
            if result["execution_id"] in used:
                state = "reused_execution"
            used.add(result["execution_id"])
        attempts.append({"state":state,"provider_note":reply.reason,"observation":result})
        if state=="unsupported":
            break
    hits = sum(a["state"]=="match" for a in attempts)
    valid = hits+sum(a["state"]=="miss" for a in attempts)
    state = "inconclusive"
    if hits and hits<valid:
        state = "intermittent"
    elif valid==budget and budget>=2:
        state = "stable" if hits==budget else "unreproduced"
    return {"status":state,"budget":budget,"matches":hits,"comparable":valid,
            "rate":hits/valid if valid else None,"attempts":attempts}
