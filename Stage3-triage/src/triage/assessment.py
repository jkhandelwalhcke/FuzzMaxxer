from .contract import observed
from .vendor.cvss.cvss4 import CVSS4


def location(row, pc):
    mappings = observed(row,"mappings") or []
    hits = [m for m in mappings if pc is not None and m["start"]<=pc<m["end"]]
    if len(hits)==1:
        m = hits[0]
        return f'{m["module_sha256"]}+{pc-m["start"]+m["file_offset"]:x}'


def normalize(row):
    pc = observed(row,"pc")
    frames = [location(row,frame) for frame in observed(row,"stack") or []]
    loc = location(row,pc)
    notes = [] if loc else ["PC unavailable or lacks a unique observed mapping"]
    if any(frame is None for frame in frames):
        notes.append("Some frames lack a unique observed mapping")
    return {"observed_pc":pc,"module_file_location":loc,"stack":frames,
            "notes":notes}


CATEGORIES = {"assertion":"assertion","divide_by_zero":"arithmetic","arithmetic":"arithmetic",
              "invalid_access":"memory_access","use_after_free":"memory_lifetime","non_progress":"non_progress",
              "resource_limit":"resource_anomaly","timeout":"timeout"}


def classify(row):
    out = row["outcome"]
    oracle = observed(row,"oracle")
    category, support = "unknown", []
    if out["kind"]=="infra":
        category,support = "infrastructure",[out["reason"]]
    elif out["kind"]=="abnormal":
        if oracle:
            category,support = CATEGORIES[oracle],[f"observed oracle {oracle}"]
        elif out.get("timeout") is True:
            category,support = "timeout",["harness deadline elapsed"]
        elif out.get("signal")=="SIGSEGV":
            category,support = "memory_access",["guest SIGSEGV"]
    return {"category":category,"support":support,"confidence":"supported_symptom" if support else "unknown",
            "assumptions":["Producer correctly attributed the observation."],
            "alternatives":{"memory_access":["signal delivery or invalid mapping"],"timeout":["host scheduling delay"],
                            "infrastructure":["harness configuration error"]}.get(category,["cause unresolved"])}


def reachability(row):
    keys = ["entry","service","static_edge","runtime_edge","input_influence","authorized_path_validation","authentication","configuration"]
    evidence = {k:row["evidence"][k] for k in keys if k in row.get("evidence",{})}
    status = "unknown"
    for key,state in zip(keys[:4],["harness_only","potential_service","static_relationship","runtime_relationship"]):
        if observed(row,key):
            status = state
    if row["origin"]=="recorded" and all(observed(row,k) for k in ("service","runtime_edge","input_influence","authorized_path_validation")):
        status = "supplied_verified_path"
    if any(v["quality"]=="conflicting" for v in evidence.values()):
        status = "contradictory"
    return {"status":status,"evidence":evidence,"missing":[k for k in keys if not observed(row,k)],
            "limitation":"A call edge alone does not establish input influence."}


METRICS = {"AV":"NALP","AC":"LH","AT":"NP","PR":"NLH","UI":"NPA","VC":"HLN","VI":"HLN",
           "VA":"HLN","SC":"HLN","SI":"HLN","SA":"HLN"}


def severity(row):
    metrics = observed(row,"cvss_base") or {}
    missing = sorted(METRICS.keys()-metrics.keys())
    result = {"version":"4.0","status":"pending","score":None,"vector":None,"severity":None,
              "metrics":metrics,"missing":missing,"source":row.get("evidence",{}).get("cvss_base",{}).get("source"),
              "limitation":"Base metrics supplied by the assessor; impact requires independent review."}
    invalid = sorted(k for k in metrics if k not in METRICS or metrics[k]["value"] not in METRICS[k]
                     or not metrics[k]["basis"].strip() or len(metrics[k]["value"])!=1)
    result["invalid"] = invalid
    if missing or invalid:
        return result
    vector = "CVSS:4.0/" + "/".join(f'{k}:{metrics[k]["value"]}' for k in METRICS)
    calculator = CVSS4(vector)
    result.update(status="assessed",score=calculator.scores()[0],vector=vector,severity=calculator.severities()[0])
    return result
