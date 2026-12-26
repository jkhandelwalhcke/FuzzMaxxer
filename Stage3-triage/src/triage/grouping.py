"""Deterministic complete-link partition. Ties resolve by sorted event identity."""
from .assessment import normalize
from .contract import observed


def features(row):
    normal = normalize(row)
    stack = tuple(normal["stack"])
    return {"input":row["input"]["sha256"],"location":normal["module_file_location"],
            "stack":stack if all(stack) and observed(row,"unwinding") in (None,"reliable") else (),"coverage":set(observed(row,"coverage") or ()),
            "site":observed(row,"site"),"oracle":observed(row,"oracle")}


def agreement(a,b,method):
    if method in ("input","location","stack"):
        return [method] if a[method] and a[method]==b[method] else []
    union = a["coverage"]|b["coverage"]
    similar = bool(union) and len(a["coverage"]&b["coverage"])/len(union)>=0.75
    if method=="similarity":
        return ["coverage Jaccard >= 0.75"] if similar else []
    for k in ("site","oracle"):
        if a[k] and b[k] and a[k]!=b[k]:
            return []
    matches = [k for k in ("location","site","oracle") if a[k] and a[k]==b[k]]
    if similar:
        matches.append("coverage")
    return matches if len(matches)>=2 and ("location" in matches or "site" in matches) else []


def groups(rows, reproduction, method="evidence"):
    result, features_by_id = [], {}
    for row in sorted(rows,key=lambda r:r["event_id"]):
        eid = row["event_id"]
        if row["outcome"]["kind"]!="abnormal":
            continue
        f = features_by_id[eid] = features(row)
        scope = (row["campaign"],row["origin"],row["target"],row["environment"])
        eligible = bool(row["target"]["binary"])
        if method=="evidence":
            eligible &= reproduction[eid]["status"]=="stable" and not any(
                v["quality"]=="conflicting" for v in row.get("evidence",{}).values())
        for group in result:
            if not eligible or group["scope"]!=scope or not group["eligible"]:
                continue
            reasons = {member:agreement(f,features_by_id[member],method) for member in group["members"]}
            if all(reasons.values()):
                group["members"].append(eid)
                group["links"][eid] = reasons
                break
        else:
            result.append({"scope":scope,"eligible":eligible,"members":[eid],"links":{}})
    return [{"members":g["members"],"status":"candidate" if len(g["members"])>1 else "unresolved",
             "links":g["links"]} for g in result]
