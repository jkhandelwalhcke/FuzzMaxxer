import csv
import json
import sqlite3
import tempfile
from collections import Counter
from contextlib import ExitStack,closing
from pathlib import Path

from .assessment import classify,normalize,reachability,severity
from .contract import array,dump,validate
from .grouping import groups
from .intelligence import assess
from .providers import Request,UnsupportedProvider
from .reporting import FINDING,REVIEW,markdown
from .storage import ingest,parse,preserve,preserve_logs,sha
from .verification import compare,verify


def run(path, artifacts, out, provider=None, db_path=None, adaptive=True, review_path=None):
    """Publish a completed campaign in one directory rename."""
    out = Path(out)
    if out.exists():
        raise ValueError("output already exists; choose a new directory")
    out.parent.mkdir(parents=True,exist_ok=True)
    provider = provider or UnsupportedProvider()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp, ExitStack() as stack:
        work = Path(tmp)/"campaign"
        work.mkdir(mode=0o700)
        rows, receipts = ingest(Path(path),Path(artifacts),work)
        reviews = {}
        if review_path:
            review_bytes = Path(review_path).read_bytes()
            supplied = parse(review_bytes)
            validate(supplied,array(REVIEW))
            for review in supplied:
                key = review["event_id"]
                if key in reviews:
                    raise ValueError(f"duplicate review for {key}")
                if review["security_status"]!="unverified" and not (review["security_basis"] or "").strip():
                    raise ValueError(f"security assessment basis required for {key}")
                reviews[key] = review
            dump(work/"review-receipt.json",{"raw_sha256":preserve(work/"blobs",review_bytes)})
        db = None
        snapshot = None
        if db_path and Path(db_path).is_file():
            db = stack.enter_context(closing(sqlite3.connect(Path(db_path).resolve().as_uri()+"?mode=ro",uri=True)))
            dated = db.execute("SELECT created,profile FROM snapshot").fetchone()
            snapshot = {"date":dated[0],"profile":dated[1],"sources":[
                {"name":n,"sha256":h,"version":v,"attribution":a}
                for n,h,v,a in db.execute("SELECT * FROM source ORDER BY name")
            ]}
        reps, extra, selected = {}, {}, []
        for row in rows:
            eid = row["event_id"]
            if row["outcome"]["kind"]=="normal":
                continue
            data = (work/"blobs"/row["input"]["sha256"]).read_bytes()
            target_observation = row["outcome"]["kind"]=="abnormal"
            rep = verify(row,data,provider,3 if target_observation else 0)
            reps[eid] = rep
            extra[eid] = None
            if adaptive and target_observation and rep["status"]=="stable" and not normalize(row)["module_file_location"]:
                reply = provider.observe(Request(row,data,0,True))
                state = compare(row,reply.event,data)
                used = {a["observation"]["execution_id"] for a in rep["attempts"] if a["observation"]}
                if reply.event and reply.event["execution_id"] in (used | {row["execution_id"]}):
                    state = "reused_execution"
                accepted = state=="match"
                extra[eid] = {"reason":reply.reason,"state":state,"accepted":accepted,"observation":reply.event}
                if accepted:
                    update = {k:v for k,v in reply.event.get("evidence",{}).items() if k in ("pc","mappings","stack","unwinding","coverage")}
                    if "pc" in update and "mappings" in update and not any(
                        v["quality"]=="conflicting" for v in row.get("evidence",{}).values()):
                        retained = {k:v for k,v in row.get("evidence",{}).items() if k not in ("pc","mappings","stack","unwinding","coverage")}
                        row = {**row,"evidence":{**retained,**update}}
            for observation in [a["observation"] for a in rep["attempts"]] + (
                [extra[eid]["observation"]] if extra[eid] else []
            ):
                if observation:
                    preserve_logs(observation,Path(artifacts),work/"blobs")
            selected.append(row)
        membership = {}
        for g in groups(selected,reps):
            gid = "G-"+sha(json.dumps([rows[0]["campaign"],g["members"]]).encode())[:24]
            for eid in g["members"]:
                membership[eid] = {**g,"id":gid}
        packets = []
        reports = work/"reports"
        reports.mkdir()
        raw = {r["event_id"]:r["raw_sha256"] for r in receipts if r["status"]=="accepted"}
        for row in selected:
            eid = row["event_id"]
            rep = reps[eid]
            fid = "F-"+sha(json.dumps([row["campaign"],eid]).encode())[:24]
            cwe,known = assess(db,row)
            kind = row["outcome"]["kind"]
            status = {"infra":"infrastructure","unknown":"inconclusive"}.get(kind,"abnormal_observation")
            if rep["status"] in ("stable","intermittent"):
                status = "reproduced_defect"
            review = reviews.pop(eid,None)
            if review:
                if row["origin"]!="recorded" or rep["status"]!="stable" or review["input_sha256"]!=row["input"]["sha256"]:
                    raise ValueError(f"review requires matching stable recorded evidence for {eid}")
                status = "confirmed_finding"
                correlation = review.get("cve_correlation")
                if correlation:
                    matching = next((item for item in known["records"] if item["id"]==correlation["id"]),None)
                    if matching is None or not correlation["independent_basis"].strip():
                        raise ValueError(f"CVE review requires a local candidate and independent basis for {eid}")
                    matching["status"] = known["status"] = "review_confirmed_correlation"
                    matching["basis"].append(correlation["independent_basis"])
            security = review["security_status"] if review else "unverified"
            report = {k:row[k] for k in ("schema_version","event_id","execution_id","campaign","target","environment","origin")}
            report.update(id=fid,status=status,review=review,security_status=security,disclosure="private",group=membership.get(eid),
                          raw_sha256=raw[eid],original={**row["input"],"path":"blobs/"+row["input"]["sha256"]},
                          reduced=None,reduction=None,reproduction=rep,classification=classify(row),
                          normalization=normalize(row),diagnostics=row.get("evidence",{}),diagnostic_request=extra[eid],
                          cwe=cwe,known_cves=known,reachability=reachability(row),cvss=severity(row) if kind=="abnormal" else severity({}),
                          limitations=["Candidate grouping requires causal review.","Replay evidence is limited to the identified provider."],
                          questions=["What causal and security impact evidence has an independent reviewer verified?"])
            validate(report,FINDING)
            dump(reports/(fid+".json"),report)
            (reports/(fid+".md")).write_text(markdown(report))
            packets.append(report)
        if reviews:
            raise ValueError(f"review references absent or normal events: {sorted(reviews)}")
        if snapshot:
            dump(work/"intelligence.json",snapshot)
        summary = {"events":len(rows),"ingestion":dict(Counter(r["status"] for r in receipts)),
                   "review_packets":len(packets),"confirmed_findings":sum(p["status"]=="confirmed_finding" for p in packets),"status_counts":dict(Counter(p["status"] for p in packets)),
                   "diagnostic_requests":sum(v is not None for v in extra.values()),"intelligence_snapshot":({k:snapshot[k] for k in ("date","profile")} if snapshot else None)}
        dump(work/"summary.json",summary)
        with (work/"metrics.csv").open("w",newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["status","events"])
            writer.writerows(sorted(summary["status_counts"].items()))
        dump(work/"reproduction.json",[{"report":p["id"],"environment":p["environment"],"original":p["original"],
              "reduced":p["reduced"],"provider":type(provider).__name__,"evidence":"reports/"+p["id"]+".json"} for p in packets])
        work.rename(out)
        return summary
