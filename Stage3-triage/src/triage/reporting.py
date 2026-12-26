from .contract import (S,N,ID,HASH,FLAG,obj,array,enum,nullable,target,env,artifact,EVENT,evidence,channels,metric)

def record(**fields):
    return obj(fields,fields)


bag = {"type":"object"}
attempt = record(state=S,provider_note=S,observation=nullable(EVENT))
reproduction = record(status=enum("stable","intermittent","inconclusive","unreproduced"),budget=N,matches=N,comparable=N,
                      rate=nullable({"type":"number"}),attempts=array(attempt))
group = record(id=ID,status=S,members=array(ID),links={"type":"object","additionalProperties":{
    "type":"object","additionalProperties":array(S)}})
normal = record(observed_pc=nullable(N),module_file_location=nullable(S),stack=array(nullable(S)),notes=array(S))
classification = record(category=S,support=array(S),confidence=S,assumptions=array(S),alternatives=array(S))
cwe = record(status=S,candidates=array(record(id=S,name=S,definition=S,relationships=array(bag),catalog_version=S)),
             basis=nullable(S),missing=array(S),limitations=array(S),alternatives=array(S))
cve = record(status=S,records=array(record(id=S,status=S,description={"type":"string"},references=array(bag),basis=array(S),
             versions=array(bag),nvd=nullable(array({})),source=S)),limitations=array(S))
severity = record(version=S,status=S,score=nullable({"type":"number"}),vector=nullable(S),severity=nullable(S),
                  metrics={"type":"object","additionalProperties":metric},missing=array(S),invalid=array(S),source=nullable(S),limitation=S)
trial = record(sha256=HASH,size=N,state=S,observation=nullable(EVENT))
REVIEW = obj({
    "event_id":ID,"input_sha256":HASH,"reviewer":S,"diagnostic_basis":S,
    "security_status":enum("unverified","potential_vulnerability","confirmed_vulnerability"),
    "security_basis":nullable(S),
    "cve_correlation":record(id={**S,"pattern":r"^CVE-\d{4}-\d{4,}$"},independent_basis=S),
}, ("event_id","input_sha256","reviewer","diagnostic_basis","security_status","security_basis"))
FINDING = record(schema_version=enum("1.0"),id=ID,event_id=ID,execution_id=ID,campaign=ID,origin=S,target=target,
                 status=enum("infrastructure","inconclusive","abnormal_observation","reproduced_defect","confirmed_finding"),
                 review=nullable(REVIEW),security_status=enum("unverified","potential_vulnerability","confirmed_vulnerability"), disclosure=enum("private"),group=nullable(group),
                 raw_sha256=HASH,environment=env,original=artifact,reduced=nullable(artifact),
                 reduction=nullable(record(budget=N,complete=FLAG,trials=array(trial),verification=reproduction)),
                 reproduction=reproduction,normalization=normal,classification=classification,cwe=cwe,known_cves=cve,
                 reachability=record(status=S,evidence=obj({k:evidence(s) for k,s in channels.items()}),missing=array(S),limitation=S),
                 cvss=severity,diagnostics=EVENT["properties"]["evidence"],diagnostic_request=nullable(
                    record(reason=S,state=S,accepted=FLAG,observation=nullable(EVENT))),limitations=array(S),questions=array(S))


def markdown(report):
    import json
    from html import escape
    return (f"# {report['id']}\n\n{report['origin'].title()} observation · {report['status']} · private\n\n"
            f"Component **{escape(report['target']['component']).replace(chr(10), ' ')}**. Fault category **{report['classification']['category']}**. "
            f"Observed replay matches {report['reproduction']['matches']} / {report['reproduction']['comparable']} comparable attempts.\n\n"
            f"Reachability **{report['reachability']['status']}**. CVSS **{report['cvss']['status']}**.\n\n"
            "## Evidence record\n\n" + "~~~json\n" + json.dumps(report,indent=2).replace('~',r'\u007e') + "\n~~~\n")
