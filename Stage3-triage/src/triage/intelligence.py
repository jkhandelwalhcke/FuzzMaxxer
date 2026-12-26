"""Build snapshots out of place. Analysis opens them read-only."""
import gzip
import hashlib
import json
import re
import sqlite3
import tempfile
import zipfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from .contract import observed

DDL = """
CREATE TABLE source(name TEXT PRIMARY KEY, sha256 TEXT, version TEXT, attribution TEXT);
CREATE TABLE cwe(id TEXT PRIMARY KEY, name TEXT, description TEXT, relations TEXT, version TEXT);
CREATE TABLE catalog_entry(id TEXT PRIMARY KEY, kind TEXT, name TEXT, version TEXT);
CREATE TABLE cve(id TEXT PRIMARY KEY, description TEXT, refs TEXT);
CREATE TABLE affected(id TEXT, vendor TEXT, product TEXT, versions TEXT);
CREATE INDEX product ON affected(vendor,product);
CREATE INDEX cve_affected ON affected(id);
CREATE TABLE nvd(id TEXT PRIMARY KEY, configurations TEXT, weaknesses TEXT, refs TEXT);
CREATE TABLE snapshot(created TEXT,profile TEXT);
"""
CWE_URL = "https://cwe.mitre.org/data/downloads"
CVE_URL = "https://github.com/CVEProject/cvelistV5"
NVD_URL = "https://nvd.nist.gov/vuln/data-feeds"


def import_xml(db, stream):
    version = None
    for act,element in ET.iterparse(stream,events=("start","end")):
        tag = element.tag.split("}")[-1]
        if act=="start" and tag=="Weakness_Catalog":
            version = element.attrib["Version"]
        if act=="end" and tag in ("Weakness", "Category", "View"):
            db.execute("INSERT OR REPLACE INTO catalog_entry VALUES(?,?,?,?)",
                       ("CWE-"+element.attrib["ID"],tag,element.attrib["Name"],version))
        if act=="end" and tag=="Weakness":
            description = element.find("{*}Description")
            relations = [r.attrib for r in element.findall("./{*}Related_Weaknesses/{*}Related_Weakness")]
            db.execute("INSERT OR REPLACE INTO cwe VALUES(?,?,?,?,?)",
                       ("CWE-"+element.attrib["ID"],element.attrib["Name"]," ".join(description.itertext()),
                        json.dumps(relations),version))
            element.clear()
    return version


def import_cve(db,row):
    meta = row["cveMetadata"]
    if meta["state"]!="PUBLISHED":
        db.execute("DELETE FROM cve WHERE id=?",(meta["cveId"],))
        db.execute("DELETE FROM affected WHERE id=?",(meta["cveId"],))
        return
    cna = row["containers"]["cna"]
    cid = meta["cveId"]
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}",cid):
        raise ValueError("invalid CVE identifier")
    description = next((x["value"] for x in cna.get("descriptions",()) if x["lang"]=="en"),"")
    db.execute("INSERT OR REPLACE INTO cve VALUES(?,?,?)",(cid,description,json.dumps([])))
    db.execute("DELETE FROM affected WHERE id=?",(cid,))
    for item in cna.get("affected",[]):
        db.execute("INSERT INTO affected VALUES(?,?,?,?)",
                   (cid,item.get("vendor","").casefold(),item.get("product","").casefold(),json.dumps(item.get("versions",[]))))


def nvd_records(stream):
    """Stream the official feed envelope, buffering one vulnerability at a time."""
    buf = ""
    pattern = re.compile(r'"vulnerabilities"\s*:\s*\[')
    while not (match := pattern.search(buf)):
        part = stream.read(65536)
        if not part or len(buf)>1048576:
            raise ValueError("missing NVD array")
        buf += part
    buf = buf[match.end():]
    decoder = json.JSONDecoder()
    first = True
    while True:
        while not buf.strip():
            buf = stream.read(65536)
            if not buf:
                raise ValueError("truncated NVD feed")
        buf = buf.lstrip()
        if buf.startswith("]"):
            tail = buf[1:]+stream.read(65536)
            if tail.strip()!="}" or stream.read(1):
                raise ValueError("invalid NVD envelope tail")
            return
        if not first:
            if buf[0]!=",":
                raise ValueError("missing NVD delimiter")
            buf = buf[1:]
        while True:
            buf = buf.lstrip()
            try:
                row,end = decoder.raw_decode(buf)
                break
            except json.JSONDecodeError:
                part = stream.read(65536)
                if not part or len(buf)>32<<20:
                    raise ValueError("invalid or oversized NVD entry")
                buf += part
        yield row["cve"]
        buf = buf[end:]
        first = False


def sources(manifest):
    data = json.loads(manifest.read_bytes())
    for item in data["files"]:
        name = item["file"]
        if Path(name).name != name or name in (".",".."):
            raise ValueError("invalid snapshot filename")
        yield manifest.parent/name, item


def build(dest, files, profile, snapshot_date=None):
    dest = Path(dest)
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staging = Path(tmp)/"intel.sqlite"
        with closing(sqlite3.connect(staging)) as db, db:
            db.executescript(DDL)
            for source_file in files:
                path, metadata = source_file if isinstance(source_file,tuple) else (source_file,{})
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream,"sha256").hexdigest()
                if metadata and metadata["sha256"]!=digest:
                    raise ValueError(f"snapshot checksum mismatch for {path.name}")
                if path.suffix==".zip" and not path.name.endswith(".xml.zip"):
                    with zipfile.ZipFile(path) as z:
                        records = (n for n in z.infolist() if re.fullmatch(r".*\bCVE-\d{4}-\d{4,}\.json",n.filename))
                        count = 0
                        for item in records:
                            if item.file_size>32<<20:
                                raise ValueError("oversized CVE archive entry")
                            import_cve(db,json.loads(z.read(item)))
                            count += 1
                        if not count:
                            raise ValueError("CVE archive contains no records")
                    version,source = digest,CVE_URL
                elif path.suffix==".zip":
                    with zipfile.ZipFile(path) as z:
                        names = [n for n in z.namelist() if n.endswith(".xml")]
                        if len(names)!=1:
                            raise ValueError("expected one catalog XML")
                        with z.open(names[0]) as stream:
                            version = import_xml(db,stream)
                    source = CWE_URL
                elif path.suffix==".xml":
                    with path.open("rb") as stream:
                        version = import_xml(db,stream)
                    source = CWE_URL
                elif path.suffix==".gz":
                    with gzip.open(path,"rt",encoding="utf8") as stream:
                        for r in nvd_records(stream):
                            db.execute("INSERT OR REPLACE INTO nvd VALUES(?,?,?,?)",
                                (r["id"],json.dumps(r.get("configurations",[])),json.dumps(r.get("weaknesses",[])),json.dumps([])))
                    version,source = digest,NVD_URL
                else:
                    row = json.loads(path.read_bytes())
                    import_cve(db,row)
                    version,source = row["cveMetadata"].get("dateUpdated",digest),CVE_URL
                db.execute("INSERT OR REPLACE INTO source VALUES(?,?,?,?)",(path.name,digest,metadata.get("version",version),metadata.get("url",source)))
            db.execute("INSERT INTO snapshot VALUES(?,?)",(snapshot_date or datetime.now(timezone.utc).isoformat(),profile))
        staging.replace(dest)


def assess(db,row):
    oracle = observed(row,"oracle") if row["outcome"]["kind"]=="abnormal" else None
    candidate = {"divide_by_zero":"CWE-369","use_after_free":"CWE-416"}.get(oracle)
    cwe = {"status":"unknown","candidates":[],"basis":oracle,"missing":["catalog-backed causal oracle"],
           "limitations":["Signals and fault addresses are symptoms."],"alternatives":[]}
    known = {"status":"database_unavailable","records":[],"limitations":["Local snapshot coverage only."]}
    if db is None:
        cwe["missing"].append("local CWE catalog")
        return cwe,known
    if candidate:
        for cid,name,definition,relations,version in db.execute("SELECT * FROM cwe WHERE id=?",(candidate,)):
            cwe.update(status="candidate",missing=[],candidates=[{"id":cid,"name":name,"definition":definition,
                       "relationships":json.loads(relations),"catalog_version":version}])
    vendor,product,version = [observed(row,k) for k in ("vendor","product","version")]
    if db.execute("SELECT 1 FROM cve LIMIT 1").fetchone() is None:
        known["status"]="cve_dataset_unavailable"
        return cwe,known
    if not all((vendor,product,version)):
        known["status"]="insufficient_product_or_version"
        return cwe,known
    known["status"]="no_local_match"
    for cid,desc,refs,versions in db.execute("""SELECT id,description,refs,json_group_array(json(versions)) FROM affected JOIN cve USING(id)
                    WHERE vendor=? AND product=? GROUP BY id ORDER BY id""",(vendor.casefold(),product.casefold())):
        vs = [v for group in json.loads(versions) for v in group]
        exact = [v for v in vs if v.get("version")==version and not any(k in v for k in ("lessThan","lessThanOrEqual","changes"))]
        statuses = {v.get("status") for v in exact}
        if statuses=={"unaffected"}:
            continue
        strength = "strong_requires_verification" if statuses=={"affected"} else "weak_candidate"
        nvd = db.execute("SELECT configurations,weaknesses FROM nvd WHERE id=?",(cid,)).fetchone()
        known["records"].append({"id":cid,"status":strength,"description":desc,"references":json.loads(refs),
                                "basis":["vendor and product agree","exact affected release" if strength.startswith("strong") else "contradictory version statements" if len(statuses)>1 else "version applicability unresolved"],
                                "versions":vs,"nvd":list(map(json.loads,nvd)) if nvd else None,"source":CVE_URL})
    if known["records"]:
        known["status"]="strong_requires_verification" if any(r["status"].startswith("strong") for r in known["records"]) else "weak_candidate"
    return cwe,known
