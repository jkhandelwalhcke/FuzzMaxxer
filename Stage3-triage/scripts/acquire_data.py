"""Explicit setup-time acquisition from the fixed official sources."""
import argparse
import gzip
import hashlib
import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

CWE = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/"
CVE = "https://codeload.github.com/CVEProject/cvelistV5/zip/"
LIMIT = 2 << 30


def fetch(url, target, expected=None, decompressed_sha=None):
    check = hashlib.sha256()
    count = 0
    with urlopen(url,timeout=30) as response, target.open("xb") as output:
        while block := response.read(1<<20):
            count += len(block)
            if count>LIMIT:
                raise ValueError(f"download exceeds limit: {url}")
            check.update(block)
            output.write(block)
    digest = check.hexdigest()
    if expected and digest!=expected.lower():
        raise ValueError("compressed SHA-256 mismatch")
    if decompressed_sha:
        with gzip.open(target,"rb") as stream:
            if hashlib.file_digest(stream,"sha256").hexdigest()!=decompressed_sha.lower():
                raise ValueError("NVD decompressed SHA-256 mismatch")
    return {"file":target.name,"url":url,"size":count,"sha256":digest,
            "upstream_sha256":expected,"upstream_uncompressed_sha256":decompressed_sha}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--cve-commit",help="40-hex CVE List V5 Git commit")
    parser.add_argument("--cwe-sha256",help="expected compressed SHA-256, if provisioned")
    parser.add_argument("--nvd-year",type=int,action="append",default=[])
    parser.add_argument("--full",action="store_true",help="fetch all calendar-year NVD feeds and pinned CVE list")
    parser.add_argument("--profile",choices=("core", "full"), default="core",
                        help="core downloads the complete CWE catalog, full adds CVE and NVD")
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    full = args.full or args.profile == "full"
    if full and not args.cve_commit:
        parser.error("--full requires --cve-commit")
    if args.cve_commit and not re.fullmatch("[0-9a-f]{40}",args.cve_commit):
        parser.error("provide a full lowercase Git commit")
    if args.cwe_sha256 and not re.fullmatch("[0-9a-fA-F]{64}",args.cwe_sha256):
        parser.error("invalid CWE checksum")
    years = sorted(set(args.nvd_year)|set(range(2002,now.year+1) if full else ()))
    if any(y<2002 or y>now.year for y in years):
        parser.error("NVD year out of range")
    out = args.output
    if out.exists():
        parser.error("snapshot directory already exists")
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        staging = Path(temp)/"snapshot"
        staging.mkdir()
        files = [fetch(CWE,staging/"cwe.xml.zip",args.cwe_sha256)]
        if args.cve_commit:
            item = fetch(CVE+args.cve_commit,staging/"cvelist.zip")
            files.append({**item,"version":args.cve_commit})
        for year in years:
            name = f"nvdcve-2.0-{year}"
            with urlopen(NVD+name+".meta",timeout=30) as response:
                meta = dict(line.split(":",1) for line in response.read(16384).decode().splitlines() if ":" in line)
            digest = meta["sha256"].strip()
            if not re.fullmatch("[0-9a-fA-F]{64}",digest):
                raise ValueError("invalid NVD META checksum")
            item = fetch(NVD+name+".json.gz",staging/(name+".json.gz"),decompressed_sha=digest)
            files.append({**item,"version":meta["lastModifiedDate"]})
        profile = "full" if full else "custom" if years or args.cve_commit else "core"
        (staging/"manifest.json").write_text(json.dumps({"snapshot_date":now.isoformat(),"profile":profile,"files":files},indent=2)+"\n")
        staging.rename(out)


if __name__=="__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, URLError) as exc:
        raise SystemExit(f"acquisition failed: {exc}") from None
