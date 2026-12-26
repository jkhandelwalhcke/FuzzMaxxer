"""Join AFL++ result artifacts to producer-supplied event sidecars."""
from pathlib import Path
from .contract import event, validate
from .storage import MAX_CAMPAIGN_RECORDS, MAX_RECORD, artifact_bytes, parse, records
from .team_contract import RAW
from .team_ingestion import read_json

def afl(instance: Path):
    for kind in ("crashes","hangs"):
        for path in sorted((instance/kind).glob("id:*")):
            if path.name.endswith(".json"):
                continue
            sidecar = path.with_name(path.name+".json")
            if sidecar.is_symlink() or not sidecar.is_file():
                yield {"status":"missing_sidecar","path":str(path.relative_to(instance))}
                continue
            with sidecar.open("rb") as stream:
                raw = stream.read(MAX_RECORD+1)
            if len(raw)>MAX_RECORD:
                raise ValueError("AFL++ sidecar exceeds 1 MiB")
            row = event(parse(raw))
            if row["input"]["path"]!=path.relative_to(instance).as_posix():
                raise ValueError("sidecar references a different result artifact")
            artifact_bytes(instance,row["input"])
            yield {"status":"ready","event":row}


def team_afl(instance: Path, root: Path):
    """Read producer sidecars for existing AFL++ artifacts in an explicit archive."""
    instance = instance.absolute()
    root = root.absolute()
    instance.relative_to(root)
    for kind in ("crashes", "hangs"):
        for path in sorted((instance / kind).glob("id:*")):
            if path.name.endswith(".json"):
                continue
            sidecar = path.with_name(path.name + ".json")
            ref_path = path.relative_to(root).as_posix()
            try:
                if sidecar.is_symlink() or not sidecar.is_file():
                    yield {"status": "missing_sidecar", "path": ref_path}
                    continue
                _, row = read_json(sidecar)
                validate(row, RAW)
                if row["input"]["path"] != ref_path:
                    raise ValueError("sidecar references a different input")
                artifact_bytes(root, row["input"])
            except (ValueError, OSError, RecursionError) as exc:
                yield {"status": "rejected", "path": ref_path, "reason": str(exc)}
            else:
                yield {"status": "ready", "event": row}


def custom_engine(stream: Path, root: Path):
    """Validate versioned Stage 2 observations from a producer JSON or JSONL export."""
    for index, raw in enumerate(records(stream), 1):
        if index > MAX_CAMPAIGN_RECORDS:
            raise ValueError("custom-engine observation limit exceeded")
        try:
            row = parse(raw)
            validate(row, RAW)
            artifact_bytes(root, row["input"])
        except (ValueError, OSError, RecursionError) as exc:
            yield {"status": "rejected", "record": index, "reason": str(exc)}
        else:
            yield {"status": "ready", "event": row}
