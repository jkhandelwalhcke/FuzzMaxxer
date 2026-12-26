"""Compare supplied archive schemas with the schemas used by Stage 3."""
from pathlib import Path

from .storage import parse
from .team_contract import ARCHIVE_SCHEMAS, wire_schema


def check_contracts(root: Path):
    schemas = root / "schemas"
    expected_names = {f"{name}-1.0.json" for name in ARCHIVE_SCHEMAS}
    if {path.name for path in schemas.glob("*.json")} != expected_names:
        raise ValueError("archive schema files do not match the supported contract set")
    for name in sorted(ARCHIVE_SCHEMAS):
        path = schemas / f"{name}-1.0.json"
        if parse(path.read_bytes()) != wire_schema(name):
            raise ValueError(f"archive schema differs from runtime: {path.name}")

    return {"schemas": len(expected_names)}
