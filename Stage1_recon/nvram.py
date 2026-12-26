"""
Best-effort NVRAM default extraction. Looks for a handful of common
filenames/patterns in the rootfs and parses any key=value lines found.
Returns {} if nothing recognizable is present -- per the contracts repo's
"sufficient, not necessary" rule, Stage 2 should treat an empty/missing
nvram_defaults.json as "no known defaults", not an error.
"""
import os
import re

from . import safe_path

_CANDIDATE_NAME_PATTERNS = (
    re.compile(r"nvram.*default", re.IGNORECASE),
    re.compile(r"default.*nvram", re.IGNORECASE),
    re.compile(r"^rc\.conf$", re.IGNORECASE),
    re.compile(r"^default[._-]?cfg$", re.IGNORECASE),
    re.compile(r"^default[._-]?config$", re.IGNORECASE),
)

_KV_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*=\s*(.*?)\s*$")


def find_nvram_defaults(rootfs_root, relative_paths):
    defaults = {}
    for rel in sorted(relative_paths):
        name = os.path.basename(rel)
        if any(p.search(name) for p in _CANDIDATE_NAME_PATTERNS):
            abs_path = safe_path.resolve_uvf_path(rootfs_root, rel, must_exist=True)
            if not abs_path:
                continue
            try:
                with open(abs_path, "r", errors="ignore") as f:
                    for line in f:
                        m = _KV_LINE.match(line)
                        if m:
                            key, val = m.group(1), m.group(2).strip('"\'')
                            defaults[key] = val
            except Exception:
                continue
    return defaults
