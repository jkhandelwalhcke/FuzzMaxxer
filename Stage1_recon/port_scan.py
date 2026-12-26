"""
Best-effort static listening-port resolution for network targets.

Extracts explicit ports from:
1. Target CLI argv flags (`-p 80`, `--port=8080`, etc.)
2. Config files under `/etc/` or `/etc_ro/` matched by `-c`/`-f` or target name
3. NVRAM port keys (`nvram_defaults`) that are explicitly referenced in the
   target binary's own strings.

Never fabricates ports: targets without concrete evidence keep `port: None`.
"""
import os
import re

from . import elf_info, safe_path

_ARGV_PORT_RE = re.compile(r"^(?:-p|--port|--listen-port)(?:=(\d+))?$")
_ARGV_SHORT_PORT_RE = re.compile(r"^-p(\d+)$")
_CONF_PORT_PATTERNS = (
    re.compile(r"^\s*listen\s+(?:[\d.]+:|\[[^\]]+\]:)?(\d+)\b", re.IGNORECASE),
    re.compile(r"^\s*(?:listen_port|port)\s*[=:\s]\s*(\d+)\b", re.IGNORECASE),
)


def _valid_port(val):
    try:
        p = int(val)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def ports_from_argv(argv):
    """Return sorted list of `(port, detail)` from CLI flags."""
    found = {}
    args = list(argv or ())
    i = 0
    while i < len(args):
        tok = args[i]
        m_short = _ARGV_SHORT_PORT_RE.match(tok)
        if m_short:
            p = _valid_port(m_short.group(1))
            if p is not None:
                found.setdefault(p, f"argv flag {tok}")
        else:
            m = _ARGV_PORT_RE.match(tok)
            if m:
                if m.group(1):
                    p = _valid_port(m.group(1))
                    if p is not None:
                        found.setdefault(p, f"argv flag {tok}")
                elif i + 1 < len(args):
                    p = _valid_port(args[i + 1])
                    if p is not None:
                        found.setdefault(p, f"argv flag {tok} {args[i + 1]}")
                    i += 1
        i += 1
    return sorted(found.items())


def _parse_conf_ports(abs_path, rel_path, max_bytes=200_000):
    found = {}
    try:
        if os.path.getsize(abs_path) > max_bytes:
            return []
        with open(abs_path, "r", errors="ignore") as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                for pat in _CONF_PORT_PATTERNS:
                    m = pat.match(line)
                    if m:
                        p = _valid_port(m.group(1))
                        if p is not None:
                            found.setdefault(p, f"config {rel_path}")
    except OSError:
        return []
    return sorted(found.items())


def _config_matches_target(rel_path, target):
    base = os.path.basename(rel_path).lower()
    stem = base.rsplit(".", 1)[0]
    names = {os.path.basename(target["binary_path"]).lower()}
    names.update(a.lower() for a in (target.get("argv0_aliases") or ()))
    if stem in names:
        return True
    argv = target.get("argv") or ()
    return any(rel_path in arg or base == os.path.basename(arg).lower() for arg in argv)


def resolve_ports(rootfs_root, all_rel_paths, targets, nvram_defaults):
    """Return `{target_id: [(port, detail), ...]}` for network-facing targets."""
    conf_paths = sorted(
        r for r in all_rel_paths
        if (r.startswith("/etc/") or r.startswith("/etc_ro/"))
        and r.lower().endswith((".conf", ".cfg"))
    )
    nvram_port_keys = {
        k: p
        for k, v in (nvram_defaults or {}).items()
        if "port" in k.lower() and (p := _valid_port(v)) is not None
    }

    results = {}
    for t in targets:
        if not any(s in ("socket_tcp", "socket_udp", "snmp", "dhcp", "ipc") for s in t.get("surfaces") or ()):
            continue
        by_port = {}
        for p, detail in ports_from_argv(t.get("argv")):
            by_port.setdefault(p, detail)

        for rel_c in conf_paths:
            if _config_matches_target(rel_c, t):
                abs_c = safe_path.resolve_uvf_path(rootfs_root, rel_c, must_exist=True)
                if abs_c:
                    for p, detail in _parse_conf_ports(abs_c, rel_c):
                        by_port.setdefault(p, detail)

        if nvram_port_keys:
            abs_bin = safe_path.resolve_uvf_path(rootfs_root, t["binary_path"], must_exist=True)
            if abs_bin and os.path.isfile(abs_bin):
                blob = "\n".join(elf_info.printable_strings(abs_bin, min_len=4))
                for key, p in sorted(nvram_port_keys.items()):
                    if key in blob:
                        by_port.setdefault(p, f"nvram key {key}={p}")

        if by_port:
            results[t["id"]] = sorted(by_port.items())
    return results
