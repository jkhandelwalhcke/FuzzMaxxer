"""Component identity (vendor / product / version) for prior-art correlation.

`intelligence.assess()` matches a finding against the local CVE snapshot on
`vendor`, `product` and `version`. Stage 1 manifests do not carry those, so without
this every finding degrades to ``insufficient_product_or_version``. We derive them
from the daemon's own embedded version banner (the authoritative, offline source)
plus a small CPE-naming map, so the prior-art check ("a known, patched bug does
not score") can actually run.

Matching is best-effort: `vendor`/`product` must agree with whatever naming the
local CVE dataset uses (cvelistV5 CNA strings, casefolded). The values below
follow common NVD/cvelistV5 naming for the open-source network daemons that ship
in consumer firmware; proprietary components (e.g. a vendor's own httpd) have no
public per-version CVE mapping and are intentionally left unmapped (they surface
as ``no_local_match`` -> candidate-novel, which is the honest verdict).
"""
import re

# canonical daemon id -> (vendor, product) in the CVE dataset's naming.
CPE_MAP = {
    "minidlna": ("minidlna_project", "minidlna"),
    "miniupnpd": ("miniupnp_project", "miniupnpd"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "dnrd": ("dnrd_project", "dnrd"),
    "busybox": ("busybox", "busybox"),
    "smbd": ("samba", "samba"),
    "nas": ("samba", "samba"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "pptpd": ("poptop", "pptpd"),
    "xl2tpd": ("xelerance", "xl2tpd"),
    "igmpproxy": ("igmpproxy_project", "igmpproxy"),
    "nginx": ("nginx", "nginx"),
}

# product -> ordered list of version-banner regexes (first capture group = version).
# Anchored on the product name so unrelated embedded versions (e.g. the bundled
# SQLite "version 3.5.1" inside minidlna) are not mistaken for the component's.
_VERSION_PATTERNS = {
    "minidlna": [rb"MiniDLNA[ /]v?(\d+\.\d+(?:\.\d+)?)"],
    "miniupnpd": [rb"MiniUPnPd[ /]v?(\d+\.\d+(?:\.\d+)?)",
                  rb"miniupnpd[ /]v?(\d+\.\d+(?:\.\d+)?)"],
    "dnsmasq": [rb"[Dd]nsmasq(?:[ -]version)?[ -]v?(\d+\.\d+(?:\.\d+)?)"],
    "dnrd": [rb"dnrd[ /]v?(\d+\.\d+(?:\.\d+)?)"],
    "busybox": [rb"BusyBox v(\d+\.\d+\.\d+)"],
    "samba": [rb"Version[ :]+(\d+\.\d+\.\d+)"],
    "vsftpd": [rb"vsftpd:? version (\d+\.\d+\.\d+)"],
    "pptpd": [rb"pptpd v?(\d+\.\d+(?:\.\d+)?)"],
    "xl2tpd": [rb"xl2tpd[ -]v?(\d+\.\d+(?:\.\d+)?)"],
    "igmpproxy": [rb"igmpproxy[ ,/]v?(\d+\.\d+(?:\.\d+)?)"],
    "nginx": [rb"nginx/(\d+\.\d+\.\d+)"],
}

# Cap bytes scanned per binary; version banners live in .rodata, always early-ish,
# but firmware daemons can be a few MB, so bound the work.
_MAX_SCAN = 8 << 20


def detect_version(product, binary_bytes):
    """Extract `product`'s embedded version from its binary, or None."""
    if not product or not binary_bytes:
        return None
    blob = binary_bytes[:_MAX_SCAN]
    for pattern in _VERSION_PATTERNS.get(product, ()):
        m = re.search(pattern, blob)
        if m:
            return m.group(1).decode("ascii", "ignore")
    return None


def identify(canonical_name, binary_bytes=None):
    """Return (vendor, product, version) for a canonical daemon name.

    vendor/product come from CPE_MAP; version is extracted from the binary when
    bytes are supplied. Any field may be None when unknown (unmapped component or
    no banner found), which correlation handles as insufficient information.
    """
    vendor, product = CPE_MAP.get(canonical_name, (None, None))
    version = detect_version(product, binary_bytes) if (product and binary_bytes) else None
    return vendor, product, version
