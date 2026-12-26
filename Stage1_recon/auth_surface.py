"""Pre-auth network-surface classification for reachability.

Stage 3's reachability assessment carries `unauthenticated` / `auth_evidence`
from each network-ingress node straight into the pre-auth argument (CVSS PR:N,
`unauthenticated_network_entry`, the disclosure). Stage 1 is the only stage that
can observe the evidence, so the decision is made here -- conservatively, with
a recorded basis, never a bare assertion (constraint C6: a claim is asserted
only when it can be supported).

Two evidence tiers, from strongest to weakest:

  A. Protocol-inherent. Some services expose their parser to the network with
     no credential exchange *by protocol design* (UPnP/SSDP, DLNA SOAP, DNS,
     DHCP, TFTP). These are unauthenticated regardless of configuration, so the
     verdict is `True` with a protocol-level basis.

  B. Binary auth-gate strings. The *presence* of an authentication primitive
     (`WWW-Authenticate` / `401` / `Authorization` / a login check) in the
     binary is evidence the daemon gates access -- the pre-auth status of the
     specific crashing handler then cannot be settled without path analysis, so
     it is reported as unresolved (`None`) with that context, never claimed.

Absence of such markers is deliberately NOT treated as evidence of a pre-auth
surface: a daemon may authenticate via a linked library or a non-HTTP scheme,
and HTTP strings also appear in HTTP *clients* and in shared libraries that are
not network entry points. Inferring "unauthenticated" from their absence
over-claims, so only Tier A ever asserts `True`.

Returning `None` for `unauthenticated` makes Stage 3 emit no pre-auth claim, which
is the honest outcome when the evidence does not support one.
"""

# --- Tier A: canonical daemon name -> protocol-level unauth basis ------------
_PROTOCOL_UNAUTH = {
    "miniupnpd": ("UPnP/SSDP control (UDP 1900 + SOAP) is reachable with no credential "
                  "exchange; UPnP defines no authentication on the control-point -> device path"),
    "minidlna":  ("DLNA/UPnP ContentDirectory SOAP actions (Browse/Search) are served "
                  "without authentication per the DLNA/UPnP design"),
    "dnsmasq":   "DNS query parsing (UDP 53) has no authentication in the protocol",
    "dhcps":     "DNS/DHCP request parsing has no authentication in the protocol",
    "udhcpd":    "DHCP message parsing (UDP 67/68) has no authentication in the protocol",
    "dhcpd":     "DHCP message parsing (UDP 67/68) has no authentication in the protocol",
    "dhcpcd":    "DHCP reply parsing has no authentication in the protocol",
    "tftpd":     "TFTP (UDP 69) has no authentication in the protocol",
}

# --- Tier B: strong authentication-gate markers in daemon binary strings -----
_AUTH_MARKERS = (
    b"WWW-Authenticate", b"401 Unauthorized", b"Authorization:",
    b"Proxy-Authenticate", b"check_login", b"auth_check", b"authcheck",
    b"http_passwd", b"httpd_auth", b"login_check", b"nvram_get_passwd",
)

_MAX_SCAN = 8 << 20


def classify_preauth(canonical_name, surfaces=(), binary_bytes=b""):
    """Classify a daemon's network entry point.

    Returns ``(unauthenticated, auth_evidence)`` where ``unauthenticated`` is
    ``True`` (evidence supports a pre-auth surface) or ``None`` (unresolved;
    Stage 3 makes no claim). ``auth_evidence`` is a human-readable basis string,
    or ``None`` when there is nothing to say.
    """
    # Tier A -- protocol-inherent; the only basis strong enough to assert True.
    proto_basis = _PROTOCOL_UNAUTH.get(canonical_name)
    if proto_basis:
        return True, f"protocol-inherent: {proto_basis}"

    # Tier B -- presence of auth-gate strings only (never infer from absence).
    if binary_bytes:
        window = binary_bytes[:_MAX_SCAN]
        found = sorted({m.decode("ascii", "replace") for m in _AUTH_MARKERS if m in window})
        if found:
            return None, (
                "authentication primitives present in binary (" + ", ".join(found) + "); "
                "pre-auth status of the specific crashing handler is unresolved without path analysis"
            )
    # No protocol rule and no marker evidence -> make no claim.
    return None, None
