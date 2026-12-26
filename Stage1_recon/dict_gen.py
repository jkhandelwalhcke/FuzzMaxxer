"""
Populates each target's AFL++-style dict.txt from strings already sitting
in the binary -- no new analysis beyond what surface_scan.py already does
(dynamic symbols + printable_strings), just smarter filtering of that same
data into a short, focused list of likely-protocol tokens.

Rule design was validated by hand against real router web-server binaries
before writing this -- see the Stage-1 README for the false-positive/
false-negative patterns that shaped these specific filters. Per-category
caps and gating by the target's own `surfaces` keep this from dumping
thousands of irrelevant strings into one target's dictionary.

Treat every category here as a soft hint, same philosophy as the rest of
Stage 1: missing/empty is a valid, safe result; a category that finds
nothing for a given target (e.g. no SNMP binary in the firmware) is not
an error.
"""
import re

from . import elf_info
from .text_match import word_match

_HTTP_TOKENS = (
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ",
    "SUBSCRIBE", "UNSUBSCRIBE", "NOTIFY", "M-SEARCH",
    "HTTP/1.0", "HTTP/1.1",
    "Content-Type", "Content-type", "Content-Length", "Content-length",
    "multipart/form-data", "content-disposition: form-data", "application/x-www-form-urlencoded",
    "Host:", "Cookie", "Authorization", "User-Agent", "Connection",
    "Cache-Control", "Last-Modified", "Location:", "Server:", "Set-Cookie",
    "WWW-Authenticate", "Date:", "Range:", "Transfer-Encoding",
    "SOAPAction", "Callback", "Timeout",
)
_UPNP_TOKENS = (
    "M-SEARCH", "ssdp:discover", "ssdp:all", "upnp:rootdevice",
    "SOAPAction", "SUBSCRIBE", "UNSUBSCRIBE", "Callback",
)
_UPNP_SOAP_TOKENS = (
    "AddPortMapping", "DeletePortMapping", "GetSpecificPortMappingEntry",
    "GetGenericPortMappingEntry", "GetExternalIPAddress", "GetStatusInfo",
    "GetConnectionTypeInfo", "SetConnectionType", "GetNATRSIPStatus",
    "RequestConnection", "GetCommonLinkProperties",
    "SetDefaultConnectionService", "GetDefaultConnectionService",
    "GetTotalBytesSent", "GetTotalBytesReceived",
    "GetTotalPacketsSent", "GetTotalPacketsReceived",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1",
    "urn:schemas-upnp-org:service:Layer3Forwarding:1",
    "upnp:event", "Second-", "Infinite",
    "HEAD ", "Browse", "Search", "BrowseDirectChildren", "BrowseMetadata",
    "GetSearchCapabilities", "GetSortCapabilities", "GetSystemUpdateID",
    "GetProtocolInfo", "GetCurrentConnectionIDs", "GetCurrentConnectionInfo",
    "IsAuthorized", "RegisterDevice", "IsValidated",
    "X_SetBookmark", "X_GetFeatureList",
    "urn:schemas-upnp-org:service:ContentDirectory:1",
    "urn:schemas-upnp-org:service:ConnectionManager:1",
    "urn:microsoft.com:service:X_MS_MediaReceiverRegistrar:1",
    "transferMode.dlna.org", "getcontentFeatures.dlna.org",
    "TimeSeekRange.dlna.org", "PlaySpeed.dlna.org", "realTimeInfo.dlna.org",
)
_UPNP_XML_FIELDS = (
    "NewExternalPort", "NewInternalPort", "NewInternalClient",
    "NewProtocol", "NewPortMappingDescription", "NewPortMappingIndex",
    "NewRemoteHost", "NewLeaseDuration", "NewDefaultConnectionService",
    "NewConnectionType",
    "ObjectID", "ContainerID", "BrowseFlag", "SearchCriteria", "Filter",
    "StartingIndex", "RequestedCount", "SortCriteria", "ConnectionID",
    "DeviceID", "RegistrationReqMsg", "PosSecond",
)

_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.:?=&%-]{2,100}$")
_OS_PATH_PREFIX_RE = re.compile(r"^/(etc|dev|proc|sys|tmp|var|bin|sbin|lib(64)?|usr|home)(/|$)")
_GOAHEAD_FORM_RE = re.compile(r"^(?:form|from)[A-Z][A-Za-z0-9_]{3,60}$")
_DYNAMIC_PREFIXES = ("/goform/", "/cgi-bin/", "/api/", "/action/", "/login/", "/logout/")
_STATIC_EXTS = (
    ".ico", ".crt", ".pem", ".cfg", ".jpg", ".jpeg", ".png",
    ".gif", ".svg", ".css", ".js", ".woff", ".woff2",
)

_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,30}$")


def _is_repeated_char_filler(s):
    return len(set(s)) == 1


_NVRAM_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*$|^[a-z][a-z0-9]*_[a-z0-9_]+$")
_NVRAM_KEY_EXCLUDE_SUFFIXES = (".c", ".h", ".so")
_NVRAM_KEY_STOPLIST_PREFIXES = ("zlib_",)
_NVRAM_KEY_STOPLIST_EXACT = {"malloc_trim", "vos_strcpy"}

_OID_RE = re.compile(r"^[0-9]+(\.[0-9]+){4,}$")
_SNMP_DEFAULTS = ("public", "private")

_JSON_KEY_RE = re.compile(r'"([a-zA-Z_][a-zA-Z0-9_]{1,40})"\s*:')

_IPC_SOCK_RE = re.compile(r"(/(?:var/run|run|tmp)/[A-Za-z0-9_.-]+\.sock)")
_XML_TAG_RE = re.compile(r"<([A-Za-z_][A-Za-z0-9_:-]{1,40})[\s>/]")

_CATEGORY_CAP = {
    "http": 30,
    "path": 100,
    "envkey": 100,
    "nvram": 300,
    "snmp": 50,
    "json": 100,
    "ipc": 50,
    "xml": 50,
}
_TOTAL_CAP = 600
_PRIORITY_CATEGORIES = ("surface_kw", "http", "path", "ipc", "xml", "snmp")
_SECONDARY_CATEGORIES = ("envkey", "json", "nvram")


def _prioritize_paths(values, cap):
    """Order discovered URL paths so dynamic routes (/goform/*, /cgi-bin/*, etc.)
    aren't starved by early-alphabetical or static-asset paths."""
    unique = sorted(values)
    no_slash = {p.rstrip("/") for p in unique}

    def rank(p):
        norm = p.rstrip("/")
        is_stub = norm != "" and any(o.startswith(norm + "/") for o in unique)
        dyn_tier = next(
            (i for i, pre in enumerate(_DYNAMIC_PREFIXES) if p.startswith(pre)),
            len(_DYNAMIC_PREFIXES),
        )
        low = p.split("?", 1)[0].lower()
        is_static = low.endswith(_STATIC_EXTS)
        return (is_stub, dyn_tier, is_static, p)

    tiers = {}
    for p in sorted(unique, key=rank):
        r = rank(p)
        tier_key = (r[0], 0 if r[1] < len(_DYNAMIC_PREFIXES) else 1, r[2])
        seg = p.lstrip("/").split("/", 1)[0]
        tiers.setdefault(tier_key, {}).setdefault(seg, []).append(p)

    ordered = []
    for tier_key in sorted(tiers):
        buckets = tiers[tier_key]
        bucket_keys = sorted(buckets, key=lambda k: rank(buckets[k][0]))
        while len(ordered) < cap:
            progressed = False
            for k in bucket_keys:
                if buckets[k]:
                    ordered.append(buckets[k].pop(0))
                    progressed = True
                    if len(ordered) >= cap:
                        break
            if not progressed:
                break
    del no_slash
    return ordered


def _nvram_key_allowed(tok):
    if ".so." in tok or any(tok.endswith(suf) for suf in _NVRAM_KEY_EXCLUDE_SUFFIXES):
        return False
    if tok in _NVRAM_KEY_STOPLIST_EXACT:
        return False
    if any(tok.startswith(p) for p in _NVRAM_KEY_STOPLIST_PREFIXES):
        return False
    return True


def generate_dict_entries(path, surfaces):
    """Returns a deterministic, deduped list of (name, value) pairs ready
    to write as an AFL++ dictionary. Every category is gated by whether
    the relevant surface was already detected for this target."""
    symbols = elf_info.dynamic_symbol_names(path)
    strings = elf_info.printable_strings(path)
    symbol_blob = " ".join(symbols)
    string_blob = " ".join(strings)

    entries = {}

    def add(category, value):
        entries.setdefault(category, set()).add(value)

    from .surface_scan import _SURFACE_KEYWORDS

    for surface in surfaces:
        for kw in _SURFACE_KEYWORDS.get(surface, ()):
            if word_match(kw, symbol_blob) or word_match(kw, string_blob) or kw in symbols:
                add("surface_kw", kw)

    http_relevant = "cgi" in surfaces or "socket_tcp" in surfaces
    if http_relevant:
        for tok in _HTTP_TOKENS:
            if word_match(tok, string_blob):
                add("http", tok)

        for s in strings:
            if _PATH_RE.match(s) and not _OS_PATH_PREFIX_RE.match(s) and not s.startswith("//"):
                add("path", s)
            elif (
                2 <= len(s) <= 80
                and "/" not in s[:1]
                and " " not in s
                and (s.endswith((".html", ".htm", ".asp")) or s.startswith("cloud_web/"))
                and re.fullmatch(r"[A-Za-z0-9_./-]{4,80}", s)
            ):
                add("path", f"/{s}")

        has_goform_route = "route uri=/goform" in string_blob
        if has_goform_route:
            add("path", "/goform/action")

        if "cgi" in surfaces and (
            has_goform_route
            or any(p == "/goform" or p.startswith("/goform/") for p in entries.get("path", ()))
        ):
            for s in strings:
                if _GOAHEAD_FORM_RE.match(s):
                    add("path", f"/goform/{s}")
                    rest = s[4:]
                    if rest and rest[0].isupper() and word_match(rest, string_blob):
                        add("path", f"/goform/{rest}")

    if http_relevant or "socket_udp" in surfaces:
        for tok in _UPNP_TOKENS:
            if word_match(tok, string_blob):
                add("http", tok)
        if any(word_match(tok, string_blob) for tok in _UPNP_TOKENS):
            for tok in _UPNP_SOAP_TOKENS:
                if word_match(tok, string_blob):
                    add("http", tok)
            for field in _UPNP_XML_FIELDS:
                if word_match(field, string_blob):
                    add("xml", f"<{field}>")

    if http_relevant or "parser_json" in surfaces:
        for s in strings:
            for m in _JSON_KEY_RE.finditer(s):
                add("json", m.group(1))

    if "ipc" in surfaces:
        for s in strings:
            for m in _IPC_SOCK_RE.finditer(s):
                add("ipc", m.group(1))

    if "parser_xml" in surfaces:
        for s in strings:
            for m in _XML_TAG_RE.finditer(s):
                add("xml", f"<{m.group(1)}>")

    if "cgi" in surfaces:
        for s in strings:
            if _ENV_KEY_RE.match(s) and not _is_repeated_char_filler(s):
                add("envkey", s)

    if "nvram" in surfaces:
        for s in strings:
            if _NVRAM_KEY_RE.match(s) and _nvram_key_allowed(s):
                add("nvram", s)

    if "snmp" in surfaces:
        for s in strings:
            if _OID_RE.match(s):
                add("snmp", s)
        for s in _SNMP_DEFAULTS:
            if s in strings:
                add("snmp", s)

    ordered_cats = (
        list(_PRIORITY_CATEGORIES)
        + list(_SECONDARY_CATEGORIES)
        + sorted(c for c in entries if c not in _PRIORITY_CATEGORIES and c not in _SECONDARY_CATEGORIES)
    )
    result = []
    for category in ordered_cats:
        values = entries.get(category)
        if not values:
            continue
        remaining = _TOTAL_CAP - len(result)
        if remaining <= 0:
            break
        cap = min(_CATEGORY_CAP.get(category, 50), remaining)
        if category == "path":
            capped = _prioritize_paths(values, cap)
        else:
            capped = sorted(values)[:cap]
        for i, value in enumerate(capped):
            result.append((f"{category}_{i}", value))

    result.sort()
    return result


def _escape_dict_value(value):
    out = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}")
    return "".join(out)


def write_dict_file(path, entries):
    with open(path, "w") as f:
        for name, value in entries:
            f.write(f'{name}="{_escape_dict_value(value)}"\n')
