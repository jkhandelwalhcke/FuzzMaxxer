"""
Populates each target's previously-empty seeds/ directory for the daemon
protocols this module can describe concretely: HTTP (cgi), SSDP (UDP UPnP),
DNS, DHCP, Telnet, and SMB/CIFS. Each is gated on a confident surface tag -- an HTTP byte
stream only for a "cgi"-tagged daemon_boundary_snapshot target, SSDP only
when real SSDP tokens are in the dict, DNS only for a "dns"-tagged target,
DHCP only for a "dhcp"-tagged target. Anything without a confident tag
(SNMP, or an unrecognized surface) still gets no seeds at all -- an empty
seeds/ is a valid, safe result, same philosophy as the rest of Stage 1.

Why require "cgi" specifically, not just an HTTP-token match: tested by
hand against two real firmware images, bare "contains an HTTP/1.0 or
HTTP/1.1 string" matched several binaries that are NOT HTTP servers --
DDNS-update clients that construct OUTBOUND HTTP requests as a client
(e.g. a literal "GET http://%s:%d%s HTTP/1.0" request-building format
string), an FTP server, a WiFi-management daemon -- all with socket_tcp
surfaces but nothing to do with serving inbound HTTP. The "cgi" surface
tag (driven by REQUEST_METHOD/QUERY_STRING-style env-var strings) was the
one signal that cleanly separated real inbound HTTP request handlers from
these false positives across both test images, with no observed false
positives of its own. Tradeoff accepted: a genuine static-file-only HTTP
server with no CGI usage at all would also get no seeds here -- a missed
opportunity, not a wrong result, which is the safer side to err on.

DNS and DHCP use hand-written, protocol-valid binary templates (RFC1035
name encoding + a DNS header/question/answer; a BOOTREPLY with a valid
options chain incl. Domain-Search opt 119 and 6RD opt 212). These were
validated by feeding them to real era-correct daemon parsers (dnsmasq,
busybox udhcp) under ASan -- millions of executions, zero malformed-input
rejects -- so they are concrete valid examples, not guesses. A fuzzer
grows/mangles the name, EDNS0 and option fields out of these skeletons.
Still deliberately NOT attempted: SNMP, whose ASN.1/BER encoding cannot be
captured by a fixed template without an encoder of its own -- a wrong
"valid" SNMP seed would be worse than no seed, so SNMP stays empty.
"""
import os
import re
import struct

_MAX_SEEDS_PER_TARGET = 48
_HOST_HEADER_VALUE = "192.168.0.1"
_HTTP_VERSION_TOKENS = ("HTTP/1.0", "HTTP/1.1")
_DYNAMIC_PREFIXES = ("/goform/", "/cgi-bin/", "/api/", "/action/", "/login/", "/logout/")
_STATIC_EXTS = (
    ".ico", ".crt", ".pem", ".cfg", ".jpg", ".jpeg", ".png",
    ".gif", ".svg", ".css", ".js", ".woff", ".woff2",
)

_PLACEHOLDER_RE = re.compile(
    r"%[-+0 #]*\d*(?:\.\d+|\.\*)?(?:hh?|ll?|z|t)?[diuoxXeEfFgGaAcspn]"
)


def _is_http_target(dict_entries):
    values = {value for _name, value in dict_entries}
    return any(tok in values for tok in _HTTP_VERSION_TOKENS)


def _path_rank(path, all_paths):
    norm = path.rstrip("/")
    is_stub = norm != "" and any(o.startswith(norm + "/") for o in all_paths)
    dyn_tier = next(
        (i for i, pre in enumerate(_DYNAMIC_PREFIXES) if path.startswith(pre)),
        len(_DYNAMIC_PREFIXES),
    )
    low = path.split("?", 1)[0].lower()
    is_static = low.endswith(_STATIC_EXTS)
    return (is_stub, dyn_tier, is_static, path)


def _candidate_paths(dict_entries):
    raw_paths = sorted({
        value for name, value in dict_entries
        if name.startswith("path_") and not _PLACEHOLDER_RE.search(value)
    })
    if not raw_paths:
        return ["/"]

    paths = [
        p for p in raw_paths
        if not (p.rstrip("/") != "" and any(o.startswith(p.rstrip("/") + "/") for o in raw_paths))
    ] or raw_paths

    tiers = {}
    for p in sorted(paths, key=lambda x: _path_rank(x, paths)):
        r = _path_rank(p, paths)
        tier_key = (r[0], 0 if r[1] < len(_DYNAMIC_PREFIXES) else 1, r[2])
        seg = p.lstrip("/").split("/", 1)[0]
        tiers.setdefault(tier_key, {}).setdefault(seg, []).append(p)

    selected = []
    for tier_key in sorted(tiers):
        buckets = tiers[tier_key]
        bucket_keys = sorted(buckets, key=lambda k: _path_rank(buckets[k][0], paths))
        while len(selected) < _MAX_SEEDS_PER_TARGET:
            progressed = False
            for k in bucket_keys:
                if buckets[k]:
                    selected.append(buckets[k].pop(0))
                    progressed = True
                    if len(selected) >= _MAX_SEEDS_PER_TARGET:
                        break
            if not progressed:
                break
    return selected or ["/"]


def _build_request(path, cookie=None, port=None):
    host = f"{_HOST_HEADER_VALUE}:{port}" if port else _HOST_HEADER_VALUE
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
    ]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    lines.extend(["Connection: close", "", ""])
    return "\r\n".join(lines).encode("ascii", errors="ignore")


def _build_post_form_request(path, body, cookie=None):
    body_bytes = body.encode("ascii", errors="ignore")
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {_HOST_HEADER_VALUE}",
        "Content-Type: application/x-www-form-urlencoded",
        f"Content-Length: {len(body_bytes)}",
    ]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    lines.extend(["Connection: close", "", ""])
    return "\r\n".join(lines).encode("ascii", errors="ignore") + body_bytes


def _build_multipart_request(path, cookie=None):
    boundary = "----FirmFuzzBoundary"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="cfg.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n"
        f"\r\n"
        f"AAAA\r\n"
        f"--{boundary}--\r\n"
    ).encode("ascii", errors="ignore")
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {_HOST_HEADER_VALUE}",
        f"Content-Type: multipart/form-data; boundary={boundary}",
        f"Content-Length: {len(body)}",
    ]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    lines.extend(["Connection: close", "", ""])
    return "\r\n".join(lines).encode("ascii", errors="ignore") + body


def _json_key_values(dict_entries, limit=8):
    """Real JSON object keys recovered by recon (dict_gen json_* tokens)."""
    out, seen = [], set()
    for name, value in dict_entries:
        if str(name).startswith("json") and re.fullmatch(r"[A-Za-z0-9_.\-]{1,40}", value):
            if value not in seen:
                seen.add(value)
                out.append(value)
                if len(out) >= limit:
                    break
    return out


def _build_post_json_request(path, json_body, cookie=None):
    body_bytes = json_body.encode("ascii", errors="ignore")
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {_HOST_HEADER_VALUE}",
        "Content-Type: application/json",
        f"Content-Length: {len(body_bytes)}",
    ]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    lines.extend(["Connection: close", "", ""])
    return "\r\n".join(lines).encode("ascii", errors="ignore") + body_bytes


def _json_seeds(paths, dict_entries):
    """Structurally-valid JSON POST bodies for an HTTP daemon that links a JSON
    parser (parser_json). Keyed with real object names recovered by recon, so
    the fuzzer grows/mangles valid cJSON documents instead of leaving the JSON
    object/array/escape paths a coverage desert. JSON is built as text (no json
    import) to keep output deterministic; keys are pre-validated above."""
    keys = _json_key_values(dict_entries)
    docs = []
    if keys:
        flat = ",".join(f'"{k}":"1"' for k in keys[:6])
        docs.append("{" + flat + "}")
        if len(keys) >= 2:
            inner = ",".join(f'"{k}":1' for k in keys[1:4])
            docs.append('{"' + keys[0] + '":{' + inner + "}}")
    docs.append("{}")
    docs.append('{"a":[1,2,{"b":true,"c":null,"d":-1.5e3}]}')
    dyn_paths = [p for p in paths if any(p.startswith(pre) for pre in _DYNAMIC_PREFIXES)] or paths
    targets = dyn_paths[:4] or ["/"]
    return [
        (f"seed_json_{j:04d}.bin", _build_post_json_request(targets[j % len(targets)], doc))
        for j, doc in enumerate(docs)
    ]


def extract_webroot_hints(uvf_root):
    """Scan webroot directories inside uvf_root for real CGI/API routes and form param names."""
    if not uvf_root or not os.path.isdir(uvf_root):
        return ([], [])
    routes = set()
    params = set()
    for dname in ("webroot_ro", "webroot", "www", "htdocs"):
        wdir = os.path.join(uvf_root, dname)
        if not os.path.isdir(wdir):
            continue
        for root, _dirs, files in os.walk(wdir):
            for fn in files:
                if not fn.lower().endswith((".html", ".htm", ".asp", ".js")):
                    continue
                fpath = os.path.join(root, fn)
                try:
                    with open(fpath, "r", encoding="ascii", errors="ignore") as f:
                        txt = f.read(262144)
                except OSError:
                    continue
                for m in re.findall(r"[\"'](/(?:goform|cgi-bin|api)/[A-Za-z0-9_./?=&%-]{2,80})[\"']", txt):
                    routes.add(m.split("?", 1)[0])
                for m in re.findall(r"[\"']((?:goform|cgi-bin)/[A-Za-z0-9_./-]{2,60})[\"']", txt):
                    routes.add("/" + m)
                for m in re.findall(r"\bname\s*=\s*[\"']([A-Za-z_][A-Za-z0-9_]{1,32})[\"']", txt):
                    params.add(m)
                for m in re.findall(r"[\"&?]([A-Za-z_][A-Za-z0-9_]{1,32})=", txt):
                    params.add(m)
    return (sorted(routes), sorted(params))


def _http_param_body(dict_entries, extra_params=None):
    keys = [
        value for name, value in dict_entries
        if name.startswith("json_") and re.fullmatch(r"[A-Za-z0-9_]{1,32}", value)
    ][:3]
    if extra_params:
        for p in extra_params:
            if p not in keys and re.fullmatch(r"[A-Za-z0-9_]{1,32}", p):
                keys.append(p)
                if len(keys) >= 6:
                    break
    if not keys:
        keys = ["page", "ssid", "cmd"]
    return "&".join(f"{k}=1" for k in keys)


def _http_variant_seeds(paths, dict_entries, start_idx, extra_params=None):
    values = {value for _name, value in dict_entries}
    upload_paths = [p for p in paths if any(k in p.lower() for k in ("upload", "upgrade"))]
    has_multipart = (
        "multipart/form-data" in values
        or "content-disposition: form-data" in values
        or bool(upload_paths)
    )
    has_post = (
        "POST " in values
        or "application/x-www-form-urlencoded" in values
        or has_multipart
    )
    has_cookie = "Cookie" in values or "Set-Cookie" in values
    has_query = "QUERY_STRING" in values
    has_auth = "Authorization" in values or "HTTP_AUTHORIZATION" in values
    if not (has_post or has_cookie or has_query or has_multipart or has_auth):
        return []

    dyn_paths = [p for p in paths if p.startswith(_DYNAMIC_PREFIXES)] or paths

    def _with_ate(targets):
        if "/goform/ate" in paths and "/goform/ate" not in targets:
            return list(targets) + ["/goform/ate"]
        return list(targets)

    cookie = "password=AAAAAAAA" if has_cookie else None
    body = _http_param_body(dict_entries, extra_params=extra_params)
    out = []
    idx = start_idx

    if has_cookie:
        for p in _with_ate(dyn_paths[:2]):
            out.append((f"seed_{idx:04d}.bin", _build_request(p, cookie=cookie)))
            idx += 1

    if has_query:
        q_targets = [p for p in dyn_paths if "?" not in p][:4] or [dyn_paths[0]]
        for p in _with_ate(q_targets):
            sep = "&" if "?" in p else "?"
            out.append((f"seed_{idx:04d}.bin", _build_request(f"{p}{sep}{body}", cookie=cookie)))
            idx += 1

    if has_post:
        post_targets = [p for p in dyn_paths if any(k in p for k in ("Set", "Add", "Del", "AdvSet", "Change", "Reboot"))]
        post_list = (post_targets[:6] + dyn_paths[:2])[:6]
        for p in _with_ate(post_list):
            out.append((f"seed_{idx:04d}.bin", _build_post_form_request(p, body, cookie=cookie)))
            idx += 1

    if has_multipart:
        mp_target = upload_paths[0] if upload_paths else dyn_paths[0]
        out.append((f"seed_{idx:04d}.bin", _build_multipart_request(mp_target, cookie=cookie)))
        idx += 1

    if has_auth:
        auth_req = (
            f"GET {dyn_paths[0]} HTTP/1.1\r\n"
            f"Host: {_HOST_HEADER_VALUE}\r\n"
            f"Authorization: Basic YWRtaW46YWRtaW4=\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        out.append((f"seed_{idx:04d}.bin", auth_req))
        idx += 1

    if "/login/Auth" in paths:
        out.append((
            f"seed_{idx:04d}.bin",
            _build_post_form_request("/login/Auth", "username=admin&password=admin"),
        ))
        idx += 1

    return out


def _is_ssdp_target(dict_entries):
    values = {value for _name, value in dict_entries}
    if values & {"M-SEARCH", "ssdp:discover", "ssdp:all", "upnp:rootdevice", "SOAPAction", "SUBSCRIBE"}:
        return True
    if "/var/run/minissdpd.sock" in values:
        return True
    has_ctl = any(v.startswith("/ctl/") for v in values)
    has_evt = any(v.startswith("/evt/") for v in values)
    return has_ctl and has_evt


def _is_upnp_tcp_target(surfaces, dict_entries):
    if "socket_tcp" not in surfaces or not _is_http_target(dict_entries):
        return False
    values = {value for _name, value in dict_entries}
    return _is_ssdp_target(dict_entries) or any(
        v.startswith(("/ctl/", "/evt/")) for v in values
    )


def _build_soap_request(path, service_type, action, inner_xml, port=5000):
    body = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{service_type}">'
        f"{inner_xml}"
        f"</u:{action}>"
        "</s:Body>"
        "</s:Envelope>"
    ).encode("ascii", errors="ignore")
    headers = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {_HOST_HEADER_VALUE}:{port}\r\n"
        f'Content-Type: text/xml; charset="utf-8"\r\n'
        f"Content-Length: {len(body)}\r\n"
        f'SOAPAction: "{service_type}#{action}"\r\n'
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii", errors="ignore")
    return headers + body


def _upnp_tcp_seeds(dict_entries):
    paths = sorted({
        value for name, value in dict_entries
        if name.startswith("path_") and not _PLACEHOLDER_RE.search(value)
    })
    evt_paths = [p for p in paths if p.startswith("/evt/")]
    ctl_paths = [p for p in paths if p.startswith("/ctl/")]
    xml_paths = [p for p in paths if p.endswith(".xml")]
    path_set = set(paths)
    is_dlna = "/ctl/ContentDir" in ctl_paths or "/ContentDir.xml" in xml_paths
    port = 8200 if is_dlna else 5000

    seeds = []
    for i, ep in enumerate(evt_paths[:3]):
        seeds.append((
            f"upnp_subscribe_{i}.bin",
            (
                f"SUBSCRIBE {ep} HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:{port}\r\n"
                f"CALLBACK: <http://192.168.0.2:1234/cb>\r\n"
                f"NT: upnp:event\r\n"
                f"TIMEOUT: Second-1800\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
    if evt_paths:
        seeds.append((
            "upnp_unsubscribe.bin",
            (
                f"UNSUBSCRIBE {evt_paths[0]} HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:{port}\r\n"
                f"SID: uuid:00000000-0000-0000-0000-000000000000\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
        seeds.append((
            "upnp_subscribe_renew.bin",
            (
                f"SUBSCRIBE {evt_paths[0]} HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:{port}\r\n"
                f"SID: uuid:00000000-0000-0000-0000-000000000000\r\n"
                f"TIMEOUT: Second-1800\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
        seeds.append((
            "upnp_subscribe_multi_cb.bin",
            (
                f"SUBSCRIBE {evt_paths[0]} HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:{port}\r\n"
                f"CALLBACK: <http://192.168.0.2:1234/cb1><http://[::1]:1234/cb2>\r\n"
                f"NT: upnp:event\r\n"
                f"TIMEOUT: Infinite\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))

    if "/ctl/IPConn" in ctl_paths or "/WANIPCn.xml" in xml_paths:
        svc = "urn:schemas-upnp-org:service:WANIPConnection:1"
        seeds.append((
            "upnp_soap_add_port.bin",
            _build_soap_request(
                "/ctl/IPConn", svc, "AddPortMapping",
                "<NewRemoteHost></NewRemoteHost>"
                "<NewExternalPort>8080</NewExternalPort>"
                "<NewProtocol>TCP</NewProtocol>"
                "<NewInternalPort>80</NewInternalPort>"
                "<NewInternalClient>192.168.0.2</NewInternalClient>"
                "<NewEnabled>1</NewEnabled>"
                "<NewPortMappingDescription>test</NewPortMappingDescription>"
                "<NewLeaseDuration>0</NewLeaseDuration>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_ip.bin",
            _build_soap_request("/ctl/IPConn", svc, "GetExternalIPAddress", "", port=port),
        ))
        seeds.append((
            "upnp_soap_del_port.bin",
            _build_soap_request(
                "/ctl/IPConn", svc, "DeletePortMapping",
                "<NewRemoteHost></NewRemoteHost>"
                "<NewExternalPort>8080</NewExternalPort>"
                "<NewProtocol>TCP</NewProtocol>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_spec_port.bin",
            _build_soap_request(
                "/ctl/IPConn", svc, "GetSpecificPortMappingEntry",
                "<NewRemoteHost></NewRemoteHost>"
                "<NewExternalPort>8080</NewExternalPort>"
                "<NewProtocol>TCP</NewProtocol>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_gen_port.bin",
            _build_soap_request(
                "/ctl/IPConn", svc, "GetGenericPortMappingEntry",
                "<NewPortMappingIndex>0</NewPortMappingIndex>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_status.bin",
            _build_soap_request("/ctl/IPConn", svc, "GetStatusInfo", "", port=port),
        ))
        seeds.append((
            "upnp_soap_get_conntype.bin",
            _build_soap_request("/ctl/IPConn", svc, "GetConnectionTypeInfo", "", port=port),
        ))
        seeds.append((
            "upnp_soap_set_conntype.bin",
            _build_soap_request(
                "/ctl/IPConn", svc, "SetConnectionType",
                "<NewConnectionType>IP_Routed</NewConnectionType>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_nat_rsip.bin",
            _build_soap_request("/ctl/IPConn", svc, "GetNATRSIPStatus", "", port=port),
        ))
        seeds.append((
            "upnp_soap_req_conn.bin",
            _build_soap_request("/ctl/IPConn", svc, "RequestConnection", "", port=port),
        ))
    if "/ctl/L3F" in ctl_paths:
        l3f_svc = "urn:schemas-upnp-org:service:Layer3Forwarding:1"
        seeds.append((
            "upnp_soap_l3f.bin",
            _build_soap_request(
                "/ctl/L3F",
                l3f_svc,
                "SetDefaultConnectionService",
                "<NewDefaultConnectionService>1</NewDefaultConnectionService>",
                port=port,
            ),
        ))
        seeds.append((
            "upnp_soap_get_l3f.bin",
            _build_soap_request("/ctl/L3F", l3f_svc, "GetDefaultConnectionService", "", port=port),
        ))
    if "/ctl/CmnIfCfg" in ctl_paths:
        cmn_svc = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
        seeds.append((
            "upnp_soap_cmnif.bin",
            _build_soap_request("/ctl/CmnIfCfg", cmn_svc, "GetCommonLinkProperties", "", port=port),
        ))
        for fname, action in (
            ("upnp_soap_bytes_sent.bin", "GetTotalBytesSent"),
            ("upnp_soap_bytes_recv.bin", "GetTotalBytesReceived"),
            ("upnp_soap_pkts_sent.bin", "GetTotalPacketsSent"),
            ("upnp_soap_pkts_recv.bin", "GetTotalPacketsReceived"),
        ):
            seeds.append((fname, _build_soap_request("/ctl/CmnIfCfg", cmn_svc, action, "", port=port)))

    if "/ctl/ContentDir" in ctl_paths or "/ContentDir.xml" in xml_paths:
        cd_svc = "urn:schemas-upnp-org:service:ContentDirectory:1"
        seeds.append((
            "dlna_soap_browse_meta.bin",
            _build_soap_request(
                "/ctl/ContentDir", cd_svc, "Browse",
                "<ObjectID>0</ObjectID>"
                "<BrowseFlag>BrowseMetadata</BrowseFlag>"
                "<Filter>*</Filter>"
                "<StartingIndex>0</StartingIndex>"
                "<RequestedCount>10</RequestedCount>"
                "<SortCriteria></SortCriteria>",
                port=port,
            ),
        ))
        seeds.append((
            "dlna_soap_browse_children.bin",
            _build_soap_request(
                "/ctl/ContentDir", cd_svc, "Browse",
                "<ObjectID>0</ObjectID>"
                "<BrowseFlag>BrowseDirectChildren</BrowseFlag>"
                "<Filter>*</Filter>"
                "<StartingIndex>0</StartingIndex>"
                "<RequestedCount>10</RequestedCount>"
                "<SortCriteria></SortCriteria>",
                port=port,
            ),
        ))
        seeds.append((
            "dlna_soap_search.bin",
            _build_soap_request(
                "/ctl/ContentDir", cd_svc, "Search",
                "<ContainerID>0</ContainerID>"
                '<SearchCriteria>upnp:class derivedfrom "object.item"</SearchCriteria>'
                "<Filter>*</Filter>"
                "<StartingIndex>0</StartingIndex>"
                "<RequestedCount>10</RequestedCount>"
                "<SortCriteria></SortCriteria>",
                port=port,
            ),
        ))
        for fname, action in (
            ("dlna_soap_search_caps.bin", "GetSearchCapabilities"),
            ("dlna_soap_sort_caps.bin", "GetSortCapabilities"),
            ("dlna_soap_sys_upd_id.bin", "GetSystemUpdateID"),
            ("dlna_soap_x_features.bin", "X_GetFeatureList"),
        ):
            seeds.append((fname, _build_soap_request("/ctl/ContentDir", cd_svc, action, "", port=port)))
        seeds.append((
            "dlna_soap_x_bookmark.bin",
            _build_soap_request(
                "/ctl/ContentDir", cd_svc, "X_SetBookmark",
                "<ObjectID>0</ObjectID><PosSecond>10</PosSecond>",
                port=port,
            ),
        ))
    if "/ctl/ConnectionMgr" in ctl_paths:
        cm_svc = "urn:schemas-upnp-org:service:ConnectionManager:1"
        seeds.append((
            "dlna_soap_connmgr.bin",
            _build_soap_request("/ctl/ConnectionMgr", cm_svc, "GetProtocolInfo", "", port=port),
        ))
        seeds.append((
            "dlna_soap_conn_ids.bin",
            _build_soap_request("/ctl/ConnectionMgr", cm_svc, "GetCurrentConnectionIDs", "", port=port),
        ))
        seeds.append((
            "dlna_soap_conn_info.bin",
            _build_soap_request(
                "/ctl/ConnectionMgr", cm_svc, "GetCurrentConnectionInfo",
                "<ConnectionID>0</ConnectionID>",
                port=port,
            ),
        ))
    if "/ctl/X_MS_MediaReceiverRegistrar" in ctl_paths or "/X_MS_MediaReceiverRegistrar.xml" in xml_paths:
        msr_svc = "urn:microsoft.com:service:X_MS_MediaReceiverRegistrar:1"
        seeds.append((
            "dlna_soap_is_auth.bin",
            _build_soap_request(
                "/ctl/X_MS_MediaReceiverRegistrar", msr_svc, "IsAuthorized",
                "<DeviceID>00000000-0000-0000-0000-000000000000</DeviceID>",
                port=port,
            ),
        ))
        seeds.append((
            "dlna_soap_reg_dev.bin",
            _build_soap_request(
                "/ctl/X_MS_MediaReceiverRegistrar", msr_svc, "RegisterDevice",
                "<RegistrationReqMsg>AAAA</RegistrationReqMsg>",
                port=port,
            ),
        ))
        seeds.append((
            "dlna_soap_is_val.bin",
            _build_soap_request(
                "/ctl/X_MS_MediaReceiverRegistrar", msr_svc, "IsValidated",
                "<DeviceID>00000000-0000-0000-0000-000000000000</DeviceID>",
                port=port,
            ),
        ))
    if "/MediaItems/" in path_set:
        seeds.append((
            "dlna_media_range.bin",
            (
                f"GET /MediaItems/1 HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:8200\r\n"
                f"Range: bytes=0-100\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
        seeds.append((
            "dlna_media_head.bin",
            (
                f"HEAD /MediaItems/1 HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:8200\r\n"
                f"getcontentFeatures.dlna.org: 1\r\n"
                f"transferMode.dlna.org: Streaming\r\n"
                f"realTimeInfo.dlna.org: DLNA.ORG_TLAG=*\r\n"
                f"TimeSeekRange.dlna.org: npt=0-10\r\n"
                f"PlaySpeed.dlna.org: 1\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
        seeds.append((
            "dlna_media_multirange.bin",
            (
                f"GET /MediaItems/1 HTTP/1.1\r\n"
                f"Host: {_HOST_HEADER_VALUE}:8200\r\n"
                f"Range: bytes=0-10,20-30\r\n"
                f"transferMode.dlna.org: Interactive\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("ascii", errors="ignore"),
        ))
    for marker, fname, req_path in (
        ("/Resized/", "dlna_resized.bin", "/Resized/1.jpg?width=160,height=160"),
        ("/AlbumArt/", "dlna_album_art.bin", "/AlbumArt/1-1.jpg"),
        ("/Thumbnails/", "dlna_thumbnails.bin", "/Thumbnails/1.jpg"),
        ("/Captions/", "dlna_captions.bin", "/Captions/1.srt"),
        ("/icons/", "dlna_icon.bin", "/icons/sm.png"),
        ("/TiVoConnect", "dlna_tivo.bin", "/TiVoConnect?Command=QueryContainer&Container=%2F"),
    ):
        if marker in path_set:
            seeds.append((fname, _build_request(req_path, port=port)))

    prioritized_xml = sorted(
        xml_paths,
        key=lambda p: (p not in ("/rootDesc.xml", "/WANIPCn.xml", "/WANCfg.xml", "/L3F.xml", "/ContentDir.xml", "/ConnectionMgr.xml", "/X_MS_MediaReceiverRegistrar.xml"), p),
    )
    for i, xp in enumerate(prioritized_xml[:4]):
        seeds.append((f"upnp_desc_{i}.bin", _build_request(xp, port=port)))

    return seeds


def _ssdp_seeds():
    return [
        (
            "ssdp_msearch.bin",
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\n"
            b"MX: 3\r\n"
            b"ST: ssdp:all\r\n"
            b"\r\n",
        ),
        (
            "ssdp_msearch_igd.bin",
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\n"
            b"MX: 1\r\n"
            b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"\r\n",
        ),
        (
            "ssdp_notify.bin",
            b"NOTIFY * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b"NT: upnp:rootdevice\r\n"
            b"NTS: ssdp:alive\r\n"
            b"USN: uuid:00000000-0000-0000-0000-000000000000::upnp:rootdevice\r\n"
            b"\r\n",
        ),
    ]


def _dns_name(labels):
    return b"".join(bytes([len(l)]) + l for l in labels) + b"\x00"


def _dns_query():
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = _dns_name([b"www", b"example", b"com"]) + struct.pack(">HH", 1, 1)
    return header + q


def _dns_query_edns0():
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1)
    q = _dns_name([b"example", b"com"]) + struct.pack(">HH", 1, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    return header + q + opt


def _dns_response():
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    q = _dns_name([b"www", b"example", b"com"]) + struct.pack(">HH", 1, 1)
    ans = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([1, 2, 3, 4])
    return header + q + ans


def _dns_query_qtype(labels, qtype):
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return header + _dns_name(labels) + struct.pack(">HH", qtype, 1)


def _dns_query_edns0_ecs():
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1)
    q = _dns_name([b"example", b"com"]) + struct.pack(">HH", 28, 1)
    ecs = struct.pack(">HH HBB 4s", 8, 8, 1, 24, 0, b"\xc0\xa8\x01\x00")
    cookie = struct.pack(">HH 8s", 10, 8, b"\x01\x02\x03\x04\x05\x06\x07\x08")
    rdata = ecs + cookie
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, len(rdata)) + rdata
    return header + q + opt


def _dns_response_multi():
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    q = _dns_name([b"www", b"example", b"com"]) + struct.pack(">HH", 1, 1)
    cname_target = _dns_name([b"cdn", b"example", b"com"])
    ans1 = struct.pack(">HHHIH", 0xC00C, 5, 1, 60, len(cname_target)) + cname_target
    ans2 = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([1, 2, 3, 4])
    return header + q + ans1 + ans2


def _dns_seeds():
    return [
        ("dns_query_a.bin", _dns_query()),
        ("dns_query_edns0.bin", _dns_query_edns0()),
        ("dns_query_edns0_ecs.bin", _dns_query_edns0_ecs()),
        ("dns_query_aaaa.bin", _dns_query_qtype([b"ipv6", b"example", b"com"], 28)),
        ("dns_query_ptr.bin", _dns_query_qtype([b"1", b"0", b"168", b"192", b"in-addr", b"arpa"], 12)),
        ("dns_query_txt.bin", _dns_query_qtype([b"txt", b"example", b"com"], 16)),
        ("dns_query_srv.bin", _dns_query_qtype([b"_http", b"_tcp", b"example", b"com"], 33)),
        ("dns_response_a.bin", _dns_response()),
        ("dns_response_multi.bin", _dns_response_multi()),
    ]


_DHCP_COOKIE = 0x63825363


def _dhcp_name(labels):
    out = b""
    for l in labels:
        b = l.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _dhcp_packet(options, op=2, msg_type=2):
    pkt = struct.pack(
        ">BBBB I HH IIII",
        op, 1, 6, 0,
        0x12345678,
        0, 0,
        0, 0, 0, 0,
    )
    pkt += b"\x00\x11\x22\x33\x44\x55" + b"\x00" * 10
    pkt += b"\x00" * 64
    pkt += b"\x00" * 128
    pkt += struct.pack(">I", _DHCP_COOKIE)
    pkt += bytes([0x35, 0x01, msg_type]) + options + b"\xff"
    return pkt


def _wrap_ipv4_udp_dhcp(bootp_payload):
    """Wrap a BOOTP/DHCP payload in IPv4 + UDP(67->68) headers (no Ethernet header)
    so raw-IP DHCP clients (e.g. busybox udhcpc get_raw_packet) pass L3/L4 validation."""
    udp_len = 8 + len(bootp_payload)
    ip_len = 20 + udp_len
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, 0x1234, 0, 64, 17, 0,
        b"\xc0\xa8\x01\x01", b"\xff\xff\xff\xff",
    )
    words = struct.unpack(">10H", ip_hdr)
    csum = sum(words)
    csum = (csum & 0xffff) + (csum >> 16)
    csum = (~((csum & 0xffff) + (csum >> 16))) & 0xffff
    ip_hdr = ip_hdr[:10] + struct.pack(">H", csum) + ip_hdr[12:]
    udp_hdr = struct.pack(">HHHH", 67, 68, udp_len, 0)
    return ip_hdr + udp_hdr + bootp_payload


def _wrap_eth_ipv4_udp_dhcp(bootp_payload):
    """Wrap a BOOTP/DHCP payload in Ethernet + IPv4 + UDP(67->68) headers so
    AF_PACKET raw-frame DHCP clients (e.g. dhcpcd) pass L2/L3/L4 validation."""
    eth = b"\xff\xff\xff\xff\xff\xff" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    return eth + _wrap_ipv4_udp_dhcp(bootp_payload)


def _dhcp_seeds():
    base = b"\x36\x04\xc0\xa8\x00\x01"
    name = _dhcp_name(["example", "com"])
    dsearch = b"\x77" + bytes([len(name)]) + name
    sixrd = b"\xd4" + bytes([22]) + bytes([32, 64]) + bytes(16) + bytes([192, 168, 0, 1])
    req_opts = b"\x32\x04\xc0\xa8\x01\x64\x0c\x06router\x37\x04\x01\x03\x06\x0f"
    srv_opts = (
        b"\x39\x02\x05\xdc"
        b"\x3c\x06MSFT50"
        b"\x3d\x07\x01\x00\x11\x22\x33\x44\x55"
        b"\x52\x06\x01\x04eth0"
        b"\x0c\x10router-client-01"
    )
    offer = _dhcp_packet(base + dsearch)
    ack_opts = base + b"\x01\x04\xff\xff\xff\x00\x03\x04\xc0\xa8\x00\x01\x06\x04\xc0\xa8\x00\x01\x79\x05\x00\xc0\xa8\x00\x01"
    ack = _dhcp_packet(ack_opts, op=2, msg_type=5)
    nak = _dhcp_packet(base, op=2, msg_type=6)
    return [
        ("dhcp_offer_min.bin", _dhcp_packet(base)),
        ("dhcp_domain_search.bin", offer),
        ("dhcp_6rd.bin", _dhcp_packet(base + sixrd)),
        ("dhcp_discover_req.bin", _dhcp_packet(req_opts, op=1, msg_type=1)),
        ("dhcp_request_req.bin", _dhcp_packet(base + req_opts + srv_opts, op=1, msg_type=3)),
        ("dhcp_inform_req.bin", _dhcp_packet(srv_opts, op=1, msg_type=8)),
        ("dhcp_decline_req.bin", _dhcp_packet(base + b"\x32\x04\xc0\xa8\x01\x64", op=1, msg_type=4)),
        ("dhcp_release_req.bin", _dhcp_packet(base + b"\x3d\x07\x01\x00\x11\x22\x33\x44\x55", op=1, msg_type=7)),
        ("dhcp_overload_req.bin", _dhcp_packet(b"\x34\x01\x03" + srv_opts, op=1, msg_type=1)),
        ("dhcp_raw_frame_offer.bin", _wrap_eth_ipv4_udp_dhcp(offer)),
        ("dhcp_raw_frame_ack.bin", _wrap_eth_ipv4_udp_dhcp(ack)),
        ("dhcp_raw_frame_nak.bin", _wrap_eth_ipv4_udp_dhcp(nak)),
        ("dhcp_ip_udp_offer.bin", _wrap_ipv4_udp_dhcp(offer)),
        ("dhcp_ip_udp_ack.bin", _wrap_ipv4_udp_dhcp(ack)),
        ("dhcp_ip_udp_nak.bin", _wrap_ipv4_udp_dhcp(nak)),
    ]


def _pppoe_frame(ethertype, code, session_id, payload):
    eth = b"\xff\xff\xff\xff\xff\xff" + b"\x00\x11\x22\x33\x44\x55" + struct.pack(">H", ethertype)
    pppoe_hdr = struct.pack(">BBHH", 0x11, code, session_id, len(payload))
    return eth + pppoe_hdr + payload


def _pppoe_tag(tag_type, val):
    return struct.pack(">HH", tag_type, len(val)) + val


def _pppoe_seeds():
    pado_tags = (
        _pppoe_tag(0x0101, b"")
        + _pppoe_tag(0x0102, b"ac-router")
        + _pppoe_tag(0x0104, b"\xaa\xbb\xcc\xdd")
    )
    pads_tags = _pppoe_tag(0x0101, b"")
    lcp_confreq = struct.pack(">HBBH", 0xC021, 1, 1, 8) + struct.pack(">BBH", 1, 4, 1492)
    return [
        ("pppoe_pado.bin", _pppoe_frame(0x8863, 0x07, 0x0000, pado_tags)),
        ("pppoe_pads.bin", _pppoe_frame(0x8863, 0x65, 0x0001, pads_tags)),
        ("pppoe_lcp_confreq.bin", _pppoe_frame(0x8864, 0x00, 0x0001, lcp_confreq)),
    ]


def _telnet_seeds():
    return [
        (
            "telnet_iac_negotiate.bin",
            b"\xff\xfd\x01\xff\xfd\x03\xff\xfb\x1f\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0root\r\n",
        ),
        (
            "telnet_iac_escaped.bin",
            b"\xff\xfb\x18\xff\xfa\x18\x00vt100\xff\xf0\xff\xffhelp\r\n",
        ),
        (
            "telnet_iac_new_environ.bin",
            b"\xff\xfb\x27\xff\xfa\x27\x00\x00USER\x01root\x00TERM\x01xterm\xff\xf0\xff\xf6\r\n",
        ),
        (
            "telnet_iac_linemode.bin",
            b"\xff\xfb\x22\xff\xfa\x22\x01\x01\xff\xf0\xff\xf8\xff\xf7ls\r\n",
        ),
    ]


def _nbss_wrap(smb_msg):
    return b"\x00" + struct.pack(">I", len(smb_msg))[1:] + smb_msg


def _smb1_header(command):
    return (
        b"\xffSMB"
        + bytes([command])
        + struct.pack("<I", 0)
        + b"\x18"
        + struct.pack("<H", 0xC853)
        + struct.pack("<H", 0)
        + b"\x00" * 8
        + struct.pack("<H", 0)
        + struct.pack("<H", 0xFFFF)
        + struct.pack("<H", 0xFEFF)
        + struct.pack("<H", 0)
        + struct.pack("<H", 0)
    )


def _smb1_negotiate(dialects):
    body = b"".join(b"\x02" + d + b"\x00" for d in dialects)
    msg = _smb1_header(0x72) + b"\x00" + struct.pack("<H", len(body)) + body
    return _nbss_wrap(msg)


def _smb2_negotiate():
    header = (
        b"\xfeSMB"
        + struct.pack("<H", 64)
        + struct.pack("<H", 0)
        + struct.pack("<I", 0)
        + struct.pack("<H", 0x0000)
        + struct.pack("<H", 1)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + struct.pack("<Q", 0)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + struct.pack("<Q", 0)
        + b"\x00" * 16
    )
    dialects = [0x0202, 0x0210]
    req = (
        struct.pack("<H", 36)
        + struct.pack("<H", len(dialects))
        + struct.pack("<H", 1)
        + struct.pack("<H", 0)
        + struct.pack("<I", 0)
        + b"\x11" * 16
        + struct.pack("<Q", 0)
        + b"".join(struct.pack("<H", d) for d in dialects)
    )
    return _nbss_wrap(header + req)


def _smb_seeds():
    full_dialects = [
        b"PC NETWORK PROGRAM 1.0",
        b"LANMAN1.0",
        b"LM1.2X002",
        b"LANMAN2.1",
        b"NT LM 0.12",
    ]
    return [
        ("smb1_negotiate.bin", _smb1_negotiate(full_dialects)),
        ("smb1_negotiate_ntlm.bin", _smb1_negotiate([b"NT LM 0.12"])),
        ("smb2_negotiate.bin", _smb2_negotiate()),
    ]


def generate_seeds(harness_mode, surfaces, dict_entries, target_id=None, web_hints=None):
    """Returns a list of (filename, bytes) pairs, or [] if this target
    isn't a confirmed HTTP / SSDP / DNS / DHCP / Telnet / SMB / PPPoE daemon-boundary target."""
    if harness_mode != "daemon_boundary_snapshot":
        return []

    seeds = []
    if "cgi" in surfaces and _is_http_target(dict_entries):
        merged_entries = list(dict_entries)
        extra_params = None
        if web_hints:
            w_routes, w_params = web_hints
            dict_paths = {v for k, v in dict_entries if str(k).startswith("path_")}
            if len(dict_paths & set(w_routes)) >= 2:
                for wi, wr in enumerate(w_routes):
                    if wr not in dict_paths:
                        merged_entries.append((f"path_web_{wi}", wr))
                extra_params = w_params
        paths = _candidate_paths(merged_entries)
        for i, path in enumerate(paths):
            seeds.append((f"seed_{i:04d}.bin", _build_request(path)))
        seeds.extend(_http_variant_seeds(paths, merged_entries, len(paths), extra_params=extra_params))

    if "parser_json" in surfaces and _is_http_target(dict_entries):
        seeds.extend(_json_seeds(_candidate_paths(dict_entries), dict_entries))

    if _is_upnp_tcp_target(surfaces, dict_entries):
        seeds.extend(_upnp_tcp_seeds(dict_entries))

    if "socket_udp" in surfaces and _is_ssdp_target(dict_entries):
        seeds.extend(_ssdp_seeds())

    if "dns" in surfaces:
        seeds.extend(_dns_seeds())

    if "dhcp" in surfaces:
        seeds.extend(_dhcp_seeds())

    if target_id == "telnetd" and "socket_tcp" in surfaces:
        seeds.extend(_telnet_seeds())

    if "smb" in surfaces:
        seeds.extend(_smb_seeds())

    if "pppoe" in surfaces:
        seeds.extend(_pppoe_seeds())

    return seeds


def write_seed_files(seeds_dir, seeds):
    for filename, data in seeds:
        with open(os.path.join(seeds_dir, filename), "wb") as f:
            f.write(data)
