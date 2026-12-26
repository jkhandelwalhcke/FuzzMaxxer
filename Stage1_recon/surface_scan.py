"""
Heuristic surface classification: inspects dynamic/static symbols and printable
strings using word-boundary and concrete-pattern matching.
"""
import re

from . import elf_info
from .text_match import word_match as _word_match

_SURFACE_KEYWORDS = {
    "socket_tcp": ("socket", "bind", "listen", "accept", "recv"),
    "socket_udp": ("recvfrom", "sendto"),
    "nvram": (
        "nvram_get", "nvram_set", "nvram_safe_get", "/dev/nvram",
        "bcm_nvram_get", "bcm_nvram_set", "bcm_nvram_match",
        "envram_get_value", "envram_set_value",
    ),
    "cgi": ("REQUEST_METHOD", "QUERY_STRING", "CONTENT_LENGTH", "HTTP_COOKIE"),
    "snmp": ("snmp_agent", "snmp_pdu", "snmp_parse", "init_snmp", "snmpd"),
    "dns": (
        "dnsmasq.conf", "dnsmasq.leases", "/etc/dnsmasq",
        "answer_request", "receive_query", "setup_dnsmasq",
        "check_for_local_domain", "extract_name",
        "named.conf", "ISC BIND",
    ),
    "pppoe": ("waitForPADO", "PADO", "PADS", "PADI"),
    "dhcp": (
        "dhcp_decode", "dhcp_packet", "DHCP packet", "DHCP socket",
        "DHCP message", "udhcp server", "udhcpd.conf", "udhcp client",
        "dhcpd.conf", "DhcpMsgRecv", "buildDhcpDiscover",
        "DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPACK",
        "udhcpc", "udhcpd",
    ),
    "smb": (
        "SMBnegprot", "lp_load", "smb_panic", "reload_services",
        "map_username", "netbiosname", "NT LM 0.12",
    ),
    "ipc": (
        "ubus_connect", "ubus_invoke", "ubus_add_object", "ubus_lookup_id",
        "dbus_bus_get", "dbus_connection_send",
        "msgsnd", "msgrcv", "msgget",
        "mq_open", "mq_send", "mq_receive",
        "shmget", "shmat", "shm_open", "socketpair",
        "AF_UNIX", "PF_UNIX",
    ),
    "parser_json": (
        "cJSON_Parse", "cJSON_Print", "cJSON_GetObjectItem",
        "json_object_new", "json_tokener_parse", "json_object_object_get",
        "json_loads", "libjson-c", "libjansson",
    ),
    "parser_xml": (
        "xmlParseMemory", "xmlReadMemory", "xmlParseDoc", "xmlParseFile",
        "XML_Parse", "XML_ParserCreate", "mxmlLoadString", "ezxml_parse_str",
        "libxml2", "libexpat",
    ),
    "parser_tlv": (
        "parse_tlv", "tlv_parse", "decode_tlv", "unpack_tlv",
        "parse_pkt_tlv", "asn1_decode",
    ),
}

_UNIX_SOCK_RE = re.compile(r"/(?:var/run|run|tmp)/[A-Za-z0-9_.-]+\.sock\b")
_TLV_SYM_RE = re.compile(r"(?:^|_)(?:tlv_parse|parse_tlv|decode_tlv|unpack_tlv|asn1_decode)(?:$|_)", re.IGNORECASE)

_PARSER_SUBSTRINGS = {
    "parser_json": ("cJSON", "json_tokener", "json_object_", "jansson", "json_loads"),
    "parser_xml": ("xmlParse", "XML_Parse", "mxmlLoad", "ezxml_parse"),
}


def classify_surfaces(path):
    """Returns a sorted list of surface tags this binary plausibly exposes."""
    symbols = list(elf_info.dynamic_symbol_names(path))
    if elf_info.is_elf(path):
        symbols.extend(sorted(elf_info.all_symbol_names(path)))
    symbol_set = set(symbols)
    symbol_blob = " ".join(symbols)

    string_blob = " ".join(elf_info.printable_strings(path))

    found = set()
    for surface, keywords in _SURFACE_KEYWORDS.items():
        if any(kw in symbol_set for kw in keywords):
            found.add(surface)
            continue
        if any(_word_match(kw, symbol_blob) or _word_match(kw, string_blob) for kw in keywords):
            found.add(surface)

    if _UNIX_SOCK_RE.search(string_blob):
        found.add("ipc")
    if "PPPoE" in string_blob and ("LCP" in string_blob or "IPCP" in string_blob):
        found.add("pppoe")
    if any(_TLV_SYM_RE.search(sym) for sym in symbol_set):
        found.add("parser_tlv")

    for surface, needles in _PARSER_SUBSTRINGS.items():
        if surface not in found and any(n in symbol_blob or n in string_blob for n in needles):
            found.add(surface)

    return sorted(found)
