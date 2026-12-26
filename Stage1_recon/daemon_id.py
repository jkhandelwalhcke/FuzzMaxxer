"""Resolve a binary to a canonical known-daemon name.

Argv defaults and rootfs setup are keyed by daemon name. Keying them by the
file name alone breaks as soon as a vendor renames a daemon (for example
`miniupnpd` shipped as `ssdp_mgr`): the default flags are lost and the
daemon exits or daemonizes during boot.

A known name always wins. Otherwise the binary's own embedded strings decide,
the same way Stage 2's `binary_is_tenda_cfm_dhcpcd` does. Stage 2 mirrors this
table in `Stage2-engine/src/known_target_overrides.rs`; keep the two in sync.
"""

KNOWN_DAEMON_NAMES = frozenset({
    "miniupnpd", "minidlna", "pppoecd", "dhcpcd", "dhcps", "dnsmasq",
    "telnetd", "httpd", "tftpd", "udhcpd", "vsftpd", "smbd", "dhttpd",
})

DAEMON_SIGNATURES = (
    ("miniupnpd", (b"miniupnpd.c",)),
    ("minidlna", (b"MiniDLNA",)),
    ("dhcps", (b"dnsmasq", b"2.52")),
)


def canonical_daemon_name(basename, binary_path):
    """Return the canonical daemon name for a binary.

    `basename` is the file name; `binary_path` is a readable host path to the
    binary. Falls back to `basename` when nothing matches or the file cannot
    be read.
    """
    if basename in KNOWN_DAEMON_NAMES:
        return basename
    try:
        with open(binary_path, "rb") as f:
            data = f.read()
    except OSError:
        return basename
    for name, markers in DAEMON_SIGNATURES:
        if all(marker in data for marker in markers):
            return name
    return basename
