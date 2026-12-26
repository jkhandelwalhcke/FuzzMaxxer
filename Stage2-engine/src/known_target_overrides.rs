
use crate::config::{Manifest, RootfsSetupOp};
use std::path::Path;

const KNOWN_DAEMON_IDS: &[&str] = &[
    "miniupnpd", "minidlna", "pppoecd", "dhcpcd", "dhcps", "dnsmasq", "telnetd",
    "httpd", "tftpd", "udhcpd", "vsftpd", "smbd", "dhttpd",
];

const DAEMON_SIGNATURES: &[(&str, &[&[u8]])] = &[
    ("miniupnpd", &[b"miniupnpd.c"]),
    ("minidlna", &[b"MiniDLNA"]),
    ("dhcps", &[b"dnsmasq", b"2.52"]),
];

fn read_target_binary(uvf_root: Option<&Path>, binary_path: &str) -> Option<Vec<u8>> {
    let root = uvf_root?;
    let resolved = crate::harness::rootfs::resolve_uvf_confined(root, binary_path)
        .unwrap_or_else(|_| root.join(binary_path.trim_start_matches('/')));
    std::fs::read(resolved).ok()
}

pub fn resolve_daemon_id(uvf_root: Option<&Path>, target_id: &str, binary_path: &str) -> String {
    if KNOWN_DAEMON_IDS.contains(&target_id) {
        return target_id.to_string();
    }
    let Some(bytes) = read_target_binary(uvf_root, binary_path) else {
        return target_id.to_string();
    };
    for (name, markers) in DAEMON_SIGNATURES {
        if markers.iter().all(|m| bytes.windows(m.len()).any(|w| w == *m)) {
            return (*name).to_string();
        }
    }
    target_id.to_string()
}

fn argv_override(target_id: &str) -> Option<Vec<String>> {
    match target_id {
        "vsftpd" => Some(vec!["/etc/vsftpd.conf".to_string()]),
        "minidlna" => Some(vec![
            "-d".to_string(),
            "-f".to_string(),
            "/etc/minidlna.conf".to_string(),
        ]),
        "dhcps" => Some(vec![
            "-d".to_string(),
            "-p".to_string(),
            "0".to_string(),
            "-i".to_string(),
            "br0".to_string(),
            "-F".to_string(),
            "192.168.1.100,192.168.1.200".to_string(),
        ]),
        "smbd" => Some(vec![
            "-F".to_string(),
            "-S".to_string(),
            "-s".to_string(),
            "/etc_ro/smb.conf".to_string(),
        ]),
        _ => None,
    }
}

fn binary_is_tenda_cfm_dhcpcd(manifest: &Manifest, binary_path: &str) -> bool {
    let Some(ref root) = manifest.uvf_root else {
        return false;
    };
    let root_path = std::path::Path::new(root);
    let resolved = crate::harness::rootfs::resolve_uvf_confined(root_path, binary_path)
        .unwrap_or_else(|_| root_path.join(binary_path.trim_start_matches('/')));
    let Ok(bytes) = std::fs::read(resolved) else {
        return false;
    };
    const MARKER: &[u8] = b"You must input cfm post msg value";
    bytes.windows(MARKER.len()).any(|w| w == MARKER)
}

fn telnetd_rejects_foreground_flag(manifest: &Manifest, binary_path: &str) -> bool {
    let Some(ref root) = manifest.uvf_root else {
        return false;
    };
    let root_path = std::path::Path::new(root);
    let resolved = crate::harness::rootfs::resolve_uvf_confined(root_path, binary_path)
        .unwrap_or_else(|_| root_path.join(binary_path.trim_start_matches('/')));
    let Ok(bytes) = std::fs::read(resolved) else {
        return false;
    };
    const MARKER: &[u8] = b"[-u user:password] [-t timeout] [-l loginpath]";
    bytes.windows(MARKER.len()).any(|w| w == MARKER)
}

fn extra_setup_ops(target_id: &str) -> Vec<RootfsSetupOp> {
    match target_id {
        "vsftpd" => vec![
            RootfsSetupOp::mkdir("/usr/share/empty"),
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::mkdir("/var/log"),
            RootfsSetupOp::mkdir("/home/ftp"),
            RootfsSetupOp::write(
                "/etc/vsftpd.conf",
                "listen=YES\n\
                 anonymous_enable=YES\n\
                 ftp_username=anonymous\n\
                 chroot_local_user=YES\n\
                 nopriv_user=anonymous\n\
                 allow_writeable_chroot=YES\n",
            ),
            RootfsSetupOp::append(
                "/etc/passwd",
                "anonymous:x:14:50:anonymous FTP:/home/ftp:/bin/false\n",
            ),
        ],
        "udhcpd" => vec![
            RootfsSetupOp::mkdir("/var/lib/misc"),
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::write("/var/lib/misc/udhcpd.leases", ""),
            RootfsSetupOp::write(
                "/etc/udhcpd.conf",
                "interface br0\n\
                 start 192.168.1.100\n\
                 end 192.168.1.200\n\
                 lease_file /var/lib/misc/udhcpd.leases\n\
                 pidfile /var/run/udhcpd.pid\n",
            ),
        ],
        "dhcps" => vec![
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::write("/etc/dhcps.leases", ""),
        ],
        "dnsmasq" => vec![
            RootfsSetupOp::mkdir("/etc/config"),
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::write("/etc/config/resolv.conf", "nameserver 192.168.0.1\n"),
            RootfsSetupOp::write("/etc/hosts", "127.0.0.1 localhost\n192.168.0.1 router\n"),
        ],
        "dhttpd" => vec![
            RootfsSetupOp::mkdir("/var"),
            RootfsSetupOp::write("/var/route.txt", "route uri=/goform handler=action\n"),
            RootfsSetupOp::write("/var/auth.txt", ""),
        ],
        "dhcpcd" => vec![
            RootfsSetupOp::mkdir("/etc/dhcpc"),
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::write("/etc/wan1.ini", ""),
        ],
        "minidlna" => vec![
            RootfsSetupOp::mkdir("/var/cache/minidlna"),
            RootfsSetupOp::mkdir("/var/run/minidlna"),
            RootfsSetupOp::mkdir("/var/log"),
            RootfsSetupOp::mkdir("/etc/upan"),
            RootfsSetupOp::mkdir("/tmp/minidlna"),
            RootfsSetupOp::write("/var/log/minidlna.log", ""),
            RootfsSetupOp::write("/tmp/minidlna/minidlna.log", ""),
            RootfsSetupOp::write(
                "/etc/minidlna.conf",
                "port=8200\n\
                 friendly_name=TendaDLNA\n\
                 media_dir=/etc/upan\n\
                 db_dir=/var/cache/minidlna\n\
                 log_dir=/var/log\n\
                 inotify=no\n\
                 enable_tivo=no\n\
                 strict_dlna=yes\n\
                 notify_interval=700\n\
                 serial=12345678\n\
                 model_number=1\n",
            ),
        ],
        "smbd" => vec![
            RootfsSetupOp::mkdir("/tmp/samba"),
            RootfsSetupOp::mkdir("/tmp/samba/var"),
            RootfsSetupOp::mkdir("/tmp/samba/var/locks"),
            RootfsSetupOp::mkdir("/tmp/samba/private"),
            RootfsSetupOp::mkdir("/var"),
            RootfsSetupOp::mkdir("/var/run"),
            RootfsSetupOp::write("/var/log.samba", ""),
        ],
        _ => Vec::new(),
    }
}

fn baseline_setup_ops() -> Vec<RootfsSetupOp> {
    vec![
        RootfsSetupOp::append(
            "/etc/passwd",
            "nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n\
             daemon:x:1:1:daemon:/usr/sbin:/bin/false\n",
        ),
        RootfsSetupOp::append(
            "/etc/group",
            "nogroup:x:65534:\n\
             nobody:x:65534:\n\
             daemon:x:1:\n",
        ),
    ]
}

pub fn fork_returns_child_before_accept(target_id: &str) -> bool {
    matches!(target_id, "udhcpd")
}

pub fn min_bootstrap_timeout_ms(target_id: &str) -> u64 {
    match target_id {
        "minidlna" => 120_000,
        _ => 0,
    }
}

pub fn apply(manifest: &mut Manifest, target_id: &str) {
    let binary_path = manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
        .map(|t| t.binary_path.clone())
        .unwrap_or_default();
    let canonical = resolve_daemon_id(
        manifest.uvf_root.as_deref().map(Path::new),
        target_id,
        &binary_path,
    );
    if let Some(argv) = argv_override(&canonical) {
        if let Some(t) = manifest.targets.iter_mut().find(|t| t.id == target_id) {
            if t.argv.is_empty() {
                t.argv = argv;
            }
        }
    }
    if canonical == "dhcpcd" {
        let bin_path = manifest
            .targets
            .iter()
            .find(|t| t.id == target_id)
            .map(|t| t.binary_path.clone());
        if let Some(bp) = bin_path {
            if binary_is_tenda_cfm_dhcpcd(manifest, &bp) {
                if let Some(t) = manifest.targets.iter_mut().find(|t| t.id == target_id) {
                    if t.argv.is_empty() || t.argv == vec!["eth0".to_string()] {
                        t.argv = vec![
                            "-d".to_string(),
                            "-c".to_string(),
                            "/etc/wan1.ini".to_string(),
                            "-m".to_string(),
                            "wan1".to_string(),
                            "eth0".to_string(),
                        ];
                    }
                }
            }
        }
    }
    if canonical == "telnetd" {
        let bin_path = manifest
            .targets
            .iter()
            .find(|t| t.id == target_id)
            .map(|t| t.binary_path.clone());
        if let Some(bp) = bin_path {
            if !telnetd_rejects_foreground_flag(manifest, &bp) {
                if let Some(t) = manifest.targets.iter_mut().find(|t| t.id == target_id) {
                    if t.argv.is_empty() {
                        t.argv = vec!["-F".to_string()];
                    }
                }
            }
        }
    }
    manifest.rootfs_setup_ops.extend(extra_setup_ops(&canonical));
    manifest.rootfs_setup_ops.extend(baseline_setup_ops());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest(argv_json: &str) -> Manifest {
        let json = format!(
            r#"{{
                "firmware_id": "test",
                "sha256": "0000",
                "targets": [
                    {{
                        "id": "minidlna",
                        "binary_path": "/bin/minidlna",
                        "argv": {argv_json},
                        "arch": "arm",
                        "endianness": "little"
                    }}
                ]
            }}"#
        );
        serde_json::from_str(&json).expect("test manifest should parse")
    }

    #[test]
    fn minidlna_overrides_apply_when_argv_empty() {
        let mut manifest = test_manifest("[]");
        apply(&mut manifest, "minidlna");

        let target = manifest.target_by_id("minidlna").unwrap();
        assert_eq!(target.argv, vec!["-d", "-f", "/etc/minidlna.conf"]);

        let ops = &manifest.rootfs_setup_ops;
        assert!(ops.contains(&RootfsSetupOp::mkdir("/var/cache/minidlna")));
        assert!(ops.contains(&RootfsSetupOp::mkdir("/var/run/minidlna")));
        assert!(ops.contains(&RootfsSetupOp::mkdir("/var/log")));
        assert!(ops.contains(&RootfsSetupOp::mkdir("/etc/upan")));
        assert!(ops.contains(&RootfsSetupOp::mkdir("/tmp/minidlna")));
        assert!(ops.contains(&RootfsSetupOp::write("/var/log/minidlna.log", "")));
        assert!(ops.contains(&RootfsSetupOp::write("/tmp/minidlna/minidlna.log", "")));

        let conf = ops
            .iter()
            .find(|op| op.op == "write" && op.path.as_deref() == Some("/etc/minidlna.conf"))
            .and_then(|op| op.content.as_deref())
            .expect("/etc/minidlna.conf write op should exist");
        for expected in [
            "port=8200",
            "friendly_name=TendaDLNA",
            "media_dir=/etc/upan",
            "db_dir=/var/cache/minidlna",
            "log_dir=/var/log",
            "inotify=no",
            "enable_tivo=no",
            "strict_dlna=yes",
            "notify_interval=700",
            "serial=12345678",
            "model_number=1",
        ] {
            assert!(conf.contains(expected), "missing {expected} in minidlna.conf");
        }
    }

    #[test]
    fn minidlna_does_not_overwrite_non_empty_argv() {
        let mut manifest = test_manifest(r#"["-f", "/custom.conf"]"#);
        apply(&mut manifest, "minidlna");

        let target = manifest.target_by_id("minidlna").unwrap();
        assert_eq!(target.argv, vec!["-f", "/custom.conf"]);
    }

    #[test]
    fn min_bootstrap_timeout_ms_values() {
        assert_eq!(min_bootstrap_timeout_ms("minidlna"), 120_000);
        assert_eq!(min_bootstrap_timeout_ms("httpd"), 0);
        assert_eq!(min_bootstrap_timeout_ms("vsftpd"), 0);
    }

    #[test]
    fn smbd_overrides_present() {
        assert_eq!(
            argv_override("smbd"),
            Some(vec![
                "-F".to_string(),
                "-S".to_string(),
                "-s".to_string(),
                "/etc_ro/smb.conf".to_string(),
            ])
        );
        let ops = extra_setup_ops("smbd");
        assert!(ops.contains(&RootfsSetupOp::mkdir("/tmp/samba/var/locks")));
        assert!(ops.contains(&RootfsSetupOp::mkdir("/tmp/samba/private")));
        assert!(ops.contains(&RootfsSetupOp::write("/var/log.samba", "")));
        assert!(!ops.contains(&RootfsSetupOp::mkdir("/etc/upan")));
    }

    #[test]
    fn dhcps_and_tenda_dhcpcd_overrides_apply_safely() {
        let root = std::env::temp_dir().join(format!("ff_dhcp_ovr_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(
            root.join("bin/dhcpcd"),
            b"\x7fELF...You must input cfm post msg value [-m wan1]\0",
        )
        .unwrap();
        std::fs::write(root.join("bin/dhcpcd_upstream"), b"\x7fELF...standard dhcpcd\0").unwrap();

        let json = format!(
            r#"{{
                "firmware_id": "test",
                "sha256": "0000",
                "uvf_root": {:?},
                "targets": [
                    {{
                        "id": "dhcps",
                        "binary_path": "/bin/dhcps",
                        "argv": [],
                        "arch": "arm",
                        "endianness": "little"
                    }},
                    {{
                        "id": "dhcpcd",
                        "binary_path": "/bin/dhcpcd",
                        "argv": ["eth0"],
                        "arch": "arm",
                        "endianness": "little"
                    }}
                ]
            }}"#,
            root.to_string_lossy()
        );
        let mut manifest: Manifest = serde_json::from_str(&json).unwrap();
        apply(&mut manifest, "dhcps");
        assert_eq!(
            manifest.target_by_id("dhcps").unwrap().argv,
            vec!["-d", "-p", "0", "-i", "br0", "-F", "192.168.1.100,192.168.1.200"]
        );

        apply(&mut manifest, "dhcpcd");
        assert_eq!(
            manifest.target_by_id("dhcpcd").unwrap().argv,
            vec!["-d", "-c", "/etc/wan1.ini", "-m", "wan1", "eth0"]
        );

        let mut upstream: Manifest = serde_json::from_str(&json.replace(r#""/bin/dhcpcd""#, r#""/bin/dhcpcd_upstream""#)).unwrap();
        apply(&mut upstream, "dhcpcd");
        assert_eq!(upstream.target_by_id("dhcpcd").unwrap().argv, vec!["eth0"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    fn temp_rootfs_with(name: &str, files: &[(&str, &[u8])]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        for (file, bytes) in files {
            std::fs::write(root.join("bin").join(file), bytes).unwrap();
        }
        root
    }

    #[test]
    fn resolve_daemon_id_identifies_renamed_binaries_by_signature() {
        let root = temp_rootfs_with(
            "ff_resolve_daemon_id_test",
            &[
                ("ssdp_mgr", b"\x7fELF...miniupnpd.c...\0"),
                ("lease_srv", b"\x7fELF...dnsmasq...version 2.52\0"),
                ("dnsmasq", b"\x7fELF...dnsmasq...version 2.80\0"),
                ("other2", b"\x7fELF...dnsmasq...version 2.80\0"),
                ("plain", b"\x7fELF...nothing to see\0"),
            ],
        );
        let r = Some(root.as_path());

        assert_eq!(resolve_daemon_id(r, "ssdp_mgr", "/bin/ssdp_mgr"), "miniupnpd");
        assert_eq!(resolve_daemon_id(r, "lease_srv", "/bin/lease_srv"), "dhcps");
        assert_eq!(resolve_daemon_id(r, "dnsmasq", "/bin/dnsmasq"), "dnsmasq");
        assert_eq!(resolve_daemon_id(r, "other2", "/bin/other2"), "other2");
        assert_eq!(resolve_daemon_id(r, "plain", "/bin/plain"), "plain");
        assert_eq!(resolve_daemon_id(r, "missing", "/bin/missing"), "missing");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn renamed_tenda_dhcps_keeps_argv_and_setup_ops_through_apply() {
        let root = temp_rootfs_with(
            "ff_renamed_dhcps_apply_test",
            &[("lease_srv", b"\x7fELF...dnsmasq...version 2.52\0")],
        );
        let json = format!(
            r#"{{
                "firmware_id": "test",
                "sha256": "0000",
                "uvf_root": {:?},
                "targets": [
                    {{
                        "id": "lease_srv",
                        "binary_path": "/bin/lease_srv",
                        "argv": [],
                        "arch": "arm",
                        "endianness": "little"
                    }}
                ]
            }}"#,
            root.to_string_lossy()
        );
        let mut manifest: Manifest = serde_json::from_str(&json).unwrap();
        apply(&mut manifest, "lease_srv");

        assert_eq!(
            manifest.target_by_id("lease_srv").unwrap().argv,
            vec!["-d", "-p", "0", "-i", "br0", "-F", "192.168.1.100,192.168.1.200"]
        );
        assert!(manifest
            .rootfs_setup_ops
            .contains(&RootfsSetupOp::write("/etc/dhcps.leases", "")));

        let _ = std::fs::remove_dir_all(&root);
    }
}
