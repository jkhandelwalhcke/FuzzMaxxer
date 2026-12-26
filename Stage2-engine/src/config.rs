use serde::de::{self, Deserializer};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub rva_convention: Option<String>,
    pub firmware_id: String,
    pub sha256: String,
    #[serde(default)]
    pub uvf_root: Option<String>,
    #[serde(default)]
    pub nvram_defaults_path: Option<String>,
    #[serde(default)]
    pub diff_targets_path: Option<String>,
    #[serde(default)]
    pub rootfs_setup_ops: Vec<RootfsSetupOp>,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RootfsSetupOp {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub src: Option<String>,
    #[serde(default)]
    pub dst: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub link_path: Option<String>,
    #[serde(default)]
    pub symbolic: Option<bool>,
    #[serde(default)]
    pub fstype: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub options: Option<String>,
    #[serde(default)]
    pub all: Option<bool>,
    #[serde(default)]
    pub source_script: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

impl RootfsSetupOp {
    pub fn mkdir(path: &str) -> Self {
        Self {
            op: "mkdir".to_string(),
            path: Some(path.to_string()),
            src: None,
            dst: None,
            target: None,
            link_path: None,
            symbolic: None,
            fstype: None,
            source: None,
            options: None,
            all: None,
            source_script: None,
            content: None,
        }
    }

    pub fn write(path: &str, content: &str) -> Self {
        Self {
            op: "write".to_string(),
            path: Some(path.to_string()),
            content: Some(content.to_string()),
            ..Self::mkdir(path)
        }
    }

    pub fn append(path: &str, content: &str) -> Self {
        Self {
            op: "append".to_string(),
            ..Self::write(path, content)
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SeamConfig {
    pub symbol: String,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub start_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub end_rva: Option<u64>,
    #[serde(default)]
    pub module_path: Option<String>,
    #[serde(default)]
    pub resolves_in: Option<String>,
    #[serde(default)]
    pub reachability_node_id: Option<String>,
    #[serde(default)]
    pub input_ptr_reg: Option<String>,
    #[serde(default)]
    pub input_len_reg: Option<String>,
    #[serde(default)]
    pub input_stack_offset: Option<i64>,
    #[serde(default)]
    pub max_input_len: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllocatorHooks {
    pub confidence: String,
    #[serde(default)]
    pub hook_target: Option<String>,
    #[serde(default)]
    pub libc_path: Option<String>,
    #[serde(default)]
    pub module_path: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub malloc_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub calloc_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub realloc_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub free_rva: Option<u64>,
}

impl AllocatorHooks {
    pub fn is_usable(&self) -> bool {
        self.confidence != "unresolved" && self.malloc_rva.is_some() && self.free_rva.is_some()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvramHooks {
    #[serde(default)]
    pub module_path: Option<String>,
    #[serde(default)]
    pub resolves_in: Option<String>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_get_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_safe_get_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_default_get_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_get_int_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_set_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_match_rva: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub nvram_unset_rva: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct CgiConfig {
    #[serde(default)]
    pub entry_argv0: Option<String>,
    #[serde(default)]
    pub fuzzable_envp_keys: Vec<String>,
    #[serde(default)]
    pub max_envp_value_len: Option<usize>,
    #[serde(default)]
    pub stdin_fuzzable: bool,
    #[serde(default)]
    pub max_stdin_len: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfig {
    pub id: String,
    pub binary_path: String,
    #[serde(default)]
    pub binary_sha256: Option<String>,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub argv0_aliases: Vec<String>,
    #[serde(default)]
    pub target_library: Option<String>,
    pub arch: String,
    pub endianness: String,
    #[serde(default)]
    pub bits: Option<u8>,
    #[serde(default)]
    pub abi: Option<String>,
    #[serde(default)]
    pub qemu_cpu: Option<String>,
    #[serde(default)]
    pub is_pie: bool,
    #[serde(default, deserialize_with = "de_opt_hex_u64")]
    pub static_base: Option<u64>,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default)]
    pub libc_flavor: Option<String>,
    #[serde(default)]
    pub pt_interp: Option<String>,
    #[serde(default)]
    pub resolved_ld_paths: Vec<String>,
    #[serde(default)]
    pub is_multithreaded: bool,
    #[serde(default)]
    pub surfaces: Vec<String>,
    #[serde(default)]
    pub harness_mode: Option<String>,
    #[serde(default)]
    pub snapshot_trigger: Option<String>,
    #[serde(default)]
    pub candidate_seams: Vec<SeamConfig>,
    #[serde(default)]
    pub allocator_hooks: Option<AllocatorHooks>,
    #[serde(default)]
    pub nvram_hooks: Option<NvramHooks>,
    #[serde(default)]
    pub cgi_config: Option<CgiConfig>,
    #[serde(default)]
    pub dict_path: Option<String>,
    #[serde(default)]
    pub seeds_dir: Option<String>,
    #[serde(default, deserialize_with = "de_vec_hex_u64")]
    pub diff_priority_rvas: Vec<u64>,
    #[serde(default)]
    pub priority_score: Option<f64>,
    #[serde(default)]
    pub inherited_listen_fd: Option<i64>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed reading manifest {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("Failed parsing manifest {}: {e}", path.display()))
    }

    pub fn target_by_id(&self, id: &str) -> Result<&TargetConfig, String> {
        self.targets
            .iter()
            .find(|t| t.id == id)
            .ok_or_else(|| format!("Target id '{id}' not found in manifest"))
    }

    pub fn load_nvram_defaults(&self) -> HashMap<String, String> {
        let Some(ref path) = self.nvram_defaults_path else {
            return HashMap::new();
        };
        match fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                eprintln!("[config][warn] failed parsing nvram_defaults_path '{path}': {e}");
                HashMap::new()
            }),
            Err(e) => {
                eprintln!(
                    "[config][warn] nvram_defaults_path '{path}' unreadable ({e}); using empty defaults"
                );
                HashMap::new()
            }
        }
    }
}

impl TargetConfig {
    #[inline]
    pub fn rebase_rva(&self, live_load_base: u64, rva: u64) -> u64 {
        if self.is_pie {
            live_load_base.wrapping_add(rva)
        } else {
            self.static_base.unwrap_or(0).wrapping_add(rva)
        }
    }

    pub fn build_ld_library_path(&self, uvf_root: &str) -> String {
        let root = uvf_root.trim_end_matches('/');
        self.resolved_ld_paths
            .iter()
            .map(|p| format!("{root}/{}", p.trim_start_matches('/')))
            .collect::<Vec<_>>()
            .join(":")
    }
}

fn parse_hex(s: &str) -> Result<u64, String> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| format!("Expected 0x-prefixed hex, got '{s}'"))?;
    u64::from_str_radix(trimmed, 16).map_err(|e| format!("Invalid hex '{s}': {e}"))
}

fn de_opt_hex_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let opt = Option::<String>::deserialize(d)?;
    opt.map(|s| parse_hex(&s).map_err(de::Error::custom)).transpose()
}

fn de_vec_hex_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
    let opt = Option::<Vec<String>>::deserialize(d)?;
    opt.unwrap_or_default()
        .into_iter()
        .map(|s| parse_hex(&s).map_err(de::Error::custom))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_contract_manifest_example() {
        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../contracts/stage1-recon/manifest.example.json");
        let manifest = Manifest::load(&manifest_path)
            .expect("contracts/stage1-recon/manifest.example.json should parse cleanly");

        assert_eq!(manifest.schema_version, "1.0");
        assert_eq!(
            manifest.rva_convention.as_deref(),
            Some("elf_image_base_relative")
        );
        assert_eq!(manifest.firmware_id, "target_v1.2.bin");
        assert_eq!(
            manifest.uvf_root.as_deref(),
            Some("/output/work/uvf/rootfs")
        );
        assert_eq!(
            manifest.nvram_defaults_path.as_deref(),
            Some("/output/work/recon/nvram_defaults.json")
        );
        assert_eq!(manifest.rootfs_setup_ops.len(), 3);
        assert_eq!(manifest.rootfs_setup_ops[0].op, "mkdir");
        assert_eq!(
            manifest.rootfs_setup_ops[0].path.as_deref(),
            Some("/var/etc")
        );
        assert_eq!(manifest.rootfs_setup_ops[1].op, "cp");
        assert_eq!(
            manifest.rootfs_setup_ops[1].src.as_deref(),
            Some("/etc_ro/webroot")
        );
        assert_eq!(
            manifest.rootfs_setup_ops[1].dst.as_deref(),
            Some("/var/webroot")
        );
        assert_eq!(manifest.rootfs_setup_ops[2].op, "symlink");
        assert_eq!(manifest.rootfs_setup_ops[2].target.as_deref(), Some("/tmp"));
        assert_eq!(
            manifest.rootfs_setup_ops[2].link_path.as_deref(),
            Some("/var/tmp")
        );

        let target = manifest
            .target_by_id("svc_httpd")
            .expect("svc_httpd target should exist");
        assert_eq!(target.binary_path, "/usr/sbin/httpd");
        assert_eq!(target.binary_sha256, None);
        assert_eq!(target.argv, vec!["-f", "/etc/httpd.conf"]);
        assert_eq!(target.argv0_aliases, vec!["httpd"]);
        assert_eq!(
            target.target_library.as_deref(),
            Some("/usr/lib/libshared.so")
        );
        assert_eq!(target.arch, "arm");
        assert_eq!(target.endianness, "little");
        assert_eq!(target.bits, Some(32));
        assert_eq!(target.abi.as_deref(), Some("eabi_soft"));
        assert!(!target.is_pie);
        assert_eq!(target.static_base, Some(0x8000));
        assert!(!target.is_static);
        assert_eq!(target.libc_flavor.as_deref(), Some("uclibc"));
        assert_eq!(target.pt_interp.as_deref(), Some("/lib/ld-uClibc.so.0"));
        assert_eq!(target.resolved_ld_paths, vec!["/lib", "/usr/lib"]);
        assert_eq!(target.surfaces, vec!["socket_tcp", "nvram", "cgi"]);
        assert_eq!(
            target.harness_mode.as_deref(),
            Some("daemon_boundary_snapshot")
        );
        assert_eq!(
            target.snapshot_trigger.as_deref(),
            Some("first_recv_return")
        );

        assert_eq!(target.candidate_seams.len(), 1);
        let seam = &target.candidate_seams[0];
        assert_eq!(seam.symbol, "handle_request");
        assert_eq!(seam.start_rva, Some(0x12340));
        assert_eq!(seam.end_rva, Some(0x12890));
        assert_eq!(seam.resolves_in.as_deref(), Some("binary_path"));
        assert_eq!(
            seam.reachability_node_id.as_deref(),
            Some("bin:/usr/sbin/httpd!handle_request")
        );
        assert_eq!(seam.input_ptr_reg.as_deref(), Some("r0"));
        assert_eq!(seam.input_len_reg.as_deref(), Some("r1"));
        assert_eq!(seam.input_stack_offset, None);
        assert_eq!(seam.max_input_len, Some(4096));

        let alloc = target
            .allocator_hooks
            .as_ref()
            .expect("allocator_hooks should be present");
        assert!(alloc.is_usable());
        assert_eq!(alloc.confidence, "high_plt");
        assert_eq!(alloc.hook_target.as_deref(), Some("binary_plt"));
        assert_eq!(alloc.libc_path.as_deref(), Some("/lib/libc.so.0"));
        assert_eq!(alloc.malloc_rva, Some(0x01100));
        assert_eq!(alloc.calloc_rva, Some(0x01180));
        assert_eq!(alloc.realloc_rva, Some(0x01210));
        assert_eq!(alloc.free_rva, Some(0x01280));

        let cgi = target
            .cgi_config
            .as_ref()
            .expect("cgi_config should be present");
        assert_eq!(cgi.entry_argv0.as_deref(), Some("httpd"));
        assert_eq!(
            cgi.fuzzable_envp_keys,
            vec![
                "REQUEST_METHOD",
                "QUERY_STRING",
                "HTTP_COOKIE",
                "CONTENT_LENGTH"
            ]
        );
        assert_eq!(cgi.max_envp_value_len, Some(4096));
        assert!(cgi.stdin_fuzzable);
        assert_eq!(cgi.max_stdin_len, Some(8192));

        assert_eq!(target.rebase_rva(0x4000_0000, 0x12340), 0x8000 + 0x12340);
    }

    #[test]
    fn parses_stage1_nullable_and_stripped_manifest() {
        let json = r#"{
            "schema_version": "1.0",
            "rva_convention": "elf_image_base_relative",
            "firmware_id": "ac15.bin",
            "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "uvf_root": null,
            "nvram_defaults_path": null,
            "rootfs_setup_ops": [
                {
                    "op": "mount",
                    "fstype": "ramfs",
                    "source": "none",
                    "target": "/var",
                    "options": null,
                    "source_script": "/etc_ro/rcS"
                },
                {
                    "op": "copy",
                    "src": "/etc_ro/*",
                    "dst": "/etc/",
                    "source_script": "/etc_ro/rcS"
                },
                {
                    "op": "symlink",
                    "target": "/tmp",
                    "link_path": "/var/tmp",
                    "symbolic": true,
                    "source_script": "/etc_ro/rcS"
                }
            ],
            "targets": [
                {
                    "id": "stripped_lib",
                    "binary_path": "/lib/libshared.so",
                    "argv": [],
                    "argv0_aliases": ["libshared.so"],
                    "target_library": null,
                    "arch": "arm",
                    "endianness": "little",
                    "bits": 32,
                    "abi": null,
                    "qemu_cpu": null,
                    "is_pie": true,
                    "static_base": null,
                    "is_static": false,
                    "libc_flavor": "unknown",
                    "pt_interp": null,
                    "resolved_ld_paths": ["/lib", "/usr/lib"],
                    "surfaces": [],
                    "harness_mode": null,
                    "snapshot_trigger": null,
                    "candidate_seams": [
                        {
                            "symbol": "ingress_recv",
                            "start_rva": null,
                            "end_rva": null,
                            "resolves_in": "binary_path",
                            "reachability_node_id": "bin:/lib/libshared.so!ingress_recv",
                            "input_ptr_reg": "r1",
                            "input_len_reg": "r0",
                            "input_stack_offset": null,
                            "max_input_len": 4096
                        }
                    ],
                    "allocator_hooks": {
                        "confidence": "unresolved",
                        "hook_target": null,
                        "libc_path": null,
                        "malloc_rva": null,
                        "calloc_rva": null,
                        "realloc_rva": null,
                        "free_rva": null
                    },
                    "dict_path": "/output/work/recon/dicts/stripped_lib.dict",
                    "seeds_dir": "/output/work/recon/seeds/stripped_lib/",
                    "diff_priority_rvas": []
                }
            ]
        }"#;

        let manifest: Manifest =
            serde_json::from_str(json).expect("nullable Stage-1 manifest should parse cleanly");
        assert_eq!(manifest.uvf_root, None);
        assert_eq!(manifest.rootfs_setup_ops.len(), 3);
        assert_eq!(manifest.rootfs_setup_ops[0].op, "mount");
        assert_eq!(manifest.rootfs_setup_ops[1].op, "copy");

        let target = manifest.target_by_id("stripped_lib").unwrap();
        assert_eq!(target.abi, None);
        assert_eq!(target.qemu_cpu, None);
        assert_eq!(target.static_base, None);
        assert_eq!(target.harness_mode, None);
        assert_eq!(target.snapshot_trigger, None);
        assert_eq!(target.cgi_config, None);
        assert_eq!(target.candidate_seams[0].start_rva, None);
        assert_eq!(target.candidate_seams[0].end_rva, None);
        assert!(!target.allocator_hooks.as_ref().unwrap().is_usable());
        assert_eq!(target.rebase_rva(0x7600_0000, 0x1000), 0x7600_1000);
    }
}
