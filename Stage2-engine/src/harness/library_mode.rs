use crate::config::TargetConfig;
use crate::syscalls::syscall_nr::Arch;
use std::path::{Path, PathBuf};

pub const FFTR_IOCTL_MAGIC: u64 = 0x4646_5452;
pub const FFTR_META_MAGIC: u64 = 0x4646_5452_5F4D_4554;

#[derive(Debug, Clone, Copy)]
pub struct TrampolineMeta {
    pub buf_ptr: u64,
    pub max_len: usize,
    pub fn_ptr: u64,
    pub lib_base: u64,
}

impl TrampolineMeta {
    pub fn decode(raw: &[u8; 40], le: bool) -> Option<Self> {
        let rd = |off: usize| -> u64 {
            let s = [
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ];
            if le {
                u64::from_le_bytes(s)
            } else {
                u64::from_be_bytes(s)
            }
        };
        let magic = rd(0);
        if magic != FFTR_META_MAGIC {
            return None;
        }
        Some(Self {
            buf_ptr: rd(8),
            max_len: rd(16) as usize,
            fn_ptr: rd(24),
            lib_base: rd(32),
        })
    }
}

pub fn uses_dlopen_trampoline(target: &TargetConfig) -> bool {
    match target.harness_mode.as_deref() {
        Some("library_dlopen_trampoline") | Some("library_trampoline") | Some("library_harness") => {
            true
        }
        Some("library_callsite_snapshot")
        | Some("daemon_boundary_snapshot")
        | Some("cgi")
        | Some("cgi_envp_stdin") => false,
        _ => target.binary_path.ends_with(".so") || target.binary_path.contains(".so."),
    }
}

pub fn uses_callsite_library_seam(target: &TargetConfig) -> bool {
    if uses_dlopen_trampoline(target) {
        return false;
    }
    if matches!(
        target.harness_mode.as_deref(),
        Some("daemon_boundary_snapshot") | Some("cgi") | Some("cgi_envp_stdin")
    ) {
        return false;
    }
    target.harness_mode.as_deref() == Some("library_callsite_snapshot")
        || target.target_library.is_some()
        || target.candidate_seams.iter().any(|s| {
            s.module_path.is_some()
                || s.resolves_in.as_deref() == Some("target_library")
        })
}

pub fn uses_cgi_mode(target: &TargetConfig) -> bool {
    match target.harness_mode.as_deref() {
        Some("cgi") | Some("cgi_envp_stdin") => true,
        Some(_) => false,
        None => target.cgi_config.is_some(),
    }
}

pub fn trampoline_arch_suffix(arch: Arch) -> &'static str {
    crate::syscalls::syscall_nr::arch_token(arch)
}

pub fn find_trampoline_binary(arch: Arch) -> Result<PathBuf, String> {
    let suffix = trampoline_arch_suffix(arch);
    let file_name = format!("dlopen_trampoline_{suffix}");

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&file_name));
            candidates.push(dir.join("shims").join(&file_name));
        }
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("shims").join(&file_name));
    candidates.push(Path::new("shims").join(&file_name));

    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(format!(
        "Mode B trampoline '{file_name}' not found (run `make -C shims`). Checked: {}",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

pub fn trampoline_lib_and_spec(target: &TargetConfig) -> Result<(String, String), String> {
    let lib_path = target
        .target_library
        .clone()
        .unwrap_or_else(|| target.binary_path.clone());

    let spec = if let Some(seam) = target.candidate_seams.first() {
        if let Some(rva) = seam.start_rva {
            if seam.symbol.is_empty() || seam.symbol.starts_with("sub_") || seam.symbol.starts_with("FUN_") {
                format!("rva:0x{rva:x}")
            } else {
                seam.symbol.clone()
            }
        } else {
            seam.symbol.clone()
        }
    } else {
        return Err(format!(
            "Mode B dlopen trampoline target '{}' requires at least one candidate_seam",
            target.id
        ));
    };

    Ok((lib_path, spec))
}
