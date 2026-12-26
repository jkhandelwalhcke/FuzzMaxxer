use crate::config::{CgiConfig, Manifest, RootfsSetupOp};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs as unix_fs;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
const FICLONE: libc::c_ulong = 0x4004_9409;

const IMMUTABLE_HARDLINK_DIRS: &[&str] = &[
    "bin",
    "sbin",
    "usr",
    "lib",
    "lib64",
    "etc_ro",
    "webroot_ro",
];

pub fn resolve_uvf_confined(uvf_root: &Path, guest_path: &str) -> Result<PathBuf, String> {
    let root = fs::canonicalize(uvf_root)
        .map_err(|e| format!("Failed canonicalizing uvf_root {}: {e}", uvf_root.display()))?;

    let mut cur = root.clone();
    let mut hops = 0usize;
    let mut stack: Vec<PathBuf> = vec![PathBuf::from(guest_path.trim_start_matches('/'))];

    while let Some(rel) = stack.pop() {
        let mut comps = rel.components();
        while let Some(comp) = comps.next() {
            match comp {
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    if cur != root {
                        cur.pop();
                    }
                }
                Component::Normal(part) => {
                    cur.push(part);
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            hops += 1;
                            if hops > 32 {
                                return Err(format!("Symlink loop resolving '{guest_path}'"));
                            }
                            let target = fs::read_link(&cur)
                                .map_err(|e| format!("read_link {}: {e}", cur.display()))?;
                            let remainder = comps.as_path();
                            if target.is_absolute() {
                                cur = root.clone();
                                let base = target.strip_prefix("/").unwrap_or(&target);
                                stack.push(base.join(remainder));
                            } else {
                                cur.pop();
                                stack.push(target.join(remainder));
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    if !cur.starts_with(&root) {
        return Err(format!("Path '{guest_path}' escaped uvf_root"));
    }
    Ok(cur)
}

fn is_kernel_pseudo_target(target: &Path) -> bool {
    let s = target.to_string_lossy();
    let trimmed = s.trim_start_matches('/');
    ["proc", "dev", "sys"].iter().any(|&p| {
        trimmed == p || (trimmed.starts_with(p) && trimmed.as_bytes().get(p.len()) == Some(&b'/'))
    })
}

fn materialize_pseudo_dirs(
    root: &Path,
    guest_path: &str,
    include_last: bool,
) -> Result<(), String> {
    let rel = guest_path.trim_start_matches('/');
    let parts: Vec<std::ffi::OsString> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Ok(());
    }
    let limit = if include_last {
        parts.len()
    } else {
        parts.len() - 1
    };

    let mut cur = root.to_path_buf();
    for part in parts.iter().take(limit) {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&cur)
                    .map_err(|e| format!("read_link {}: {e}", cur.display()))?;
                if target.is_absolute() && is_kernel_pseudo_target(&target) {
                    fs::remove_file(&cur)
                        .map_err(|e| format!("rm placeholder {}: {e}", cur.display()))?;
                    fs::create_dir_all(&cur)
                        .map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
                } else {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn rewrite_absolute_symlink_target(overlay_root: &Path, link_path: &Path, target: &Path) -> PathBuf {
    let mut norm_comps = Vec::new();
    for comp in target.components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                norm_comps.pop();
            }
            Component::Normal(c) => norm_comps.push(c.to_os_string()),
        }
    }
    let rel_parent = link_path
        .parent()
        .and_then(|p| p.strip_prefix(overlay_root).ok())
        .unwrap_or_else(|| Path::new(""));
    let depth = rel_parent
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    let mut rel_target = PathBuf::new();
    for _ in 0..depth {
        rel_target.push("..");
    }
    for c in norm_comps {
        rel_target.push(c);
    }
    if rel_target.as_os_str().is_empty() {
        rel_target.push(".");
    }
    rel_target
}

fn rewrite_absolute_symlinks_in_dir(overlay_root: &Path, dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("readdir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("direntry: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| format!("readlink {}: {e}", path.display()))?;
            if target.is_absolute() && !is_kernel_pseudo_target(&target) {
                let rel_target = rewrite_absolute_symlink_target(overlay_root, &path, &target);
                let _ = fs::remove_file(&path);
                unix_fs::symlink(&rel_target, &path)
                    .map_err(|e| format!("symlink {}: {e}", path.display()))?;
            }
        } else if meta.is_dir() {
            rewrite_absolute_symlinks_in_dir(overlay_root, &path)?;
        }
    }
    Ok(())
}

struct FastCopyState {
    ficlone_ok: bool,
    hardlink_ok: bool,
}

impl Default for FastCopyState {
    fn default() -> Self {
        Self {
            ficlone_ok: cfg!(target_os = "linux"),
            hardlink_ok: true,
        }
    }
}

fn fast_copy_file(
    src: &Path,
    dst: &Path,
    meta: &fs::Metadata,
    allow_hardlink: bool,
    state: &mut FastCopyState,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if state.ficlone_ok {
        if let Ok(src_file) = fs::File::open(src) {
            let _ = fs::remove_file(dst);
            if let Ok(dst_file) = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(dst)
            {
                let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
                if rc == 0 {
                    drop(dst_file);
                    let _ = fs::set_permissions(dst, meta.permissions());
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                drop(dst_file);
                let _ = fs::remove_file(dst);
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EOPNOTSUPP)
                        | Some(libc::EXDEV)
                        | Some(libc::EINVAL)
                        | Some(libc::ENOSYS)
                        | Some(libc::ENOTTY)
                ) {
                    state.ficlone_ok = false;
                }
            }
        }
    }

    if allow_hardlink && state.hardlink_ok {
        let _ = fs::remove_file(dst);
        match fs::hard_link(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EXDEV) | Some(libc::EOPNOTSUPP) | Some(libc::EPERM)
                ) {
                    state.hardlink_ok = false;
                }
            }
        }
    }

    fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    Ok(())
}

fn copy_tree_inner(
    overlay_root: Option<&Path>,
    src: &Path,
    dst: &Path,
    allow_hardlink: bool,
    is_root: bool,
    state: &mut FastCopyState,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("stat {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        let mut target =
            fs::read_link(src).map_err(|e| format!("readlink {}: {e}", src.display()))?;
        if let Some(ov) = overlay_root {
            if target.is_absolute() && !is_kernel_pseudo_target(&target) {
                target = rewrite_absolute_symlink_target(ov, dst, &target);
            }
        }
        let _ = fs::remove_file(dst);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        unix_fs::symlink(target, dst)
            .map_err(|e| format!("symlink {}: {e}", dst.display()))?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
            let entry = entry.map_err(|e| format!("direntry: {e}"))?;
            let name = entry.file_name();
            let child_hardlink = if is_root {
                name.to_str()
                    .map(|s| IMMUTABLE_HARDLINK_DIRS.contains(&s))
                    .unwrap_or(false)
            } else {
                allow_hardlink
            };
            copy_tree_inner(
                overlay_root,
                &entry.path(),
                &dst.join(&name),
                child_hardlink,
                false,
                state,
            )?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fast_copy_file(src, dst, &meta, allow_hardlink, state)
}

fn copy_tree_confined(src: &Path, dst: &Path) -> Result<(), String> {
    let mut state = FastCopyState::default();
    copy_tree_inner(None, src, dst, false, false, &mut state)
}

fn copy_tree_overlay(src: &Path, overlay_root: &Path) -> Result<(), String> {
    let mut state = FastCopyState::default();
    copy_tree_inner(Some(overlay_root), src, overlay_root, false, true, &mut state)
}

fn apply_setup_op(work_root: &Path, op: &RootfsSetupOp) -> Result<(), String> {
    match op.op.as_str() {
        "mkdir" => {
            if let Some(ref p) = op.path.as_ref().or(op.target.as_ref()) {
                materialize_pseudo_dirs(work_root, p, true)?;
                let resolved = resolve_uvf_confined(work_root, p)?;
                fs::create_dir_all(&resolved)
                    .map_err(|e| format!("mkdir {}: {e}", resolved.display()))?;
            }
        }
        "mount" => {
            if let Some(ref target) = op.target.as_ref().or(op.path.as_ref()) {
                materialize_pseudo_dirs(work_root, target, true)?;
                let resolved = resolve_uvf_confined(work_root, target)?;
                fs::create_dir_all(&resolved)
                    .map_err(|e| format!("mount mkdir {}: {e}", resolved.display()))?;
            }
        }
        "cp" | "copy" => {
            let (Some(ref src_g), Some(ref dst_g)) = (op.src.as_ref(), op.dst.as_ref()) else {
                return Ok(());
            };
            materialize_pseudo_dirs(work_root, dst_g, false)?;
            let dst_base = resolve_uvf_confined(work_root, dst_g)?;
            if let Some(prefix) = src_g.strip_suffix("/*") {
                let src_dir = resolve_uvf_confined(work_root, prefix)?;
                if src_dir.is_dir() {
                    fs::create_dir_all(&dst_base)
                        .map_err(|e| format!("mkdir {}: {e}", dst_base.display()))?;
                    let mut cp_state = FastCopyState::default();
                    for entry in fs::read_dir(&src_dir)
                        .map_err(|e| format!("readdir {}: {e}", src_dir.display()))?
                    {
                        let entry = entry.map_err(|e| format!("direntry: {e}"))?;
                        copy_tree_inner(
                            Some(work_root),
                            &entry.path(),
                            &dst_base.join(entry.file_name()),
                            false,
                            false,
                            &mut cp_state,
                        )?;
                    }
                }
            } else {
                let src_path = resolve_uvf_confined(work_root, src_g)?;
                if src_path.exists() || fs::symlink_metadata(&src_path).is_ok() {
                    let target_dst = if dst_g.ends_with('/') || dst_base.is_dir() {
                        match src_path.file_name() {
                            Some(name) => dst_base.join(name),
                            None => dst_base,
                        }
                    } else {
                        dst_base
                    };
                    let mut cp_state = FastCopyState::default();
                    copy_tree_inner(
                        Some(work_root),
                        &src_path,
                        &target_dst,
                        false,
                        false,
                        &mut cp_state,
                    )?;
                }
            }
        }
        "write" => {
            if let (Some(ref p), Some(ref content)) = (op.path.as_ref(), op.content.as_ref()) {
                materialize_pseudo_dirs(work_root, p, false)?;
                let resolved = resolve_uvf_confined(work_root, p)?;
                if let Some(parent) = resolved.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                }
                let _ = fs::remove_file(&resolved);
                fs::write(&resolved, content)
                    .map_err(|e| format!("write {}: {e}", resolved.display()))?;
            }
        }
        "append" => {
            if let (Some(ref p), Some(ref content)) = (op.path.as_ref(), op.content.as_ref()) {
                materialize_pseudo_dirs(work_root, p, false)?;
                let resolved = resolve_uvf_confined(work_root, p)?;
                if let Some(parent) = resolved.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                }
                let mut existing = fs::read(&resolved).unwrap_or_default();
                if !existing.is_empty() && !existing.ends_with(b"\n") {
                    existing.push(b'\n');
                }
                existing.extend_from_slice(content.as_bytes());
                let _ = fs::remove_file(&resolved);
                fs::write(&resolved, existing)
                    .map_err(|e| format!("append {}: {e}", resolved.display()))?;
            }
        }
        "symlink" => {
            if let (Some(ref target), Some(ref link_path)) = (&op.target, &op.link_path) {
                materialize_pseudo_dirs(work_root, link_path, false)?;
                let resolved_link = resolve_uvf_confined(work_root, link_path)?;
                if let Some(parent) = resolved_link.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::remove_file(&resolved_link);
                let link_target = {
                    let tp = Path::new(target);
                    if tp.is_absolute() && !is_kernel_pseudo_target(tp) {
                        rewrite_absolute_symlink_target(work_root, &resolved_link, tp)
                    } else {
                        tp.to_path_buf()
                    }
                };
                unix_fs::symlink(&link_target, &resolved_link)
                    .map_err(|e| format!("symlink {}: {e}", resolved_link.display()))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct EffectiveUvfRoot {
    root: Option<PathBuf>,
    owned_overlay: Option<PathBuf>,
}

impl EffectiveUvfRoot {
    pub fn to_path_buf(&self) -> Option<PathBuf> {
        self.root.clone()
    }
    pub fn as_deref(&self) -> Option<&Path> {
        self.root.as_deref()
    }
    pub fn owned_overlay_path(&self) -> Option<&Path> {
        self.owned_overlay.as_deref()
    }
}

impl Drop for EffectiveUvfRoot {
    fn drop(&mut self) {
        cleanup_overlay_dir(self.owned_overlay.as_deref());
    }
}

pub fn sweep_stale_overlays(work_parent: &Path) {
    if std::env::var_os("FIRMFUZZ_DEBUG_KEEP_OVERLAY").is_some() || !Path::new("/proc").is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(work_parent) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(pid_str) = name_str.strip_prefix("uvf_overlay_") else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        if !proc_dir.exists() && entry.path().is_dir() {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

pub fn prepare_effective_uvf_root(
    manifest: &Manifest,
    work_parent: &Path,
) -> Result<EffectiveUvfRoot, String> {
    let Some(ref raw_root) = manifest.uvf_root else {
        return Ok(EffectiveUvfRoot::default());
    };
    let root_path = Path::new(raw_root);
    if !root_path.is_dir() {
        return Err(format!(
            "manifest uvf_root does not exist on disk: '{}' \
             (if running Stage-1 bare-metal, set STAGE1_MANIFEST_ROOT to the output dir)",
            root_path.display()
        ));
    }
    if manifest.rootfs_setup_ops.is_empty() {
        return Ok(EffectiveUvfRoot {
            root: Some(root_path.to_path_buf()),
            owned_overlay: None,
        });
    }

    sweep_stale_overlays(work_parent);
    let overlay = work_parent.join(format!("uvf_overlay_{}", std::process::id()));
    if overlay.exists() {
        let _ = fs::remove_dir_all(&overlay);
    }
    copy_tree_overlay(root_path, &overlay)?;
    for op in &manifest.rootfs_setup_ops {
        if let Err(err) = apply_setup_op(&overlay, op) {
            eprintln!("[rootfs] non-fatal setup op '{}' warning: {err}", op.op);
        }
    }
    Ok(EffectiveUvfRoot {
        root: Some(overlay.clone()),
        owned_overlay: Some(overlay),
    })
}

pub fn prepare_effective_uvf_root_with_override(
    manifest: &Manifest,
    work_parent: &Path,
    override_root: Option<&Path>,
) -> Result<EffectiveUvfRoot, String> {
    if let Some(ov) = override_root {
        if !ov.is_dir() {
            return Err(format!(
                "uvf overlay override is not a directory: {}",
                ov.display()
            ));
        }
        return Ok(EffectiveUvfRoot {
            root: Some(ov.to_path_buf()),
            owned_overlay: None,
        });
    }
    prepare_effective_uvf_root(manifest, work_parent)
}

pub fn cleanup_overlay_dir(overlay: Option<&Path>) {
    if std::env::var_os("FIRMFUZZ_DEBUG_KEEP_OVERLAY").is_some() {
        return;
    }
    if let Some(dir) = overlay {
        let _ = fs::remove_dir_all(dir);
    }
}

#[derive(Debug, Clone)]
pub struct CgiEnvSlot {
    pub key: String,
    pub val_addr: u64,
    pub max_val_len: usize,
    pub marker: String,
}

#[derive(Debug, Clone)]
pub struct CgiEnvPlan {
    pub slots: Vec<CgiEnvSlot>,
    pub stdin_fuzzable: bool,
    pub max_stdin_len: usize,
}

impl CgiEnvPlan {
    pub fn from_config(cfg: &CgiConfig) -> Self {
        let max_val_len = cfg.max_envp_value_len.unwrap_or(512).clamp(32, 8192);
        let max_stdin_len = cfg.max_stdin_len.unwrap_or(8192).clamp(64, 65536);
        let mut slots = Vec::new();
        for (idx, key) in cfg.fuzzable_envp_keys.iter().enumerate() {
            let prefix = format!("__FFENV_{idx:02}__");
            let pad_len = max_val_len.saturating_sub(prefix.len());
            let marker = format!("{prefix}{}", "_".repeat(pad_len));
            slots.push(CgiEnvSlot {
                key: key.clone(),
                val_addr: 0,
                max_val_len,
                marker,
            });
        }
        Self {
            slots,
            stdin_fuzzable: cfg.stdin_fuzzable,
            max_stdin_len,
        }
    }

    pub fn qemu_env_pairs(&self) -> Vec<String> {
        self.slots
            .iter()
            .map(|s| format!("{}={}", s.key, s.marker))
            .collect()
    }

    pub fn partition_payload(&self, input: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut env_keys_needing_input: Vec<usize> = Vec::new();
        let mut content_len_idx: Option<usize> = None;
        for (i, s) in self.slots.iter().enumerate() {
            if s.key == "CONTENT_LENGTH" {
                content_len_idx = Some(i);
            } else {
                env_keys_needing_input.push(i);
            }
        }

        let mut env_vals = vec![Vec::new(); self.slots.len()];
        let parts: Vec<&[u8]> = input.split(|&b| b == 0).collect();

        let mut stdin_bytes = Vec::new();
        if parts.len() > 1 {
            for (slot_pos, &slot_idx) in env_keys_needing_input.iter().enumerate() {
                if let Some(chunk) = parts.get(slot_pos) {
                    let cap = self.slots[slot_idx].max_val_len;
                    env_vals[slot_idx] = chunk[..chunk.len().min(cap)].to_vec();
                }
            }
            if self.stdin_fuzzable && parts.len() > env_keys_needing_input.len() {
                let tail_start = env_keys_needing_input.len();
                let joined: Vec<u8> = parts[tail_start..].join(&0u8);
                let cap = self.max_stdin_len;
                stdin_bytes = joined[..joined.len().min(cap)].to_vec();
            }
        } else if self.stdin_fuzzable && env_keys_needing_input.is_empty() {
            stdin_bytes = input[..input.len().min(self.max_stdin_len)].to_vec();
        } else if !env_keys_needing_input.is_empty() {
            let primary = env_keys_needing_input
                .iter()
                .copied()
                .find(|&i| self.slots[i].key != "REQUEST_METHOD");
            match primary {
                Some(primary) => {
                    if self.stdin_fuzzable && input.len() > 32 {
                        let split = input.len() / 2;
                        let cap = self.slots[primary].max_val_len;
                        env_vals[primary] = input[..split.min(cap)].to_vec();
                        stdin_bytes =
                            input[split..input.len().min(split + self.max_stdin_len)].to_vec();
                    } else {
                        let cap = self.slots[primary].max_val_len;
                        env_vals[primary] = input[..input.len().min(cap)].to_vec();
                    }
                }
                None => {
                    if self.stdin_fuzzable {
                        stdin_bytes = input[..input.len().min(self.max_stdin_len)].to_vec();
                    } else {
                        let rm = env_keys_needing_input[0];
                        let cap = self.slots[rm].max_val_len.min(16);
                        env_vals[rm] = input[..input.len().min(cap)].to_vec();
                    }
                }
            }
        }

        for (i, v) in env_vals.iter_mut().enumerate() {
            if Some(i) == content_len_idx {
                let cl = format!("{}", stdin_bytes.len());
                *v = cl.into_bytes();
                continue;
            }
            if v.is_empty() && self.slots[i].key == "REQUEST_METHOD" {
                *v = if self.stdin_fuzzable && !stdin_bytes.is_empty() {
                    b"POST".to_vec()
                } else {
                    b"GET".to_vec()
                };
            }
            for b in v.iter_mut() {
                if *b == 0 {
                    *b = b'_';
                }
            }
        }
        (env_vals, stdin_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_uvf_confined_blocks_parent_traversal() {
        let dir = std::env::temp_dir().join(format!("ff_uvf_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/conf"), b"ok").unwrap();

        let p = resolve_uvf_confined(&dir, "/etc/../../../etc/conf").unwrap();
        assert!(p.starts_with(fs::canonicalize(&dir).unwrap()));
        assert!(p.ends_with("etc/conf"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_and_append_setup_ops_stay_confined_and_append_adds_newline_separator() {
        let dir = std::env::temp_dir().join(format!("ff_uvf_write_append_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("etc_src"), b"root:x:0:0:root:/:/bin/sh").unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::copy(dir.join("etc_src"), dir.join("etc/passwd")).unwrap();

        apply_setup_op(
            &dir,
            &RootfsSetupOp::write("/etc/vsftpd.conf", "listen=YES\nanonymous_enable=YES\n"),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("etc/vsftpd.conf")).unwrap(),
            "listen=YES\nanonymous_enable=YES\n"
        );

        apply_setup_op(
            &dir,
            &RootfsSetupOp::append("/etc/passwd", "anonymous:x:14:50:anon:/home/ftp:/bin/false\n"),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("etc/passwd")).unwrap(),
            "root:x:0:0:root:/:/bin/sh\nanonymous:x:14:50:anon:/home/ftp:/bin/false\n"
        );

        apply_setup_op(&dir, &RootfsSetupOp::write("/var/new/deep/file", "x")).unwrap();
        assert_eq!(fs::read_to_string(dir.join("var/new/deep/file")).unwrap(), "x");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cgi_partition_syncs_content_length_and_splits_stdin() {
        let cfg = CgiConfig {
            entry_argv0: Some("admin.cgi".to_string()),
            fuzzable_envp_keys: vec![
                "REQUEST_METHOD".to_string(),
                "QUERY_STRING".to_string(),
                "CONTENT_LENGTH".to_string(),
            ],
            max_envp_value_len: Some(64),
            stdin_fuzzable: true,
            max_stdin_len: Some(128),
        };
        let plan = CgiEnvPlan::from_config(&cfg);
        let (envs, stdin) = plan.partition_payload(b"POST\0a=1&b=2\0body_bytes");
        assert_eq!(envs[0], b"POST");
        assert_eq!(envs[1], b"a=1&b=2");
        assert_eq!(envs[2], b"10");
        assert_eq!(stdin, b"body_bytes");
    }

    #[test]
    fn cgi_unstructured_payload_avoids_request_method_dump() {
        let cfg = CgiConfig {
            entry_argv0: Some("admin.cgi".to_string()),
            fuzzable_envp_keys: vec!["REQUEST_METHOD".to_string(), "QUERY_STRING".to_string()],
            max_envp_value_len: Some(64),
            stdin_fuzzable: false,
            max_stdin_len: Some(128),
        };
        let plan = CgiEnvPlan::from_config(&cfg);
        let (envs, _stdin) = plan.partition_payload(b"id=7&name=AAAAAAAAAAAA");
        assert_eq!(envs[0], b"GET", "REQUEST_METHOD must keep a realistic method");
        assert_eq!(
            envs[1], b"id=7&name=AAAAAAAAAAAA",
            "unstructured payload must land in QUERY_STRING, not REQUEST_METHOD"
        );
    }

    #[test]
    fn write_through_pseudo_device_placeholder_materializes_real_dir() {
        let dir = std::env::temp_dir().join(format!("ff_uvf_pseudo_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("dev")).unwrap();
        unix_fs::symlink("/dev/null", dir.join("etc")).unwrap();

        apply_setup_op(
            &dir,
            &RootfsSetupOp::write("/etc/udhcpd.conf", "interface br0\nstart 192.168.1.100\n"),
        )
        .unwrap();

        assert!(dir.join("etc").is_dir(), "/etc must become a real directory");
        assert!(
            !dir.join("etc").symlink_metadata().unwrap().file_type().is_symlink(),
            "/etc must no longer be a symlink"
        );
        assert_eq!(
            fs::read_to_string(dir.join("etc/udhcpd.conf")).unwrap(),
            "interface br0\nstart 192.168.1.100\n"
        );
        assert!(
            !dir.join("dev/null").exists(),
            "/dev/null must not be clobbered into a directory"
        );
        let resolved = resolve_uvf_confined(&dir, "/etc/udhcpd.conf").unwrap();
        assert_eq!(fs::read(&resolved).unwrap(), b"interface br0\nstart 192.168.1.100\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_through_ordinary_symlink_is_followed_not_materialized() {
        let dir = std::env::temp_dir().join(format!("ff_uvf_ord_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/etc")).unwrap();
        unix_fs::symlink("/var/etc", dir.join("etc")).unwrap();

        apply_setup_op(
            &dir,
            &RootfsSetupOp::write("/etc/dnsmasq.conf", "port=53\n"),
        )
        .unwrap();

        assert!(
            dir.join("etc").symlink_metadata().unwrap().file_type().is_symlink(),
            "ordinary /etc -> /var/etc symlink must be preserved"
        );
        assert_eq!(fs::read_to_string(dir.join("var/etc/dnsmasq.conf")).unwrap(), "port=53\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rewrites_absolute_overlay_symlinks_to_relative_except_kernel_pseudo() {
        let base = std::env::temp_dir().join(format!("ff_uvf_sym_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let work = base.join("work");
        fs::create_dir_all(src.join("var/etc")).unwrap();
        fs::create_dir_all(src.join("usr/sbin")).unwrap();
        fs::write(src.join("var/etc/dnsmasq.conf"), b"ok").unwrap();
        unix_fs::symlink("/var/etc", src.join("etc")).unwrap();
        unix_fs::symlink("/var/etc/dnsmasq.conf", src.join("usr/sbin/conf_link")).unwrap();
        unix_fs::symlink("/proc/mounts", src.join("mtab")).unwrap();
        unix_fs::symlink("/dev/null", src.join("null_dev")).unwrap();
        unix_fs::symlink("/sys/class", src.join("sys_link")).unwrap();

        fs::create_dir_all(&work).unwrap();
        let manifest = Manifest {
            schema_version: "1.0".to_string(),
            rva_convention: None,
            firmware_id: "test".to_string(),
            sha256: "0".repeat(64),
            uvf_root: Some(src.to_string_lossy().into_owned()),
            nvram_defaults_path: None,
            diff_targets_path: None,
            rootfs_setup_ops: vec![RootfsSetupOp {
                op: "mkdir".to_string(),
                path: Some("/var/run".to_string()),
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
            }],
            targets: vec![],
        };

        let eff = prepare_effective_uvf_root(&manifest, &work).unwrap();
        let ov = eff.as_deref().unwrap();

        assert_eq!(fs::read_link(ov.join("etc")).unwrap(), PathBuf::from("var/etc"));
        assert_eq!(
            fs::read_link(ov.join("usr/sbin/conf_link")).unwrap(),
            PathBuf::from("../../var/etc/dnsmasq.conf")
        );
        assert_eq!(fs::read_link(ov.join("mtab")).unwrap(), PathBuf::from("/proc/mounts"));
        assert_eq!(fs::read_link(ov.join("null_dev")).unwrap(), PathBuf::from("/dev/null"));
        assert_eq!(fs::read_link(ov.join("sys_link")).unwrap(), PathBuf::from("/sys/class"));

        let resolved = resolve_uvf_confined(ov, "/etc/dnsmasq.conf").unwrap();
        assert!(resolved.starts_with(fs::canonicalize(ov).unwrap()));
        assert_eq!(fs::read(&resolved).unwrap(), b"ok");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_uvf_root_fails_loudly() {
        let work = std::env::temp_dir().join(format!("ff_missing_uvf_work_{}", std::process::id()));
        let manifest = Manifest {
            schema_version: "1.0".to_string(),
            rva_convention: None,
            firmware_id: "test".to_string(),
            sha256: "0".repeat(64),
            uvf_root: Some("/nonexistent_workspace_trap/uvf_root".to_string()),
            nvram_defaults_path: None,
            diff_targets_path: None,
            rootfs_setup_ops: vec![],
            targets: vec![],
        };
        let err = prepare_effective_uvf_root(&manifest, &work).unwrap_err();
        assert!(err.contains("STAGE1_MANIFEST_ROOT"), "unexpected err: {err}");
    }
}
