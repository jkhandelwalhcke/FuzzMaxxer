
use super::guest::{GuestMem, GuestMemExt};
use super::syscall_nr::{Arch, SyscallAbi};
use super::SyscallAction;
use crate::harness::rootfs;
use std::fs;
use std::io;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EISDIR: i64 = -21;
const AT_REMOVEDIR: u64 = 0x200;

const PRIVATE_PREFIXES: &[&str] = &[
    "etc",
    "etc_ro",
    "var",
    "cfg",
    "jffs",
    "www",
    "webroot",
];

fn is_firmware_private_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let trimmed = path.trim_start_matches('/');
    PRIVATE_PREFIXES.iter().any(|&prefix| {
        trimmed == prefix
            || (trimmed.starts_with(prefix) && trimmed.as_bytes().get(prefix.len()) == Some(&b'/'))
    })
}

fn map_io_err(err: &io::Error) -> i64 {
    match err.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::IsADirectory => EISDIR,
        _ => EACCES,
    }
}

fn resolve_private_path(
    uvf_root: &Path,
    mem: &dyn GuestMem,
    path_ptr: u64,
) -> Option<Result<PathBuf, String>> {
    if path_ptr == 0 {
        return None;
    }
    let bytes = mem.read_cstr_bytes(path_ptr, 512)?;
    let path = String::from_utf8_lossy(&bytes);
    if !is_firmware_private_path(&path) {
        return None;
    }
    Some(rootfs::resolve_uvf_confined(uvf_root, &path))
}

pub struct FsVirt {
    uvf_root: Option<PathBuf>,
}

impl FsVirt {
    pub fn new(uvf_root: Option<PathBuf>) -> Self {
        Self { uvf_root }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_handle(
        &self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        sys_num: i32,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
    ) -> Option<SyscallAction> {
        let uvf_root = self.uvf_root.as_deref()?;
        let is_mips = matches!(abi.arch, Arch::Mips32Be | Arch::Mips32El);
        let (o_creat, o_excl, o_append): (u64, u64, u64) = if is_mips {
            (0x100, 0x400, 0x8)
        } else {
            (0x40, 0x80, 0x400)
        };

        if (abi.mkdir >= 0 && sys_num == abi.mkdir) || (abi.mkdirat >= 0 && sys_num == abi.mkdirat)
        {
            let path_ptr = if sys_num == abi.mkdirat { a1 } else { a0 };
            let resolved = match resolve_private_path(uvf_root, mem, path_ptr)? {
                Ok(p) => p,
                Err(_) => return Some(SyscallAction::Skip(ENOENT)),
            };
            if fs::symlink_metadata(&resolved).is_ok() {
                return Some(SyscallAction::Skip(EEXIST));
            }
            if let Some(parent) = resolved.parent() {
                let _ = fs::create_dir_all(parent);
            }
            return Some(match fs::create_dir(&resolved) {
                Ok(()) => SyscallAction::Skip(0),
                Err(e) => SyscallAction::Skip(map_io_err(&e)),
            });
        }

        if (abi.unlink >= 0 && sys_num == abi.unlink)
            || (abi.unlinkat >= 0 && sys_num == abi.unlinkat)
        {
            let is_rmdir = abi.unlinkat >= 0 && sys_num == abi.unlinkat && (a2 & AT_REMOVEDIR) != 0;
            let path_ptr = if sys_num == abi.unlinkat { a1 } else { a0 };
            let resolved = match resolve_private_path(uvf_root, mem, path_ptr)? {
                Ok(p) => p,
                Err(_) => return Some(SyscallAction::Skip(ENOENT)),
            };
            let res = if is_rmdir {
                fs::remove_dir(&resolved)
            } else {
                fs::remove_file(&resolved)
            };
            return Some(match res {
                Ok(()) => SyscallAction::Skip(0),
                Err(e) => SyscallAction::Skip(map_io_err(&e)),
            });
        }

        if (abi.truncate >= 0 && sys_num == abi.truncate)
            || (abi.truncate64 >= 0 && sys_num == abi.truncate64)
        {
            let resolved = match resolve_private_path(uvf_root, mem, a0)? {
                Ok(p) => p,
                Err(_) => return Some(SyscallAction::Skip(ENOENT)),
            };
            let len = if sys_num == abi.truncate {
                a1
            } else if matches!(abi.arch, Arch::I386) {
                (a2 << 32) | (a1 as u32 as u64)
            } else if abi.arch.is_little_endian() {
                (a3 << 32) | (a2 as u32 as u64)
            } else {
                (a2 << 32) | (a3 as u32 as u64)
            };
            let res = fs::OpenOptions::new()
                .write(true)
                .open(&resolved)
                .and_then(|f| f.set_len(len));
            return Some(match res {
                Ok(()) => SyscallAction::Skip(0),
                Err(e) => SyscallAction::Skip(map_io_err(&e)),
            });
        }

        let open_info = if abi.open >= 0 && sys_num == abi.open {
            Some((a0, a1, a2))
        } else if abi.openat >= 0 && sys_num == abi.openat {
            Some((a1, a2, a3))
        } else {
            None
        };

        if let Some((path_ptr, flags, mode)) = open_info {
            let resolved = match resolve_private_path(uvf_root, mem, path_ptr)? {
                Ok(p) => p,
                Err(_) => return Some(SyscallAction::Skip(ENOENT)),
            };
            if fs::symlink_metadata(&resolved).is_ok() {
                return None;
            }
            if (flags & o_creat) == 0 {
                return Some(SyscallAction::Skip(ENOENT));
            }
            if let Some(parent) = resolved.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if (flags & o_excl) != 0 {
                let acc = flags & 3;
                let mut opts = fs::OpenOptions::new();
                opts.read(acc == 0 || acc == 2)
                    .write(acc == 1 || acc == 2)
                    .append((flags & o_append) != 0)
                    .create_new(true)
                    .mode(((mode & 0o777) as u32).max(0o600));
                if (flags & 0x80000) != 0 {
                    opts.custom_flags(libc::O_CLOEXEC);
                }
                return Some(match opts.open(&resolved) {
                    Ok(file) => SyscallAction::Skip(file.into_raw_fd() as i64),
                    Err(e) => SyscallAction::Skip(map_io_err(&e)),
                });
            }
            let _ = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&resolved);
            return None;
        }

        let path_ptr = if (abi.access >= 0 && sys_num == abi.access)
            || (abi.stat >= 0 && sys_num == abi.stat)
            || (abi.stat64 >= 0 && sys_num == abi.stat64)
            || (abi.lstat >= 0 && sys_num == abi.lstat)
            || (abi.lstat64 >= 0 && sys_num == abi.lstat64)
            || (abi.readlink >= 0 && sys_num == abi.readlink)
        {
            a0
        } else if (abi.faccessat >= 0 && sys_num == abi.faccessat)
            || (abi.fstatat64 >= 0 && sys_num == abi.fstatat64)
            || (abi.readlinkat >= 0 && sys_num == abi.readlinkat)
        {
            a1
        } else {
            return None;
        };

        match resolve_private_path(uvf_root, mem, path_ptr)? {
            Ok(resolved) if fs::symlink_metadata(&resolved).is_ok() => None,
            _ => Some(SyscallAction::Skip(ENOENT)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::guest::mock::MockGuest;
    use std::os::unix::fs as unix_fs;

    #[test]
    fn confines_private_prefixes_to_enoent_and_allows_existing_or_non_private() {
        let root = std::env::temp_dir().join(format!("ff_fsvirt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("var/etc")).unwrap();
        fs::write(root.join("var/etc/dnsmasq.conf"), b"port=53\n").unwrap();
        unix_fs::symlink("var/etc", root.join("etc")).unwrap();

        let fs_virt = FsVirt::new(Some(root.clone()));
        let abi_arm = SyscallAbi::for_arch(Arch::ArmEabi);
        let abi_mips = SyscallAbi::for_arch(Arch::Mips32Be);
        let g = MockGuest::new(true);

        g.poke_cstr(0x100, "/etc/passwd");
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.open, 0x100, 0, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.openat, 0usize.wrapping_sub(100) as u64, 0x100, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.stat64, 0x100, 0x500, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.lstat64, 0x100, 0x500, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.access, 0x100, 0, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.faccessat, 0, 0x100, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.fstatat64, 0, 0x100, 0x500, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.readlink, 0x100, 0x500, 256, 0),
            Some(SyscallAction::Skip(-2))
        );
        assert_eq!(
            fs_virt.try_handle(&abi_arm, &g, abi_arm.readlinkat, 0, 0x100, 0x500, 256),
            Some(SyscallAction::Skip(-2))
        );

        g.poke_cstr(0x200, "/etc/dnsmasq.conf");
        assert_eq!(fs_virt.try_handle(&abi_arm, &g, abi_arm.open, 0x200, 0, 0, 0), None);
        assert_eq!(fs_virt.try_handle(&abi_arm, &g, abi_arm.stat64, 0x200, 0x500, 0, 0), None);

        assert_eq!(
            fs_virt.try_handle(&abi_mips, &g, abi_mips.open, 0x100, 0x40, 0, 0),
            Some(SyscallAction::Skip(-2))
        );
        g.poke_cstr(0x140, "/var/cache/minidlna/files.db");
        assert_eq!(fs_virt.try_handle(&abi_arm, &g, abi_arm.open, 0x140, 0x40 | 2, 0o644, 0), None);
        assert!(root.join("var/cache/minidlna/files.db").exists());
        g.poke_cstr(0x180, "/var/cache/minidlna/mips.db");
        assert_eq!(fs_virt.try_handle(&abi_mips, &g, abi_mips.open, 0x180, 0x100 | 2, 0o644, 0), None);
        assert!(root.join("var/cache/minidlna/mips.db").exists());

        for p in ["/dev/null", "/proc/self/fd", "/sys/class/net", "/tmp/dnsmasq.leases"] {
            g.poke_cstr(0x300, p);
            assert_eq!(fs_virt.try_handle(&abi_arm, &g, abi_arm.open, 0x300, 0, 0, 0), None);
            assert_eq!(fs_virt.try_handle(&abi_arm, &g, abi_arm.stat, 0x300, 0x500, 0, 0), None);
        }

        for p in ["/etc_ro/a", "/var/run/x", "/cfg/y", "/jffs/z", "/www/index.html", "/webroot/a"] {
            g.poke_cstr(0x400, p);
            assert_eq!(
                fs_virt.try_handle(&abi_arm, &g, abi_arm.access, 0x400, 0, 0, 0),
                Some(SyscallAction::Skip(-2))
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mkdir_mkdirat_unlink_and_open_excl_stay_confined_to_overlay() {
        let root = std::env::temp_dir().join(format!("ff_fsvirt_mkdir_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("var")).unwrap();

        let fs_virt = FsVirt::new(Some(root.clone()));
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        g.poke_cstr(0x100, "/var/run/minidlna");
        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.mkdir, 0x100, 0o755, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert!(root.join("var/run/minidlna").is_dir());
        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.mkdir, 0x100, 0o755, 0, 0),
            Some(SyscallAction::Skip(-17))
        );

        g.poke_cstr(0x180, "/var/cache/minidlna");
        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.mkdirat, 0usize.wrapping_sub(100) as u64, 0x180, 0o755, 0),
            Some(SyscallAction::Skip(0))
        );
        assert!(root.join("var/cache/minidlna").is_dir());

        g.poke_cstr(0x200, "/var/cache/minidlna/files.db-journal");
        let fd = match fs_virt.try_handle(&abi, &g, abi.open, 0x200, 0x40 | 0x80 | 2, 0o644, 0) {
            Some(SyscallAction::Skip(fd)) if fd >= 0 => fd as i32,
            other => panic!("expected open fd for O_CREAT|O_EXCL, got {other:?}"),
        };
        unsafe { libc::close(fd) };
        assert!(root.join("var/cache/minidlna/files.db-journal").exists());
        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.open, 0x200, 0x40 | 0x80 | 2, 0o644, 0),
            None
        );

        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.unlink, 0x200, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert!(!root.join("var/cache/minidlna/files.db-journal").exists());
        assert_eq!(
            fs_virt.try_handle(&abi, &g, abi.unlink, 0x200, 0, 0, 0),
            Some(SyscallAction::Skip(-2))
        );

        g.poke_cstr(0x300, "/tmp/minidlna_nonprivate");
        assert_eq!(fs_virt.try_handle(&abi, &g, abi.mkdir, 0x300, 0o755, 0, 0), None);

        let _ = fs::remove_dir_all(&root);
    }
}
