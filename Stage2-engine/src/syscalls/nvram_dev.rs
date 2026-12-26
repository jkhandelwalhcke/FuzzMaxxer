
use super::guest::{GuestMem, GuestMemExt};
use super::syscall_nr::SyscallAbi;
use super::SyscallAction;
use crate::oracles::SnapshotResettable;
use std::collections::{HashMap, HashSet};

pub const VIRTUAL_DEV_FD_BASE: i64 = 768;
const MAX_TRACKED_MISSES: usize = 4096;
const MAX_LOGGED_IOCTLS: usize = 512;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891B;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGARP: u64 = 0x8954;
const SIOCSARP: u64 = 0x8955;
const FIONREAD: u64 = 0x541B;
const FIONBIO: u64 = 0x5421;
const MEMGETINFO: u64 = 0x8020_4D01;
const WDIOC_KEEPALIVE: u64 = 0x8004_5705;
const WDIOC_SETTIMEOUT: u64 = 0xC004_5706;
const WDIOC_GETTIMEOUT: u64 = 0x8004_5707;

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TIOCSCTTY: u64 = 0x540E;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGPTN_STD: u64 = 0x8004_5430;
const TIOCGPTN_MIPS: u64 = 0x4004_5430;
const TIOCSPTLCK_STD: u64 = 0x4004_5431;
const TIOCSPTLCK_MIPS: u64 = 0x8004_5431;

#[derive(Clone, Debug)]
pub enum VirtualDevFd {
    Nvram { pos: usize },
    Mtd { path: String, pos: usize },
    Watchdog,
    PtyMaster { pty_num: u32 },
    PtySlave { pty_num: u32 },
    Sink,
}

#[derive(Clone)]
pub struct NvramStore {
    defaults: HashMap<String, Vec<u8>>,
    mtd_images: HashMap<String, Vec<u8>>,
    raw_dev_payload: Vec<u8>,
}

impl NvramStore {
    pub fn from_string_map(defaults: HashMap<String, String>) -> Self {
        let bytes_map = defaults
            .into_iter()
            .map(|(k, v)| (k, v.into_bytes()))
            .collect();
        Self::from_pairs(bytes_map)
    }

    pub fn from_pairs(defaults: HashMap<String, Vec<u8>>) -> Self {
        Self {
            defaults,
            mtd_images: HashMap::new(),
            raw_dev_payload: b"1\0".to_vec(),
        }
    }

    pub fn with_mtd(mut self, path: &str, image: Vec<u8>) -> Self {
        self.mtd_images.insert(path.to_string(), image);
        self
    }

    pub fn with_raw_dev(mut self, payload: Vec<u8>) -> Self {
        self.raw_dev_payload = payload;
        self
    }

    pub fn get(&self, key: &str, overrides: &HashMap<String, Vec<u8>>) -> (Vec<u8>, bool) {
        if let Some(v) = overrides.get(key) {
            return (v.clone(), false);
        }
        if let Some(v) = self.defaults.get(key) {
            return (v.clone(), false);
        }
        (type_inferred_default(key), true)
    }
}

pub fn type_inferred_default(key: &str) -> Vec<u8> {
    let k = key.to_ascii_lowercase();
    if k.ends_with("_enable") || k.ends_with("_enabled") || k.contains("enable") {
        return b"1".to_vec();
    }
    if k.ends_with("_disable") || k.contains("debug") {
        return b"0".to_vec();
    }
    if k.contains("ipaddr")
        || k.contains("_ip")
        || k.ends_with("ip")
        || k.contains("gateway")
        || k.contains("lan_ip")
    {
        return b"192.168.1.1".to_vec();
    }
    if k.contains("netmask") || k.contains("mask") {
        return b"255.255.255.0".to_vec();
    }
    if k.contains("mac") || k.contains("hwaddr") {
        return b"00:11:22:33:44:55".to_vec();
    }
    if k.contains("num")
        || k.contains("count")
        || k.contains("max")
        || k.contains("len")
        || k.contains("size")
        || k.contains("port")
    {
        return b"8".to_vec();
    }
    if k.contains("mode") {
        return b"router".to_vec();
    }
    if k.contains("name") || k.contains("ssid") || k.contains("host") {
        return b"device".to_vec();
    }
    b" ".to_vec()
}

pub struct NvramDevVirt {
    pub store: NvramStore,
    pub overrides: HashMap<String, Vec<u8>>,
    pub scratch_pos: usize,
    pub miss_counts: HashMap<String, u64>,
    dev_fds: HashMap<i64, VirtualDevFd>,
    next_fd: i64,
    next_pty_num: u32,
    logged_ioctls: HashSet<u64>,
    snap_overrides: HashMap<String, Vec<u8>>,
    snap_scratch_pos: usize,
    snap_dev_fds: HashMap<i64, VirtualDevFd>,
    snap_next_fd: i64,
    snap_next_pty_num: u32,
}

impl NvramDevVirt {
    pub fn new(defaults: HashMap<String, String>) -> Self {
        Self::from_store(NvramStore::from_string_map(defaults))
    }

    pub fn from_store(store: NvramStore) -> Self {
        Self {
            store,
            overrides: HashMap::new(),
            scratch_pos: 0,
            miss_counts: HashMap::new(),
            dev_fds: HashMap::new(),
            next_fd: VIRTUAL_DEV_FD_BASE,
            next_pty_num: 0,
            logged_ioctls: HashSet::new(),
            snap_overrides: HashMap::new(),
            snap_scratch_pos: 0,
            snap_dev_fds: HashMap::new(),
            snap_next_fd: VIRTUAL_DEV_FD_BASE,
            snap_next_pty_num: 0,
        }
    }

    fn alloc_fd(&mut self, kind: VirtualDevFd) -> i64 {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.dev_fds.insert(fd, kind);
        fd
    }

    pub fn record_miss(&mut self, key: String) {
        if let Some(c) = self.miss_counts.get_mut(&key) {
            *c = c.saturating_add(1);
        } else if self.miss_counts.len() < MAX_TRACKED_MISSES {
            self.miss_counts.insert(key, 1);
        }
    }

    pub fn get_value(&mut self, key: &str) -> Vec<u8> {
        let (val, miss) = self.store.get(key, &self.overrides);
        if miss {
            self.record_miss(key.to_string());
        }
        val
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_handle(
        &mut self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        is_virtual_sock: bool,
        has_pending_net_input: bool,
        sys_num: i32,
        a0: u64,
        a1: u64,
        a2: u64,
    ) -> Option<SyscallAction> {
        let le = abi.arch.is_little_endian();

        if sys_num == abi.open || sys_num == abi.openat {
            let path_ptr = if sys_num == abi.open { a0 } else { a1 };
            let path = mem.read_cstr(path_ptr, 256)?;
            if path == "/dev/nvram" {
                return Some(SyscallAction::Skip(self.alloc_fd(VirtualDevFd::Nvram { pos: 0 })));
            }
            if path.starts_with("/dev/mtd") {
                return Some(SyscallAction::Skip(
                    self.alloc_fd(VirtualDevFd::Mtd { path, pos: 0 }),
                ));
            }
            if path == "/dev/watchdog" {
                return Some(SyscallAction::Skip(self.alloc_fd(VirtualDevFd::Watchdog)));
            }
            if path.starts_with("/dev/gpio") || path.starts_with("/dev/led") {
                return Some(SyscallAction::Skip(self.alloc_fd(VirtualDevFd::Sink)));
            }
            if path == "/dev/ptmx" {
                let pty_num = self.next_pty_num;
                self.next_pty_num = self.next_pty_num.wrapping_add(1);
                return Some(SyscallAction::Skip(
                    self.alloc_fd(VirtualDevFd::PtyMaster { pty_num }),
                ));
            }
            if let Some(rest) = path.strip_prefix("/dev/pts/") {
                if let Ok(pty_num) = rest.parse::<u32>() {
                    return Some(SyscallAction::Skip(
                        self.alloc_fd(VirtualDevFd::PtySlave { pty_num }),
                    ));
                }
            }
            if path == "/dev/null"
                || path == "/dev/console"
                || path == "/dev/tty"
                || path == "/dev/tty0"
            {
                return Some(SyscallAction::Skip(self.alloc_fd(VirtualDevFd::Sink)));
            }
            return None;
        }

        if (abi.stat >= 0 && sys_num == abi.stat)
            || (abi.stat64 >= 0 && sys_num == abi.stat64)
            || (abi.lstat >= 0 && sys_num == abi.lstat)
            || (abi.lstat64 >= 0 && sys_num == abi.lstat64)
            || (abi.fstatat64 >= 0 && sys_num == abi.fstatat64)
        {
            let (path_ptr, buf_ptr) = if abi.fstatat64 >= 0 && sys_num == abi.fstatat64 {
                (a1, a2)
            } else {
                (a0, a1)
            };
            if let Some(path) = mem.read_cstr(path_ptr, 256) {
                if let Some((major, minor)) = parse_pty_dev_path(&path) {
                    let is_stat64 = (abi.stat64 >= 0 && sys_num == abi.stat64)
                        || (abi.lstat64 >= 0 && sys_num == abi.lstat64)
                        || (abi.fstatat64 >= 0 && sys_num == abi.fstatat64);
                    write_chr_stat(mem, buf_ptr, le, abi.arch, is_stat64, major, minor);
                    return Some(SyscallAction::Skip(0));
                }
            }
        }

        if (abi.access >= 0 && sys_num == abi.access)
            || (abi.faccessat >= 0 && sys_num == abi.faccessat)
        {
            let path_ptr = if abi.faccessat >= 0 && sys_num == abi.faccessat {
                a1
            } else {
                a0
            };
            if let Some(path) = mem.read_cstr(path_ptr, 256) {
                if parse_pty_dev_path(&path).is_some() {
                    return Some(SyscallAction::Skip(0));
                }
            }
        }

        if (abi.fstat >= 0 && sys_num == abi.fstat) || (abi.fstat64 >= 0 && sys_num == abi.fstat64)
        {
            let fd = a0 as i64;
            if let Some(kind) = self.dev_fds.get(&fd) {
                let (major, minor) = match kind {
                    VirtualDevFd::PtyMaster { .. } => (5u32, 2u32),
                    VirtualDevFd::PtySlave { pty_num } => (136u32, *pty_num),
                    _ => (1u32, 3u32),
                };
                let is_stat64 = abi.fstat64 >= 0 && sys_num == abi.fstat64;
                write_chr_stat(mem, a1, le, abi.arch, is_stat64, major, minor);
                return Some(SyscallAction::Skip(0));
            }
        }

        if (abi.fcntl >= 0 && sys_num == abi.fcntl) || (abi.fcntl64 >= 0 && sys_num == abi.fcntl64)
        {
            let fd = a0 as i64;
            if self.dev_fds.contains_key(&fd) {
                return Some(SyscallAction::Skip(0));
            }
        }

        if sys_num == abi.read {
            let fd = a0 as i64;
            let kind = self.dev_fds.get(&fd)?.clone();
            return Some(self.handle_dev_read(mem, fd, kind, a1, a2 as usize));
        }

        if sys_num == abi.write {
            let fd = a0 as i64;
            if self.dev_fds.contains_key(&fd) {
                return Some(SyscallAction::Skip(a2 as i64));
            }
            return None;
        }

        if sys_num == abi.close {
            let fd = a0 as i64;
            if self.dev_fds.remove(&fd).is_some() {
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if sys_num == abi.ioctl {
            return self.handle_ioctl(mem, le, a0 as i64, is_virtual_sock, has_pending_net_input, a1, a2);
        }

        None
    }

    fn handle_dev_read(
        &mut self,
        mem: &dyn GuestMem,
        fd: i64,
        kind: VirtualDevFd,
        buf_ptr: u64,
        count: usize,
    ) -> SyscallAction {
        match kind {
            VirtualDevFd::Nvram { pos } => {
                let blob = &self.store.raw_dev_payload;
                let rem = blob.len().saturating_sub(pos);
                let n = rem.min(count);
                if n > 0 {
                    if mem.write_guest(buf_ptr, &blob[pos..pos + n]).is_err() {
                        return SyscallAction::Skip(-14);
                    }
                    self.dev_fds.insert(fd, VirtualDevFd::Nvram { pos: pos + n });
                }
                SyscallAction::Skip(n as i64)
            }
            VirtualDevFd::Mtd { path, pos } => {
                let Some(img) = self.store.mtd_images.get(&path) else {
                    return SyscallAction::Skip(0);
                };
                let rem = img.len().saturating_sub(pos);
                let n = rem.min(count);
                if n > 0 {
                    if mem.write_guest(buf_ptr, &img[pos..pos + n]).is_err() {
                        return SyscallAction::Skip(-14);
                    }
                    self.dev_fds
                        .insert(fd, VirtualDevFd::Mtd { path, pos: pos + n });
                }
                SyscallAction::Skip(n as i64)
            }
            VirtualDevFd::PtyMaster { .. } | VirtualDevFd::PtySlave { .. } => {
                SyscallAction::Skip(-11)
            }
            VirtualDevFd::Watchdog | VirtualDevFd::Sink => SyscallAction::Skip(0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ioctl(
        &mut self,
        mem: &dyn GuestMem,
        le: bool,
        fd: i64,
        is_virtual_sock: bool,
        has_pending_net_input: bool,
        request: u64,
        argp: u64,
    ) -> Option<SyscallAction> {
        const AF_INET: u16 = 2;
        const ARPHRD_ETHER: u16 = 1;

        match request {
            SIOCGIFADDR if argp != 0 => {
                let _ = mem.write_guest(argp + 16, &[0u8; 16]);
                let _ = mem.write_u16_e(argp + 16, AF_INET, le);
                let _ = mem.write_guest(argp + 20, &[192, 168, 1, 1]);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFNETMASK if argp != 0 => {
                let _ = mem.write_guest(argp + 16, &[0u8; 16]);
                let _ = mem.write_u16_e(argp + 16, AF_INET, le);
                let _ = mem.write_guest(argp + 20, &[255, 255, 255, 0]);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFBRDADDR if argp != 0 => {
                let _ = mem.write_guest(argp + 16, &[0u8; 16]);
                let _ = mem.write_u16_e(argp + 16, AF_INET, le);
                let _ = mem.write_guest(argp + 20, &[192, 168, 1, 255]);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFHWADDR if argp != 0 => {
                let _ = mem.write_u16_e(argp + 16, ARPHRD_ETHER, le);
                let _ = mem.write_guest(argp + 18, &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFFLAGS if argp != 0 => {
                let _ = mem.write_u16_e(argp + 16, 0x0043, le);
                return Some(SyscallAction::Skip(0));
            }
            SIOCSIFFLAGS => {
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFMTU if argp != 0 => {
                let _ = mem.write_u32_e(argp + 16, 1500, le);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFINDEX if argp != 0 => {
                let _ = mem.write_u32_e(argp + 16, 1, le);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGARP => {
                return Some(SyscallAction::Skip(-6));
            }
            SIOCSARP => {
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFNAME if argp != 0 => {
                let idx = mem.read_u32_e(argp + 16, le).unwrap_or(0);
                if idx != 1 {
                    return Some(SyscallAction::Skip(-19));
                }
                let mut name = [0u8; 16];
                name[..3].copy_from_slice(b"br0");
                let _ = mem.write_guest(argp, &name);
                return Some(SyscallAction::Skip(0));
            }
            SIOCGIFCONF if argp != 0 => {
                use super::syscall_nr::compiled_arch;
                let is_64 = compiled_arch().is_64bit();
                let (buf_off, stride) = if is_64 { (8u64, 40usize) } else { (4u64, 32usize) };
                let ifc_len = mem.read_u32_e(argp, le).unwrap_or(0) as usize;
                let ifc_buf = if is_64 {
                    let mut b = [0u8; 8];
                    let _ = mem.read_guest(argp + buf_off, &mut b);
                    if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
                } else {
                    mem.read_u32_e(argp + buf_off, le).unwrap_or(0) as u64
                };
                if ifc_buf == 0 {
                    let _ = mem.write_u32_e(argp, stride as u32, le);
                    return Some(SyscallAction::Skip(0));
                }
                if ifc_len >= stride {
                    let zero = [0u8; 40];
                    let _ = mem.write_guest(ifc_buf, &zero[..stride]);
                    let _ = mem.write_guest(ifc_buf, b"br0\0");
                    let _ = mem.write_u16_e(ifc_buf + 16, AF_INET, le);
                    let _ = mem.write_guest(ifc_buf + 20, &[192, 168, 1, 1]);
                    let _ = mem.write_u32_e(argp, stride as u32, le);
                } else {
                    let _ = mem.write_u32_e(argp, 0, le);
                }
                return Some(SyscallAction::Skip(0));
            }
            FIONBIO if is_virtual_sock => {
                return Some(SyscallAction::Skip(0));
            }
            FIONREAD if is_virtual_sock && argp != 0 => {
                let avail: u32 = if has_pending_net_input { 1 } else { 0 };
                let _ = mem.write_u32_e(argp, avail, le);
                return Some(SyscallAction::Skip(0));
            }
            _ => {}
        }

        if let Some(dev_kind) = self.dev_fds.get(&fd).cloned() {
            match (dev_kind, request) {
                (VirtualDevFd::Mtd { path, .. }, MEMGETINFO) if argp != 0 => {
                    let size = self
                        .store
                        .mtd_images
                        .get(&path)
                        .map(|v| v.len() as u32)
                        .unwrap_or(0x0010_0000);
                    let _ = mem.write_guest(argp, &[0u8; 32]);
                    let _ = mem.write_guest(argp, &[3]);
                    let _ = mem.write_u32_e(argp + 4, 0x0400, le);
                    let _ = mem.write_u32_e(argp + 8, size, le);
                    let _ = mem.write_u32_e(argp + 12, 0x0001_0000, le);
                    let _ = mem.write_u32_e(argp + 16, 1, le);
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::Watchdog, WDIOC_KEEPALIVE | WDIOC_SETTIMEOUT) => {
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::Watchdog, WDIOC_GETTIMEOUT) if argp != 0 => {
                    let _ = mem.write_u32_e(argp, 30, le);
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::PtyMaster { pty_num }, TIOCGPTN_STD | TIOCGPTN_MIPS)
                    if argp != 0 =>
                {
                    let _ = mem.write_u32_e(argp, pty_num, le);
                    return Some(SyscallAction::Skip(0));
                }
                (
                    VirtualDevFd::PtyMaster { .. } | VirtualDevFd::PtySlave { .. },
                    TIOCSPTLCK_STD | TIOCSPTLCK_MIPS | TCSETS | TCSETSW | TCSETSF | TIOCSWINSZ
                    | TIOCSCTTY | FIONBIO,
                ) => {
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::PtyMaster { .. } | VirtualDevFd::PtySlave { .. }, TCGETS)
                    if argp != 0 =>
                {
                    let _ = mem.write_guest(argp, &[0u8; 36]);
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::PtyMaster { .. } | VirtualDevFd::PtySlave { .. }, TIOCGWINSZ)
                    if argp != 0 =>
                {
                    let _ = mem.write_u16_e(argp, 24, le);
                    let _ = mem.write_u16_e(argp + 2, 80, le);
                    let _ = mem.write_u16_e(argp + 4, 0, le);
                    let _ = mem.write_u16_e(argp + 6, 0, le);
                    return Some(SyscallAction::Skip(0));
                }
                (VirtualDevFd::PtyMaster { .. } | VirtualDevFd::PtySlave { .. }, FIONREAD)
                    if argp != 0 =>
                {
                    let _ = mem.write_u32_e(argp, 0, le);
                    return Some(SyscallAction::Skip(0));
                }
                _ => {
                    if self.logged_ioctls.len() < MAX_LOGGED_IOCTLS
                        && self.logged_ioctls.insert(request)
                    {
                        eprintln!(
                            "[nvram_dev] unhandled ioctl req=0x{request:x} on virtual fd={fd} (returning 0)"
                        );
                    }
                    return Some(SyscallAction::Skip(0));
                }
            }
        }

        if is_virtual_sock {
            if self.logged_ioctls.len() < MAX_LOGGED_IOCTLS && self.logged_ioctls.insert(request) {
                eprintln!("[nvram_dev] unhandled socket ioctl req=0x{request:x} on fd={fd}");
            }
            return Some(SyscallAction::Skip(0));
        }

        None
    }
}

impl SnapshotResettable for NvramDevVirt {
    fn checkpoint_snapshot(&mut self) {
        self.snap_overrides = self.overrides.clone();
        self.snap_scratch_pos = self.scratch_pos;
        self.snap_dev_fds = self.dev_fds.clone();
        self.snap_next_fd = self.next_fd;
        self.snap_next_pty_num = self.next_pty_num;
    }

    fn restore_snapshot(&mut self) {
        self.overrides = self.snap_overrides.clone();
        self.scratch_pos = self.snap_scratch_pos;
        self.dev_fds = self.snap_dev_fds.clone();
        self.next_fd = self.snap_next_fd;
        self.next_pty_num = self.snap_next_pty_num;
    }
}

fn parse_pty_dev_path(path: &str) -> Option<(u32, u32)> {
    if path == "/dev/ptmx" {
        return Some((5, 2));
    }
    if let Some(rest) = path.strip_prefix("/dev/pts/") {
        if let Ok(minor) = rest.parse::<u32>() {
            return Some((136, minor));
        }
    }
    None
}

fn write_chr_stat(
    mem: &dyn GuestMem,
    buf: u64,
    le: bool,
    arch: super::syscall_nr::Arch,
    is_stat64: bool,
    major: u32,
    minor: u32,
) {
    use super::syscall_nr::Arch;
    if buf == 0 {
        return;
    }
    let mode: u32 = 0o020_620;
    let rdev: u32 = ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    if matches!(arch, Arch::X86_64) {
        let _ = mem.write_guest(buf, &[0u8; 144]);
        let _ = mem.write_u32_e(buf + 24, mode, le);
        let _ = mem.write_u32_e(buf + 40, rdev, le);
    } else if matches!(arch, Arch::Aarch64) {
        let _ = mem.write_guest(buf, &[0u8; 128]);
        let _ = mem.write_u32_e(buf + 16, mode, le);
        let _ = mem.write_u32_e(buf + 32, rdev, le);
    } else if is_stat64 || matches!(arch, Arch::Mips32Be | Arch::Mips32El) {
        let _ = mem.write_guest(buf, &[0u8; 96]);
        let _ = mem.write_u32_e(buf + 16, mode, le);
        let _ = mem.write_u32_e(buf + 32, rdev, le);
    } else {
        let _ = mem.write_guest(buf, &[0u8; 64]);
        let _ = mem.write_u16_e(buf + 8, mode as u16, le);
        let _ = mem.write_u16_e(buf + 16, rdev as u16, le);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::guest::mock::MockGuest;
    use crate::syscalls::syscall_nr::Arch;

    #[test]
    fn virtualizes_ptmx_and_pts_for_telnetd() {
        let mut dev = NvramDevVirt::new(HashMap::new());
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        g.poke_cstr(0x100, "/dev/ptmx");
        let pty_fd = match dev.try_handle(&abi, &g, false, false, abi.open, 0x100, 2, 0) {
            Some(SyscallAction::Skip(fd)) if fd >= VIRTUAL_DEV_FD_BASE && fd < 1024 => fd as u64,
            other => panic!("expected virtual PTY fd, got {other:?}"),
        };

        g.poke_u32(0x200, 999);
        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.ioctl, pty_fd, TIOCGPTN_STD, 0x200),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(g.read_u32_e(0x200, true).unwrap(), 0);

        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.ioctl, pty_fd, TIOCSPTLCK_STD, 0x200),
            Some(SyscallAction::Skip(0))
        );

        g.poke_cstr(0x140, "/dev/pts/0");
        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.stat64, 0x140, 0x300, 0),
            Some(SyscallAction::Skip(0))
        );
        let mode = g.read_u32_e(0x300 + 16, true).unwrap();
        assert_eq!(mode & 0o170_000, 0o020_000);
        let rdev = g.read_u32_e(0x300 + 32, true).unwrap();
        assert_eq!(rdev >> 8, 136);

        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.fcntl, pty_fd, 4, 0x800),
            Some(SyscallAction::Skip(0))
        );

        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.write, pty_fd, 0x100, 12),
            Some(SyscallAction::Skip(12))
        );
        assert_eq!(
            dev.try_handle(&abi, &g, false, false, abi.read, pty_fd, 0x400, 64),
            Some(SyscallAction::Skip(-11))
        );
    }
}
