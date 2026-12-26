
use super::guest::{GuestMem, GuestMemExt};
use super::syscall_nr::{socketcall_op, Arch, SyscallAbi};
use super::SyscallAction;
use crate::oracles::{OracleSuite, SnapshotResettable};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const VIRTUAL_LISTEN_FD_BASE: i64 = 512;
pub const VIRTUAL_CLIENT_FD_BASE: i64 = 640;
pub const VIRTUAL_NETLINK_FD_BASE: i64 = 832;
pub const VIRTUAL_UNIX_FD_BASE: i64 = 896;

#[derive(Clone)]
pub struct NetworkVirt {
    listen_fds: BTreeSet<i64>,
    client_fds: BTreeSet<i64>,
    bound_fds: BTreeSet<i64>,
    next_listen_fd: i64,
    next_client_fd: i64,
    netlink_fds: HashSet<i64>,
    next_netlink_fd: i64,
    netlink_pending: HashMap<i64, (u16, u32)>,
    netlink_pids: HashMap<i64, u32>,
    unix_fds: HashSet<i64>,
    next_unix_fd: i64,
    inherited_fds: HashSet<i64>,
    pub snapshot_taken: bool,
    pub payload_delivered: bool,
    pub code_seam_mode: bool,
    bootstrap_seed: Vec<u8>,
    pub stdin_ingress: bool,
    stdin_payload: Vec<u8>,
    stdin_pos: usize,
    snap_listen_fds: BTreeSet<i64>,
    snap_client_fds: BTreeSet<i64>,
    snap_bound_fds: BTreeSet<i64>,
    listening_fds: BTreeSet<i64>,
    snap_listening_fds: BTreeSet<i64>,
    snap_next_listen_fd: i64,
    snap_next_client_fd: i64,
    snap_netlink_fds: HashSet<i64>,
    snap_next_netlink_fd: i64,
    snap_netlink_pending: HashMap<i64, (u16, u32)>,
    snap_netlink_pids: HashMap<i64, u32>,
    snap_payload_delivered: bool,
    ingress_buf: Vec<u8>,
    ingress_pos: usize,
    ingress_peek_proto: bool,
    snap_ingress_pos: usize,
    snap_ingress_peek_proto: bool,
    post_payload_write_flushes: u8,
    pub single_shot: bool,
    single_shot_eof_sent: bool,
}

impl NetworkVirt {
    pub fn new() -> Self {
        Self {
            listen_fds: BTreeSet::new(),
            client_fds: BTreeSet::new(),
            bound_fds: BTreeSet::new(),
            listening_fds: BTreeSet::new(),
            next_listen_fd: VIRTUAL_LISTEN_FD_BASE,
            next_client_fd: VIRTUAL_CLIENT_FD_BASE,
            netlink_fds: HashSet::new(),
            next_netlink_fd: VIRTUAL_NETLINK_FD_BASE,
            netlink_pending: HashMap::new(),
            netlink_pids: HashMap::new(),
            unix_fds: HashSet::new(),
            next_unix_fd: VIRTUAL_UNIX_FD_BASE,
            inherited_fds: HashSet::new(),
            snapshot_taken: false,
            payload_delivered: false,
            code_seam_mode: false,
            bootstrap_seed: Vec::new(),
            stdin_ingress: false,
            stdin_payload: Vec::new(),
            stdin_pos: 0,
            snap_listen_fds: BTreeSet::new(),
            snap_client_fds: BTreeSet::new(),
            snap_bound_fds: BTreeSet::new(),
            snap_listening_fds: BTreeSet::new(),
            snap_next_listen_fd: VIRTUAL_LISTEN_FD_BASE,
            snap_next_client_fd: VIRTUAL_CLIENT_FD_BASE,
            snap_netlink_fds: HashSet::new(),
            snap_next_netlink_fd: VIRTUAL_NETLINK_FD_BASE,
            snap_netlink_pending: HashMap::new(),
            snap_netlink_pids: HashMap::new(),
            snap_payload_delivered: false,
            ingress_buf: Vec::new(),
            ingress_pos: 0,
            ingress_peek_proto: false,
            snap_ingress_pos: 0,
            snap_ingress_peek_proto: false,
            post_payload_write_flushes: 0,
            single_shot: false,
            single_shot_eof_sent: false,
        }
    }

    pub fn preregister_inherited_listen_fd(&mut self, fd: i64) {
        self.listen_fds.insert(fd);
        self.bound_fds.insert(fd);
        self.listening_fds.insert(fd);
        self.inherited_fds.insert(fd);
    }

    pub fn set_stdin_payload(&mut self, bytes: Vec<u8>) {
        self.stdin_payload = bytes;
        self.stdin_pos = 0;
    }

    pub fn set_bootstrap_seed(&mut self, bytes: Vec<u8>) {
        self.bootstrap_seed = bytes;
    }

    pub fn set_ingress_payload(&mut self, bytes: Vec<u8>) {
        self.ingress_buf = bytes;
        self.ingress_pos = 0;
    }

    fn alloc_fd(&mut self, is_client: bool) -> i64 {
        if is_client {
            let fd = self.next_client_fd;
            self.next_client_fd += 1;
            self.client_fds.insert(fd);
            fd
        } else {
            let fd = self.next_listen_fd;
            self.next_listen_fd += 1;
            self.listen_fds.insert(fd);
            fd
        }
    }

    #[inline]
    pub fn is_virtual_fd(&self, fd: i64) -> bool {
        self.listen_fds.contains(&fd) || self.client_fds.contains(&fd)
    }

    #[inline]
    fn is_netlink_fd(&self, fd: i64) -> bool {
        self.netlink_fds.contains(&fd)
    }

    fn alloc_netlink_fd(&mut self) -> i64 {
        let fd = self.next_netlink_fd;
        self.next_netlink_fd += 1;
        self.netlink_fds.insert(fd);
        fd
    }

    #[inline]
    fn is_unix_fd(&self, fd: i64) -> bool {
        self.unix_fds.contains(&fd)
    }

    fn alloc_unix_fd(&mut self) -> i64 {
        let fd = self.next_unix_fd;
        self.next_unix_fd += 1;
        self.unix_fds.insert(fd);
        fd
    }

    #[inline]
    pub fn has_pending_input(&self) -> bool {
        !self.payload_delivered
    }

    #[inline]
    fn input_drained(&self) -> bool {
        self.payload_delivered && (self.client_fds.is_empty() || self.single_shot)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_handle(
        &mut self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        pc: u64,
        sys_num: i32,
        a0: u64,
        a1: u64,
        a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> Option<SyscallAction> {
        let le = abi.arch.is_little_endian();

        if sys_num == abi.fcntl || (abi.fcntl64 >= 0 && sys_num == abi.fcntl64) {
            let fd = a0 as i64;
            if self.is_virtual_fd(fd) || self.is_unix_fd(fd) || self.is_netlink_fd(fd) {
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if (abi.fstat64 >= 0 && sys_num == abi.fstat64)
            || (abi.fstat >= 0 && sys_num == abi.fstat)
        {
            let fd = a0 as i64;
            if self.is_virtual_fd(fd) {
                write_sock_stat(mem, a1, le, abi.arch);
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if abi.socketcall < 0 && self.is_netlink_fd(a0 as i64) {
            return self.handle_netlink(abi, mem, le, sys_num, a0 as i64, a1, a2, _a3);
        }
        if abi.socketcall < 0 && self.is_unix_fd(a0 as i64) {
            return self.handle_unix(abi, mem, sys_num, a0 as i64, a1, a2);
        }

        if abi.socketcall >= 0 && sys_num == abi.socketcall {
            return self.handle_socketcall(mem, oracles, le, pc, a0 as u32, a1);
        }

        if sys_num == abi.socket {
            const AF_NETLINK: u64 = 16;
            const AF_UNIX: u64 = 1;
            if a0 == AF_NETLINK {
                return Some(SyscallAction::Skip(self.alloc_netlink_fd()));
            }
            if a0 == AF_UNIX {
                return Some(SyscallAction::Skip(self.alloc_unix_fd()));
            }
            return Some(SyscallAction::Skip(self.alloc_fd(false)));
        }

        if sys_num == abi.connect {
            let fd = a0 as i64;
            if self.is_virtual_fd(fd) {
                self.listen_fds.remove(&fd);
                self.bound_fds.remove(&fd);
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if sys_num == abi.getpeername {
            let fd = a0 as i64;
            if self.inherited_fds.contains(&fd) {
                const ENOTCONN: i64 = 107;
                return Some(SyscallAction::Skip(-ENOTCONN));
            }
        }

        if sys_num == abi.bind
            || sys_num == abi.listen
            || sys_num == abi.setsockopt
            || sys_num == abi.getsockopt
            || sys_num == abi.getsockname
            || sys_num == abi.getpeername
            || sys_num == abi.shutdown
        {
            let fd = a0 as i64;
            if self.is_virtual_fd(fd) {
                if sys_num == abi.bind || sys_num == abi.listen {
                    self.bound_fds.insert(fd);
                    if sys_num == abi.listen {
                        self.listening_fds.insert(fd);
                    }
                }
                if sys_num == abi.getsockname || sys_num == abi.getpeername {
                    write_peer_sockaddr_in(mem, a1, a2, le);
                }
                return Some(SyscallAction::Skip(0));
            }
            return None;
        }

        if sys_num == abi.accept || sys_num == abi.accept4 {
            if self.is_virtual_fd(a0 as i64) {
                if self.payload_delivered && self.client_fds.is_empty() {
                    return Some(SyscallAction::EndIteration);
                }
                let new_fd = self.alloc_fd(true);
                write_peer_sockaddr_in(mem, a1, a2, le);
                return Some(SyscallAction::Skip(new_fd));
            }
            return None;
        }

        if sys_num == abi.select {
            if self.payload_delivered && self.client_fds.is_empty() {
                return Some(SyscallAction::EndIteration);
            }
            return self.handle_select(mem, a0 as i32, a1, a2);
        }
        if sys_num == abi.poll {
            if self.input_drained() {
                return Some(SyscallAction::EndIteration);
            }
            return self.handle_poll(mem, le, a0, a1 as usize);
        }
        if sys_num == abi.epoll_wait {
            if self.input_drained() {
                return Some(SyscallAction::EndIteration);
            }
            return Some(SyscallAction::Skip(if self.payload_delivered { 0 } else { 1 }));
        }

        if sys_num == abi.recv || sys_num == abi.recvfrom || sys_num == abi.read {
            let fd = a0 as i64;
            if self.stdin_ingress && sys_num == abi.read && fd == 0 {
                return Some(self.handle_stdin_read(mem, oracles, a1, a2 as usize));
            }
            if self.is_virtual_fd(fd) {
                let is_peek = (sys_num == abi.recv || sys_num == abi.recvfrom) && (_a3 & 2) != 0;
                return Some(self.handle_ingress_read(mem, oracles, a1, a2 as usize, is_peek));
            }
            return None;
        }

        if sys_num == abi.send || sys_num == abi.sendto || sys_num == abi.write {
            if self.is_virtual_fd(a0 as i64) {
                if std::env::var_os("FIRMFUZZ_DEBUG_DUMP_OUTBOUND").is_some() {
                    let n = (a2 as usize).min(4096);
                    let mut buf = vec![0u8; n];
                    if mem.read_guest(a1, &mut buf).is_ok() {
                        eprintln!(
                            "[firmfuzz-debug] outbound fd={} len={} bytes={:?}",
                            a0,
                            a2,
                            String::from_utf8_lossy(&buf)
                        );
                    }
                }
                let v = oracles.info_leak.on_outbound_send(
                    mem,
                    &oracles.alloc_table,
                    a1,
                    a2 as usize,
                    pc,
                    &self.ingress_buf,
                );
                oracles.latch(v);
                return Some(SyscallAction::Skip(a2 as i64));
            }
            return None;
        }

        if abi.recvmsg >= 0 && sys_num == abi.recvmsg {
            if self.is_virtual_fd(a0 as i64) {
                let is_64 = abi.arch.is_64bit();
                return Some(self.handle_ingress_recvmsg(mem, oracles, a1, a2, le, is_64));
            }
            return None;
        }
        if abi.sendmsg >= 0 && sys_num == abi.sendmsg {
            if self.is_virtual_fd(a0 as i64) {
                let is_64 = abi.arch.is_64bit();
                return Some(self.handle_virtual_sendmsg(mem, oracles, a1, le, is_64, pc));
            }
            return None;
        }

        if abi.dup2 >= 0 && sys_num == abi.dup2 {
            let oldfd = a0 as i64;
            let newfd = a1 as i64;
            if self.is_virtual_fd(oldfd) {
                if self.client_fds.contains(&oldfd) {
                    self.client_fds.insert(newfd);
                }
                if self.listen_fds.contains(&oldfd) {
                    self.listen_fds.insert(newfd);
                }
                return Some(SyscallAction::Skip(newfd));
            }
            return None;
        }

        if sys_num == abi.close {
            let fd = a0 as i64;
            if self.is_virtual_fd(fd) {
                let was_client = self.client_fds.remove(&fd);
                self.listen_fds.remove(&fd);
                self.bound_fds.remove(&fd);
                if was_client && self.payload_delivered {
                    return Some(SyscallAction::EndIteration);
                }
                return Some(SyscallAction::Skip(0));
            }
        }

        None
    }

    fn handle_ingress_read(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        buf_addr: u64,
        max_len: usize,
        is_peek: bool,
    ) -> SyscallAction {
        oracles.loop_dos.on_input_read();
        if self.code_seam_mode && !self.snapshot_taken {
            if !self.payload_delivered {
                self.payload_delivered = true;
                let n = self.bootstrap_seed.len().min(max_len);
                if n > 0 && mem.write_guest(buf_addr, &self.bootstrap_seed[..n]).is_err() {
                    return SyscallAction::Skip(-14);
                }
                return SyscallAction::Skip(n as i64);
            }
            return SyscallAction::EndIteration;
        }
        if !self.payload_delivered {
            self.payload_delivered = true;
            self.ingress_peek_proto = is_peek;
            return SyscallAction::SnapshotAndInject { buf_addr, max_len };
        }
        if self.ingress_peek_proto && !self.ingress_buf.is_empty() {
            let remaining = self.ingress_buf.len().saturating_sub(self.ingress_pos);
            let n = remaining.min(max_len);
            if n > 0
                && mem
                    .write_guest(buf_addr, &self.ingress_buf[self.ingress_pos..self.ingress_pos + n])
                    .is_err()
            {
                return SyscallAction::Skip(-14);
            }
            if !is_peek {
                self.ingress_pos += n;
            }
            return SyscallAction::Skip(n as i64);
        }
        if self.single_shot {
            if self.single_shot_eof_sent {
                return SyscallAction::EndIteration;
            }
            self.single_shot_eof_sent = true;
            return SyscallAction::Skip(0);
        }
        SyscallAction::EndIteration
    }

    fn handle_ingress_recvmsg(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        msg_addr: u64,
        flags: u64,
        le: bool,
        is_64: bool,
    ) -> SyscallAction {
        oracles.loop_dos.on_input_read();
        let is_peek = (flags & 2) != 0;
        let is_trunc = (flags & 0x20) != 0;
        let ps: u64 = if is_64 { 8 } else { 4 };
        let (o_name, o_namelen, o_iov, o_iovlen, o_ctrl, o_ctrllen, o_flags) = if is_64 {
            (0u64, 8u64, 16u64, 24u64, 32u64, 40u64, 48u64)
        } else {
            (0u64, 4u64, 8u64, 12u64, 16u64, 20u64, 24u64)
        };
        let rd_ptr = |a: u64| -> u64 {
            if is_64 {
                mem.read_u64_e(a, le).unwrap_or(0)
            } else {
                mem.read_u32_e(a, le).unwrap_or(0) as u64
            }
        };
        let wr_word = |a: u64, v: u64| {
            let _ = mem.write_u32_e(a, v as u32, le);
            if is_64 {
                let _ = mem.write_u32_e(a + 4, (v >> 32) as u32, le);
            }
        };

        let iov_ptr = rd_ptr(msg_addr + o_iov);
        let iov_cnt = rd_ptr(msg_addr + o_iovlen);
        let mut buf_addr = 0u64;
        let mut buf_len = 0usize;
        if iov_ptr != 0 && iov_cnt > 0 {
            buf_addr = rd_ptr(iov_ptr);
            buf_len = rd_ptr(iov_ptr + ps) as usize;
        }

        let populate_msghdr_meta = |mem: &dyn GuestMem| {
            let name_ptr = rd_ptr(msg_addr + o_name);
            let name_cap = mem.read_u32_e(msg_addr + o_namelen, le).unwrap_or(0);
            if name_ptr != 0 && name_cap >= 16 {
                let mut sa = [0u8; 16];
                let fam = 2u16;
                if le {
                    sa[0] = fam as u8;
                    sa[1] = (fam >> 8) as u8;
                } else {
                    sa[0] = (fam >> 8) as u8;
                    sa[1] = fam as u8;
                }
                sa[2] = 0;
                sa[3] = 68;
                let _ = mem.write_guest(name_ptr, &sa);
                let _ = mem.write_u32_e(msg_addr + o_namelen, 16, le);
            }

            let ctrl_ptr = rd_ptr(msg_addr + o_ctrl);
            let ctrl_cap = rd_ptr(msg_addr + o_ctrllen) as usize;
            let cmsghdr_sz = if is_64 { 16usize } else { 12usize };
            let need = cmsghdr_sz + 12;
            if ctrl_ptr != 0 && ctrl_cap >= need {
                let (o_level, o_type, o_data) = if is_64 {
                    (8u64, 12u64, 16u64)
                } else {
                    (4u64, 8u64, 12u64)
                };
                wr_word(ctrl_ptr, need as u64);
                let _ = mem.write_u32_e(ctrl_ptr + o_level, 0, le);
                let _ = mem.write_u32_e(ctrl_ptr + o_type, 8, le);
                let _ = mem.write_u32_e(ctrl_ptr + o_data, 1, le);
                let ip = [0xC0u8, 0xA8, 0x01, 0x01];
                let _ = mem.write_guest(ctrl_ptr + o_data + 4, &ip);
                let _ = mem.write_guest(ctrl_ptr + o_data + 8, &ip);
                wr_word(msg_addr + o_ctrllen, need as u64);
            } else {
                wr_word(msg_addr + o_ctrllen, 0);
            }
            let _ = mem.write_u32_e(msg_addr + o_flags, 0, le);
        };

        if !self.payload_delivered {
            self.payload_delivered = true;
            self.ingress_peek_proto = is_peek;
            populate_msghdr_meta(mem);
            return SyscallAction::SnapshotAndInject { buf_addr, max_len: buf_len };
        }

        if self.ingress_peek_proto && !self.ingress_buf.is_empty() {
            let remaining = self.ingress_buf.len().saturating_sub(self.ingress_pos);
            if remaining == 0 {
                return SyscallAction::EndIteration;
            }
            let n = remaining.min(buf_len);
            if n > 0
                && buf_addr != 0
                && mem
                    .write_guest(buf_addr, &self.ingress_buf[self.ingress_pos..self.ingress_pos + n])
                    .is_err()
            {
                return SyscallAction::Skip(-14);
            }
            populate_msghdr_meta(mem);
            if !is_peek {
                self.ingress_pos += n;
            }
            let ret = if is_trunc { remaining } else { n };
            return SyscallAction::Skip(ret as i64);
        }

        SyscallAction::EndIteration
    }

    fn handle_virtual_sendmsg(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        msg_addr: u64,
        le: bool,
        is_64: bool,
        pc: u64,
    ) -> SyscallAction {
        let ps: u64 = if is_64 { 8 } else { 4 };
        let (o_iov, o_iovlen) = if is_64 { (16u64, 24u64) } else { (8u64, 12u64) };
        let rd_ptr = |a: u64| -> u64 {
            if is_64 {
                mem.read_u64_e(a, le).unwrap_or(0)
            } else {
                mem.read_u32_e(a, le).unwrap_or(0) as u64
            }
        };
        let iov_ptr = rd_ptr(msg_addr + o_iov);
        let iov_cnt = rd_ptr(msg_addr + o_iovlen) as usize;
        let mut total = 0i64;
        let mut first_base = 0u64;
        let mut first_len = 0usize;
        if iov_ptr != 0 {
            for i in 0..iov_cnt.min(16) {
                let e = iov_ptr + (i as u64) * (ps * 2);
                let base = rd_ptr(e);
                let len = rd_ptr(e + ps) as usize;
                if i == 0 {
                    first_base = base;
                    first_len = len;
                }
                total += len as i64;
            }
        }
        if first_base != 0 && first_len > 0 {
            let v = oracles.info_leak.on_outbound_send(
                mem,
                &oracles.alloc_table,
                first_base,
                first_len,
                pc,
                &self.ingress_buf,
            );
            oracles.latch(v);
        }
        SyscallAction::Skip(total)
    }

    fn msg_first_iov(&self, mem: &dyn GuestMem, msg_addr: u64, le: bool, is_64: bool) -> (u64, usize) {
        let ps: u64 = if is_64 { 8 } else { 4 };
        let (o_iov, o_iovlen) = if is_64 { (16u64, 24u64) } else { (8u64, 12u64) };
        let rd = |a: u64| -> u64 {
            if is_64 {
                mem.read_u64_e(a, le).unwrap_or(0)
            } else {
                mem.read_u32_e(a, le).unwrap_or(0) as u64
            }
        };
        let iov_ptr = rd(msg_addr + o_iov);
        let iov_cnt = rd(msg_addr + o_iovlen);
        if iov_ptr == 0 || iov_cnt == 0 {
            return (0, 0);
        }
        (rd(iov_ptr), rd(iov_ptr + ps) as usize)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_unix(
        &mut self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        sys_num: i32,
        fd: i64,
        a1: u64,
        a2: u64,
    ) -> Option<SyscallAction> {
        if sys_num == abi.close {
            self.unix_fds.remove(&fd);
            return Some(SyscallAction::Skip(0));
        }
        if sys_num == abi.bind
            || sys_num == abi.connect
            || sys_num == abi.listen
            || sys_num == abi.setsockopt
            || sys_num == abi.getsockopt
            || sys_num == abi.shutdown
        {
            return Some(SyscallAction::Skip(0));
        }
        if sys_num == abi.send || sys_num == abi.sendto || sys_num == abi.write {
            return Some(SyscallAction::Skip(a2 as i64));
        }
        if sys_num == abi.recv || sys_num == abi.recvfrom || sys_num == abi.read {
            let cap = (a2 as usize).min(2048);
            if a1 != 0 && cap > 0 {
                let zeros = vec![0u8; cap];
                let _ = mem.write_guest(a1, &zeros);
            }
            return Some(SyscallAction::Skip(cap as i64));
        }
        Some(SyscallAction::Skip(0))
    }

    fn handle_netlink(
        &mut self,
        abi: &SyscallAbi,
        mem: &dyn GuestMem,
        le: bool,
        sys_num: i32,
        fd: i64,
        a1: u64,
        a2: u64,
        a3: u64,
    ) -> Option<SyscallAction> {
        const MSG_PEEK: u64 = 0x2;
        let is_64 = abi.arch.is_64bit();

        if sys_num == abi.close {
            self.netlink_fds.remove(&fd);
            self.netlink_pending.remove(&fd);
            self.netlink_pids.remove(&fd);
            return Some(SyscallAction::Skip(0));
        }
        if sys_num == abi.bind {
            let nl_pid = if a1 != 0 && a2 >= 12 {
                mem.read_u32_e(a1 + 4, le).unwrap_or(0)
            } else {
                0
            };
            let effective_pid = if nl_pid != 0 {
                nl_pid
            } else {
                std::process::id()
            };
            self.netlink_pids.insert(fd, effective_pid);
            return Some(SyscallAction::Skip(0));
        }
        if sys_num == abi.connect
            || sys_num == abi.setsockopt
            || sys_num == abi.getsockopt
            || sys_num == abi.listen
            || sys_num == abi.shutdown
        {
            return Some(SyscallAction::Skip(0));
        }
        if sys_num == abi.getsockname || sys_num == abi.getpeername {
            if a1 != 0 && a2 != 0 && mem.read_u32_e(a2, le).unwrap_or(0) >= 12 {
                let mut sa = [0u8; 12];
                if le {
                    sa[0] = 16;
                } else {
                    sa[1] = 16;
                }
                let nl_pid = self
                    .netlink_pids
                    .get(&fd)
                    .copied()
                    .unwrap_or_else(std::process::id);
                let pid = if le {
                    nl_pid.to_le_bytes()
                } else {
                    nl_pid.to_be_bytes()
                };
                sa[4..8].copy_from_slice(&pid);
                let _ = mem.write_guest(a1, &sa);
                let _ = mem.write_u32_e(a2, 12, le);
            }
            return Some(SyscallAction::Skip(0));
        }

        let is_send = sys_num == abi.send || sys_num == abi.sendto || sys_num == abi.write;
        let is_sendmsg = abi.sendmsg >= 0 && sys_num == abi.sendmsg;
        if is_send || is_sendmsg {
            let (hdr_addr, nbytes) = if is_sendmsg {
                let (base, len) = self.msg_first_iov(mem, a1, le, is_64);
                (base, len as i64)
            } else {
                (a1, a2 as i64)
            };
            if hdr_addr != 0 {
                let ntype = mem.read_u16_e(hdr_addr + 4, le).unwrap_or(0);
                let seq = mem.read_u32_e(hdr_addr + 8, le).unwrap_or(0);
                self.netlink_pending.insert(fd, (ntype, seq));
            }
            return Some(SyscallAction::Skip(nbytes.max(0)));
        }

        const MSG_TRUNC: u64 = 0x20;
        let is_recv = sys_num == abi.recv || sys_num == abi.recvfrom || sys_num == abi.read;
        let is_recvmsg = abi.recvmsg >= 0 && sys_num == abi.recvmsg;
        if is_recv || is_recvmsg {
            let (buf_addr, cap, flags) = if is_recvmsg {
                let (b, c) = self.msg_first_iov(mem, a1, le, is_64);
                (b, c, a2)
            } else if sys_num == abi.read {
                (a1, a2 as usize, 0)
            } else {
                (a1, a2 as usize, a3)
            };
            let (req_type, seq) = self.netlink_pending.get(&fd).copied().unwrap_or((0, 0));
            let nl_pid = self
                .netlink_pids
                .get(&fd)
                .copied()
                .unwrap_or_else(std::process::id);
            let reply = build_netlink_dump(req_type, seq, nl_pid, le);
            let full = reply.len();
            let n_written = full.min(cap);
            if buf_addr != 0 && n_written > 0 {
                let _ = mem.write_guest(buf_addr, &reply[..n_written]);
            }
            if is_recvmsg && a1 != 0 {
                self.fill_netlink_msghdr(mem, a1, le, is_64, full > cap);
            }
            let ret = if flags & MSG_TRUNC != 0 { full } else { n_written };
            return Some(SyscallAction::Skip(ret as i64));
        }

        let _ = MSG_PEEK;
        Some(SyscallAction::Skip(0))
    }

    fn fill_netlink_msghdr(
        &self,
        mem: &dyn GuestMem,
        msg_addr: u64,
        le: bool,
        is_64: bool,
        truncated: bool,
    ) {
        let (o_name, o_namelen, o_ctrllen, o_flags) = if is_64 {
            (0u64, 8u64, 40u64, 48u64)
        } else {
            (0u64, 4u64, 20u64, 24u64)
        };
        let rd = |a: u64| -> u64 {
            if is_64 {
                mem.read_u64_e(a, le).unwrap_or(0)
            } else {
                mem.read_u32_e(a, le).unwrap_or(0) as u64
            }
        };
        let name_ptr = rd(msg_addr + o_name);
        let name_cap = mem.read_u32_e(msg_addr + o_namelen, le).unwrap_or(0);
        if name_ptr != 0 && name_cap >= 12 {
            let mut sa = [0u8; 12];
            if le {
                sa[0] = 16;
            } else {
                sa[1] = 16;
            }
            let _ = mem.write_guest(name_ptr, &sa);
            let _ = mem.write_u32_e(msg_addr + o_namelen, 12, le);
        }
        let _ = mem.write_u32_e(msg_addr + o_ctrllen, 0, le);
        if is_64 {
            let _ = mem.write_u32_e(msg_addr + o_ctrllen + 4, 0, le);
        }
        let _ = mem.write_u32_e(msg_addr + o_flags, if truncated { 0x20 } else { 0 }, le);
    }

    fn handle_stdin_read(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        buf_addr: u64,
        max_len: usize,
    ) -> SyscallAction {
        oracles.loop_dos.on_input_read();
        if self.stdin_pos >= self.stdin_payload.len() {
            return SyscallAction::Skip(0);
        }
        let rem = &self.stdin_payload[self.stdin_pos..];
        let n = rem.len().min(max_len);
        if n > 0 && mem.write_guest(buf_addr, &rem[..n]).is_err() {
            return SyscallAction::Skip(-14);
        }
        self.stdin_pos += n;
        SyscallAction::Skip(n as i64)
    }

    fn prioritized_fds(&self) -> impl Iterator<Item = i64> + '_ {
        self.client_fds
            .iter()
            .chain(self.listening_fds.iter())
            .chain(
                self.bound_fds
                    .iter()
                    .filter(|fd| !self.listening_fds.contains(fd)),
            )
            .chain(
                self.listen_fds
                    .iter()
                    .filter(|fd| !self.bound_fds.contains(fd) && !self.listening_fds.contains(fd)),
            )
            .copied()
    }

    fn handle_select(
        &mut self,
        mem: &dyn GuestMem,
        nfds: i32,
        readfds_ptr: u64,
        writefds_ptr: u64,
    ) -> Option<SyscallAction> {
        if nfds <= 0 {
            return None;
        }
        let nbytes = ((nfds + 7) / 8) as usize;

        if self.payload_delivered && writefds_ptr != 0 && self.post_payload_write_flushes < 2 {
            let mut wbuf = vec![0u8; nbytes];
            if mem.read_guest(writefds_ptr, &mut wbuf).is_ok() {
                let mut ready_w = vec![0u8; nbytes];
                let mut wcount = 0i64;
                let max_fd = nfds.min(1024);
                for fd in (VIRTUAL_LISTEN_FD_BASE as i32)..max_fd {
                    let bi = (fd / 8) as usize;
                    let mask = 1u8 << (fd % 8);
                    if bi < wbuf.len() && (wbuf[bi] & mask) != 0 {
                        ready_w[bi] |= mask;
                        wcount += 1;
                    }
                }
                if wcount > 0 {
                    self.post_payload_write_flushes += 1;
                    if readfds_ptr != 0 {
                        let _ = mem.write_guest(readfds_ptr, &vec![0u8; nbytes]);
                    }
                    let _ = mem.write_guest(writefds_ptr, &ready_w);
                    return Some(SyscallAction::Skip(wcount));
                }
            }
        }

        if self.input_drained() {
            return Some(SyscallAction::EndIteration);
        }

        if readfds_ptr == 0 {
            return None;
        }
        let ready_fd = self.prioritized_fds().find(|&fd| {
            if fd < 0 || (fd as i32) >= nfds {
                return false;
            }
            let byte_idx = (fd / 8) as u64;
            let bit_mask = 1u8 << (fd % 8);
            let mut b = [0u8; 1];
            mem.read_guest(readfds_ptr + byte_idx, &mut b).is_ok() && (b[0] & bit_mask) != 0
        })?;

        if self.payload_delivered {
            return Some(SyscallAction::EndIteration);
        }

        let mut cleared = vec![0u8; nbytes];
        let byte_idx = (ready_fd / 8) as usize;
        if byte_idx < cleared.len() {
            cleared[byte_idx] = 1u8 << (ready_fd % 8);
        }
        let _ = mem.write_guest(readfds_ptr, &cleared);
        Some(SyscallAction::Skip(1))
    }

    fn handle_poll(
        &self,
        mem: &dyn GuestMem,
        le: bool,
        fds_ptr: u64,
        nfds: usize,
    ) -> Option<SyscallAction> {
        if fds_ptr == 0 || nfds == 0 || nfds > 1024 {
            return None;
        }
        let mut entries: Vec<(usize, i64)> = Vec::new();
        for i in 0..nfds {
            let entry = fds_ptr + (i as u64) * 8;
            let Ok(raw_fd) = mem.read_u32_e(entry, le) else {
                break;
            };
            let fd = raw_fd as i32 as i64;
            if self.is_virtual_fd(fd) {
                let _ = mem.write_u16_e(entry + 6, 0, le);
                let events = mem.read_u16_e(entry + 4, le).unwrap_or(0);
                if events == 0 || (events & 0x0001) != 0 {
                    entries.push((i, fd));
                }
            }
        }
        if entries.is_empty() {
            return if self.payload_delivered {
                Some(SyscallAction::Skip(0))
            } else {
                None
            };
        }
        if self.payload_delivered {
            return Some(SyscallAction::Skip(0));
        }
        let ready_idx = self
            .prioritized_fds()
            .find_map(|fd| entries.iter().find(|&&(_, efd)| efd == fd).map(|&(idx, _)| idx));
        if let Some(idx) = ready_idx {
            let entry = fds_ptr + (idx as u64) * 8;
            let _ = mem.write_u16_e(entry + 6, 0x0001, le);
            Some(SyscallAction::Skip(1))
        } else {
            None
        }
    }

    fn handle_socketcall(
        &mut self,
        mem: &dyn GuestMem,
        oracles: &mut OracleSuite,
        le: bool,
        pc: u64,
        call: u32,
        args_ptr: u64,
    ) -> Option<SyscallAction> {
        let arg = |idx: u64| mem.read_word_e(args_ptr + idx * 4, le).unwrap_or(0);
        if call == socketcall_op::SOCKET {
            return Some(SyscallAction::Skip(self.alloc_fd(false)));
        }

        let fd = arg(0) as i32 as i64;
        if !self.is_virtual_fd(fd) {
            return None;
        }

        match call {
            socketcall_op::BIND | socketcall_op::LISTEN => {
                self.bound_fds.insert(fd);
                Some(SyscallAction::Skip(0))
            }
            socketcall_op::CONNECT => {
                self.listen_fds.remove(&fd);
                self.bound_fds.remove(&fd);
                Some(SyscallAction::Skip(0))
            }
            socketcall_op::SETSOCKOPT
            | socketcall_op::GETSOCKOPT
            | socketcall_op::GETSOCKNAME
            | socketcall_op::GETPEERNAME
            | socketcall_op::SHUTDOWN => Some(SyscallAction::Skip(0)),
            socketcall_op::ACCEPT | socketcall_op::ACCEPT4 => {
                write_peer_sockaddr_in(mem, arg(1), arg(2), le);
                Some(SyscallAction::Skip(self.alloc_fd(true)))
            }
            socketcall_op::SEND | socketcall_op::SENDTO => {
                let v = oracles.info_leak.on_outbound_send(
                    mem,
                    &oracles.alloc_table,
                    arg(1),
                    arg(2) as usize,
                    pc,
                    &self.ingress_buf,
                );
                oracles.latch(v);
                Some(SyscallAction::Skip(arg(2) as i64))
            }
            socketcall_op::RECV | socketcall_op::RECVFROM => {
                let is_peek = (arg(3) & 2) != 0;
                Some(self.handle_ingress_read(mem, oracles, arg(1), arg(2) as usize, is_peek))
            }
            socketcall_op::RECVMSG => {
                Some(self.handle_ingress_recvmsg(mem, oracles, arg(1), arg(2), le, false))
            }
            socketcall_op::SENDMSG => {
                Some(self.handle_virtual_sendmsg(mem, oracles, arg(1), le, false, pc))
            }
            _ => Some(SyscallAction::Skip(0)),
        }
    }
}

fn nl_push_u16(v: &mut Vec<u8>, x: u16, le: bool) {
    if le {
        v.extend_from_slice(&x.to_le_bytes());
    } else {
        v.extend_from_slice(&x.to_be_bytes());
    }
}
fn nl_push_u32(v: &mut Vec<u8>, x: u32, le: bool) {
    if le {
        v.extend_from_slice(&x.to_le_bytes());
    } else {
        v.extend_from_slice(&x.to_be_bytes());
    }
}
fn nl_pad(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}
fn nl_push_rtattr(v: &mut Vec<u8>, rta_type: u16, data: &[u8], le: bool) {
    nl_push_u16(v, (4 + data.len()) as u16, le);
    nl_push_u16(v, rta_type, le);
    v.extend_from_slice(data);
    nl_pad(v);
}
fn nl_wrap(msg_type: u16, flags: u16, seq: u32, pid: u32, body: &[u8], le: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + body.len());
    nl_push_u32(&mut v, (16 + body.len()) as u32, le);
    nl_push_u16(&mut v, msg_type, le);
    nl_push_u16(&mut v, flags, le);
    nl_push_u32(&mut v, seq, le);
    nl_push_u32(&mut v, pid, le);
    v.extend_from_slice(body);
    nl_pad(&mut v);
    v
}

fn build_netlink_dump(req_type: u16, seq: u32, pid: u32, le: bool) -> Vec<u8> {
    const RTM_GETLINK: u16 = 18;
    const RTM_GETADDR: u16 = 22;
    const RTM_NEWLINK: u16 = 16;
    const RTM_NEWADDR: u16 = 20;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_MULTI: u16 = 2;

    let mut out = Vec::new();
    match req_type {
        RTM_GETLINK => {
            let mut body = Vec::new();
            body.push(0);
            body.push(0);
            nl_push_u16(&mut body, 1, le);
            nl_push_u32(&mut body, 1, le);
            nl_push_u32(&mut body, 0x1043, le);
            nl_push_u32(&mut body, 0, le);
            nl_push_rtattr(&mut body, 3, b"br0\0", le);
            nl_push_rtattr(&mut body, 1, &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55], le);
            let mut mtu = Vec::new();
            nl_push_u32(&mut mtu, 1500, le);
            nl_push_rtattr(&mut body, 4, &mtu, le);
            out.extend_from_slice(&nl_wrap(RTM_NEWLINK, NLM_F_MULTI, seq, pid, &body, le));
        }
        RTM_GETADDR => {
            let mut body = Vec::new();
            body.push(2);
            body.push(24);
            body.push(0x80);
            body.push(0);
            nl_push_u32(&mut body, 1, le);
            nl_push_rtattr(&mut body, 1, &[192, 168, 1, 1], le);
            nl_push_rtattr(&mut body, 2, &[192, 168, 1, 1], le);
            nl_push_rtattr(&mut body, 4, &[192, 168, 1, 255], le);
            nl_push_rtattr(&mut body, 3, b"br0\0", le);
            out.extend_from_slice(&nl_wrap(RTM_NEWADDR, NLM_F_MULTI, seq, pid, &body, le));
        }
        _ => {}
    }
    out.extend_from_slice(&nl_wrap(NLMSG_DONE, 0, seq, pid, &[0u8; 4], le));
    out
}

impl SnapshotResettable for NetworkVirt {
    fn checkpoint_snapshot(&mut self) {
        self.snapshot_taken = true;
        self.snap_listen_fds = self.listen_fds.clone();
        self.snap_client_fds = self.client_fds.clone();
        self.snap_bound_fds = self.bound_fds.clone();
        self.snap_listening_fds = self.listening_fds.clone();
        self.snap_next_listen_fd = self.next_listen_fd;
        self.snap_next_client_fd = self.next_client_fd;
        self.snap_netlink_fds = self.netlink_fds.clone();
        self.snap_next_netlink_fd = self.next_netlink_fd;
        self.snap_netlink_pending = self.netlink_pending.clone();
        self.snap_netlink_pids = self.netlink_pids.clone();
        self.snap_payload_delivered = self.payload_delivered;
        self.snap_ingress_pos = self.ingress_pos;
        self.snap_ingress_peek_proto = self.ingress_peek_proto;
    }

    fn restore_snapshot(&mut self) {
        self.listen_fds = self.snap_listen_fds.clone();
        self.client_fds = self.snap_client_fds.clone();
        self.bound_fds = self.snap_bound_fds.clone();
        self.listening_fds = self.snap_listening_fds.clone();
        self.next_listen_fd = self.snap_next_listen_fd;
        self.next_client_fd = self.snap_next_client_fd;
        self.netlink_fds = self.snap_netlink_fds.clone();
        self.next_netlink_fd = self.snap_next_netlink_fd;
        self.netlink_pending = self.snap_netlink_pending.clone();
        self.netlink_pids = self.snap_netlink_pids.clone();
        self.payload_delivered = if self.code_seam_mode {
            self.snap_payload_delivered
        } else {
            false
        };
        self.ingress_pos = self.snap_ingress_pos;
        self.ingress_peek_proto = self.snap_ingress_peek_proto;
        self.stdin_pos = 0;
        self.post_payload_write_flushes = 0;
        self.single_shot_eof_sent = false;
    }
}

fn write_sock_stat(mem: &dyn GuestMem, buf: u64, le: bool, arch: Arch) {
    if buf == 0 {
        return;
    }
    let (size, mode_off) = if matches!(arch, Arch::X86_64) {
        (144usize, 24u64)
    } else if matches!(arch, Arch::Aarch64) {
        (128usize, 16u64)
    } else {
        (96usize, 16u64)
    };
    let zeros = vec![0u8; size];
    let _ = mem.write_guest(buf, &zeros);
    let _ = mem.write_u32_e(buf + mode_off, 0o140000 | 0o666, le);
}

fn write_peer_sockaddr_in(mem: &dyn GuestMem, addr: u64, addrlen_ptr: u64, le: bool) {
    if addr == 0 || addrlen_ptr == 0 {
        return;
    }
    if mem.read_u32_e(addrlen_ptr, le).unwrap_or(0) < 16 {
        return;
    }
    let mut sa = [0u8; 16];
    let fam = 2u16;
    if le {
        sa[0] = fam as u8;
        sa[1] = (fam >> 8) as u8;
    } else {
        sa[0] = (fam >> 8) as u8;
        sa[1] = fam as u8;
    }
    let port = 12345u16.to_be_bytes();
    sa[2] = port[0];
    sa[3] = port[1];
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let _ = mem.write_guest(addr, &sa);
    let _ = mem.write_u32_e(addrlen_ptr, 16, le);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::guest::mock::MockGuest;

    #[test]
    fn fcntl_and_accept_sockaddr_on_virtual_fds() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let listen_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected listen fd, got {other:?}"),
        };
        let unix_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 1, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected unix fd, got {other:?}"),
        };
        let netlink_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 16, 3, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected netlink fd, got {other:?}"),
        };

        let sa_addr = 0x2000u64;
        let len_addr = 0x2100u64;
        g.poke_u32(len_addr, 32);
        let client_fd = match net.try_handle(
            &abi,
            &g,
            &mut oracles,
            0,
            abi.accept,
            listen_fd,
            sa_addr,
            len_addr,
            0,
            0,
            0,
        ) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected client fd, got {other:?}"),
        };
        assert!(net.is_virtual_fd(client_fd as i64));
        assert_eq!(g.read_u32_e(len_addr, true).unwrap(), 16);
        assert_eq!(g.read_u16_e(sa_addr, true).unwrap(), 2);
        assert_eq!(g.peek(sa_addr + 2, 2), 12345u16.to_be_bytes());
        assert_eq!(g.peek(sa_addr + 4, 4), vec![127, 0, 0, 1]);
        assert_eq!(g.peek(sa_addr + 8, 8), vec![0; 8]);

        for &fd in &[listen_fd, client_fd, unix_fd, netlink_fd] {
            assert_eq!(
                net.try_handle(&abi, &g, &mut oracles, 0, abi.fcntl, fd, 4, 0x800, 0, 0, 0),
                Some(SyscallAction::Skip(0))
            );
            assert_eq!(
                net.try_handle(&abi, &g, &mut oracles, 0, abi.fcntl64, fd, 4, 0x800, 0, 0, 0),
                Some(SyscallAction::Skip(0))
            );
        }

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.fcntl, 3, 4, 0x800, 0, 0, 0),
            None
        );
    }

    #[test]
    fn accept_sockaddr_big_endian_and_short_addrlen() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::Mips32Be);
        let g = MockGuest::new(false);

        let listen_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected listen fd, got {other:?}"),
        };

        let sa_addr = 0x3000u64;
        let len_addr = 0x3100u64;
        g.poke(sa_addr, &[0xAA; 16]);
        g.poke_u32(len_addr, 8);
        let _ = net.try_handle(&abi, &g, &mut oracles, 0, abi.accept, listen_fd, sa_addr, len_addr, 0, 0, 0);
        assert_eq!(g.peek(sa_addr, 16), vec![0xAA; 16]);
        assert_eq!(g.read_u32_e(len_addr, false).unwrap(), 8);

        g.poke_u32(len_addr, 16);
        let _ = net.try_handle(&abi, &g, &mut oracles, 0, abi.accept4, listen_fd, sa_addr, len_addr, 0, 0, 0);
        assert_eq!(g.read_u32_e(len_addr, false).unwrap(), 16);
        assert_eq!(g.read_u16_e(sa_addr, false).unwrap(), 2);
        assert_eq!(g.peek(sa_addr + 2, 2), 12345u16.to_be_bytes());
        assert_eq!(g.peek(sa_addr + 4, 4), vec![127, 0, 0, 1]);
    }

    #[test]
    fn select_and_poll_prefer_client_then_bound_then_listen_deterministically() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let unbound_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 2, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        let bound_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 2, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        let conn_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 2, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.bind, bound_fd, 0, 0, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.bind, conn_fd, 0, 0, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.connect, conn_fd, 0, 0, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert!(!net.is_virtual_fd(conn_fd as i64));

        let poll_addr = 0x4000u64;
        g.poke_u32(poll_addr, unbound_fd as u32);
        g.write_u16_e(poll_addr + 4, 0x0001, true).unwrap();
        g.write_u16_e(poll_addr + 6, 0, true).unwrap();
        g.poke_u32(poll_addr + 8, bound_fd as u32);
        g.write_u16_e(poll_addr + 12, 0x0001, true).unwrap();
        g.write_u16_e(poll_addr + 14, 0, true).unwrap();

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.poll, poll_addr, 2, 0, 0, 0, 0),
            Some(SyscallAction::Skip(1))
        );
        assert_eq!(g.read_u16_e(poll_addr + 6, true).unwrap(), 0);
        assert_eq!(g.read_u16_e(poll_addr + 14, true).unwrap(), 0x0001);

        let readfds = 0x4200u64;
        let nfds = (bound_fd + 1) as u64;
        let nbytes = ((nfds + 7) / 8) as usize;
        let mut set = vec![0u8; nbytes];
        set[(unbound_fd / 8) as usize] |= 1u8 << (unbound_fd % 8);
        set[(bound_fd / 8) as usize] |= 1u8 << (bound_fd % 8);
        g.poke(readfds, &set);
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.select, nfds, readfds, 0, 0, 0, 0),
            Some(SyscallAction::Skip(1))
        );
        let out_fds = g.peek(readfds, nbytes);
        assert_eq!(out_fds[(unbound_fd / 8) as usize] & (1u8 << (unbound_fd % 8)), 0);
        assert_ne!(out_fds[(bound_fd / 8) as usize] & (1u8 << (bound_fd % 8)), 0);

        net.checkpoint_snapshot();
        let client_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.accept, bound_fd, 0, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected client fd, got {other:?}"),
        };
        g.poke_u32(poll_addr, bound_fd as u32);
        g.write_u16_e(poll_addr + 4, 0x0001, true).unwrap();
        g.poke_u32(poll_addr + 8, client_fd as u32);
        g.write_u16_e(poll_addr + 12, 0x0001, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.poll, poll_addr, 2, 0, 0, 0, 0),
            Some(SyscallAction::Skip(1))
        );
        assert_eq!(g.read_u16_e(poll_addr + 6, true).unwrap(), 0);
        assert_eq!(g.read_u16_e(poll_addr + 14, true).unwrap(), 0x0001);

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.close, bound_fd, 0, 0, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        net.restore_snapshot();
        assert!(net.bound_fds.contains(&(bound_fd as i64)));
        assert!(!net.is_virtual_fd(client_fd as i64));
    }

    #[test]
    fn netlink_bind_nl_pid_and_recvmsg_peek_trunc() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let nl_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 16, 3, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected netlink fd, got {other:?}"),
        };

        let bind_sa = 0x1000u64;
        g.write_u16_e(bind_sa, 16, true).unwrap();
        g.write_u16_e(bind_sa + 2, 0, true).unwrap();
        g.write_u32_e(bind_sa + 4, 0x1234, true).unwrap();
        g.write_u32_e(bind_sa + 8, 0, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.bind, nl_fd, bind_sa, 12, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );

        let out_sa = 0x1100u64;
        let out_len = 0x1120u64;
        g.write_u32_e(out_len, 12, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.getsockname, nl_fd, out_sa, out_len, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(g.read_u32_e(out_sa + 4, true).unwrap(), 0x1234);

        let req = 0x1200u64;
        g.write_u32_e(req, 20, true).unwrap();
        g.write_u16_e(req + 4, 22, true).unwrap();
        g.write_u32_e(req + 8, 7, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.sendto, nl_fd, req, 20, 0, 0, 0),
            Some(SyscallAction::Skip(20))
        );

        let msg = 0x1300u64;
        let iov = 0x1400u64;
        let name = 0x1500u64;
        let buf = 0x1600u64;
        g.write_u32_e(iov, 0, true).unwrap();
        g.write_u32_e(iov + 4, 0, true).unwrap();
        g.write_u32_e(msg, name as u32, true).unwrap();
        g.write_u32_e(msg + 4, 12, true).unwrap();
        g.write_u32_e(msg + 8, iov as u32, true).unwrap();
        g.write_u32_e(msg + 12, 1, true).unwrap();

        let full_len = match net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, nl_fd, msg, 0x22, 0, 0, 0) {
            Some(SyscallAction::Skip(n)) => n as usize,
            other => panic!("expected full netlink len, got {other:?}"),
        };
        assert!(full_len > 32);
        assert_eq!(g.read_u32_e(msg + 24, true).unwrap(), 0x20);

        g.write_u32_e(iov, buf as u32, true).unwrap();
        g.write_u32_e(iov + 4, full_len as u32, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, nl_fd, msg, 0, 0, 0, 0),
            Some(SyscallAction::Skip(full_len as i64))
        );
        assert_eq!(g.read_u32_e(msg + 24, true).unwrap(), 0);
        assert_eq!(g.read_u32_e(name + 4, true).unwrap(), 0);
        assert_eq!(g.read_u32_e(buf + 8, true).unwrap(), 7);
        assert_eq!(g.read_u32_e(buf + 12, true).unwrap(), 0x1234);

        let nl_fd2 = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 16, 3, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected netlink fd2, got {other:?}"),
        };
        g.write_u32_e(bind_sa + 4, 0, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.bind, nl_fd2, bind_sa, 12, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        g.write_u32_e(out_len, 12, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.getsockname, nl_fd2, out_sa, out_len, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(g.read_u32_e(out_sa + 4, true).unwrap(), std::process::id());
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, nl_fd2, msg, 0, 0, 0, 0),
            Some(SyscallAction::Skip(20))
        );
        assert_eq!(g.read_u32_e(buf + 12, true).unwrap(), std::process::id());
    }

    #[test]
    fn select_flushes_virtual_writefds_after_payload_delivery() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let listen_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        let client_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.accept, listen_fd, 0, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected client fd, got {other:?}"),
        };
        net.payload_delivered = true;

        let pty_fd = 768u64;
        let nfds = pty_fd + 1;
        let nbytes = ((nfds + 7) / 8) as usize;
        let readfds = 0x5000u64;
        let writefds = 0x5200u64;
        let mut rset = vec![0u8; nbytes];
        let mut wset = vec![0u8; nbytes];
        rset[(client_fd / 8) as usize] |= 1u8 << (client_fd % 8);
        wset[(pty_fd / 8) as usize] |= 1u8 << (pty_fd % 8);
        g.poke(readfds, &rset);
        g.poke(writefds, &wset);

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.select, nfds, readfds, writefds, 0, 0, 0),
            Some(SyscallAction::Skip(1))
        );
        assert_eq!(g.peek(readfds, nbytes), vec![0u8; nbytes]);
        assert_ne!(g.peek(writefds, nbytes)[(pty_fd / 8) as usize] & (1u8 << (pty_fd % 8)), 0);

        g.poke(readfds, &rset);
        g.poke(writefds, &vec![0u8; nbytes]);
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.select, nfds, readfds, writefds, 0, 0, 0),
            Some(SyscallAction::EndIteration)
        );
    }

    #[test]
    fn recvmsg_msg_peek_then_consume_delivers_payload_and_ip_pktinfo() {
        let mut net = NetworkVirt::new();
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let sock = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 2, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };

        let msg = 0x6000u64;
        let iov = 0x6100u64;
        let name = 0x6200u64;
        let ctrl = 0x6300u64;
        let buf = 0x6400u64;
        g.write_u32_e(iov, buf as u32, true).unwrap();
        g.write_u32_e(iov + 4, 548, true).unwrap();
        g.write_u32_e(msg, name as u32, true).unwrap();
        g.write_u32_e(msg + 4, 16, true).unwrap();
        g.write_u32_e(msg + 8, iov as u32, true).unwrap();
        g.write_u32_e(msg + 12, 1, true).unwrap();
        g.write_u32_e(msg + 16, ctrl as u32, true).unwrap();
        g.write_u32_e(msg + 20, 32, true).unwrap();

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, sock, msg, 0x22, 0, 0, 0),
            Some(SyscallAction::SnapshotAndInject { buf_addr: buf, max_len: 548 })
        );
        net.ingress_buf = b"DHCPDISCOVER".to_vec();

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, sock, msg, 0, 0, 0, 0),
            Some(SyscallAction::Skip(12))
        );
        assert_eq!(g.peek(buf, 12), b"DHCPDISCOVER");
        assert_eq!(g.read_u32_e(ctrl + 12, true).unwrap(), 1);

        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.recvmsg, sock, msg, 0x22, 0, 0, 0),
            Some(SyscallAction::EndIteration)
        );
    }

    #[test]
    fn single_shot_post_payload_read_is_one_clean_eof_then_ends_iteration() {
        let mut net = NetworkVirt::new();
        net.single_shot = true;
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);
        net.set_ingress_payload(b"PAYLOAD".to_vec());

        let sock = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected socket fd, got {other:?}"),
        };
        let buf = 0x7000u64;
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.read, sock, buf, 64, 0, 0, 0),
            Some(SyscallAction::SnapshotAndInject { buf_addr: buf, max_len: 64 })
        );
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.read, sock, buf, 64, 0, 0, 0),
            Some(SyscallAction::Skip(0))
        );
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.read, sock, buf, 64, 0, 0, 0),
            Some(SyscallAction::EndIteration)
        );
    }

    #[test]
    fn single_shot_poll_and_epoll_drain_even_with_connected_client() {
        let mut net = NetworkVirt::new();
        net.single_shot = true;
        let mut oracles = OracleSuite::new(false, false);
        let abi = SyscallAbi::for_arch(Arch::ArmEabi);
        let g = MockGuest::new(true);

        let listen_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.socket, 2, 1, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected listen fd, got {other:?}"),
        };
        let client_fd = match net.try_handle(&abi, &g, &mut oracles, 0, abi.accept, listen_fd, 0, 0, 0, 0, 0) {
            Some(SyscallAction::Skip(fd)) => fd as u64,
            other => panic!("expected client fd, got {other:?}"),
        };
        net.payload_delivered = true;

        let poll_addr = 0x8000u64;
        g.poke_u32(poll_addr, client_fd as u32);
        g.write_u16_e(poll_addr + 4, 0x0001, true).unwrap();
        g.write_u16_e(poll_addr + 6, 0, true).unwrap();
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.poll, poll_addr, 1, 0, 0, 0, 0),
            Some(SyscallAction::EndIteration)
        );
        assert_eq!(
            net.try_handle(&abi, &g, &mut oracles, 0, abi.epoll_wait, 0, 0, 0, 0, 0, 0),
            Some(SyscallAction::EndIteration)
        );
    }
}
