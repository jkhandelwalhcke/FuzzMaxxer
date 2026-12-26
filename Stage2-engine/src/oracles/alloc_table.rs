use super::{GuestMem, OracleKind, OracleVerdict, SnapshotResettable};
use std::collections::{HashMap, VecDeque};

pub const REDZONE_SIZE: usize = 16;
pub const REDZONE_BYTE: u8 = 0xA5;
pub const FREED_POISON_BYTE: u8 = 0x5A;
const MAX_QUARANTINE: usize = 256;

#[derive(Debug, Clone)]
pub struct ChunkMeta {
    pub base: u64,
    pub req_size: usize,
    pub has_redzone: bool,
    pub alloc_pc: u64,
    pub free_pc: Option<u64>,
    pub freed: bool,
    pub freed_shadow: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct PendingAlloc {
    pub req_size: usize,
    pub caller_pc: u64,
    pub return_addr: u64,
    pub old_ptr: Option<u64>,
    pub pad_redzone: bool,
}

pub struct AllocTableOracle {
    pub enabled: bool,
    pub validation_enabled: bool,
    live: HashMap<u64, ChunkMeta>,
    freed: HashMap<u64, ChunkMeta>,
    quarantine_order: VecDeque<u64>,
    pending: Vec<PendingAlloc>,
    active_free: Option<(u64, u64, u64)>,
    pending_free_shadow: Vec<(u64, u64)>,

    snap_live: HashMap<u64, ChunkMeta>,
    snap_freed: HashMap<u64, ChunkMeta>,
    snap_quarantine: VecDeque<u64>,
    snap_validation_enabled: bool,
}

impl AllocTableOracle {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            validation_enabled: false,
            live: HashMap::with_capacity(512),
            freed: HashMap::with_capacity(256),
            quarantine_order: VecDeque::with_capacity(MAX_QUARANTINE),
            pending: Vec::with_capacity(8),
            active_free: None,
            pending_free_shadow: Vec::new(),
            snap_live: HashMap::new(),
            snap_freed: HashMap::new(),
            snap_quarantine: VecDeque::new(),
            snap_validation_enabled: false,
        }
    }

    pub fn is_reentrant_free(&mut self, ptr: u64, ret_addr: u64, sp: u64) -> bool {
        let key = (ptr, ret_addr & !1, sp);
        if self.active_free == Some(key) {
            return true;
        }
        self.active_free = Some(key);
        false
    }

    pub fn on_free_return(&mut self, mem: &dyn GuestMem, return_pc: u64) {
        let norm = return_pc & !1;
        if let Some((_, ret_addr, _)) = self.active_free {
            if ret_addr == norm {
                self.active_free = None;
            }
        }
        if let Some(idx) = self
            .pending_free_shadow
            .iter()
            .position(|&(_, exp_ret)| exp_ret == norm)
        {
            let (ptr, _) = self.pending_free_shadow.remove(idx);
            if let Some(meta) = self.freed.get_mut(&ptr) {
                let check_len = meta.req_size.min(4096);
                let mut shadow = vec![0u8; check_len];
                if mem.read_guest(meta.base, &mut shadow).is_ok() {
                    meta.freed_shadow = shadow;
                }
            }
            self.refresh_freelist_headers(mem);
        }
    }

    fn refresh_freelist_headers(&mut self, mem: &dyn GuestMem) {
        for meta in self.freed.values_mut() {
            if meta.freed_shadow.is_empty() {
                continue;
            }
            let n = meta.freed_shadow.len().min(16);
            let _ = mem.read_guest(meta.base, &mut meta.freed_shadow[..n]);
        }
    }

    pub fn has_pending_free_return_at(&self, pc: u64) -> bool {
        let n = pc & !1;
        self.pending_free_shadow.iter().any(|&(_, r)| r == n)
    }

    pub fn enable_validation(&mut self) {
        if self.enabled {
            self.validation_enabled = true;
        }
    }

    pub fn on_alloc_entry(
        &mut self,
        req_size: usize,
        caller_pc: u64,
        return_addr: u64,
        old_ptr: Option<u64>,
        pad_redzone: bool,
    ) -> usize {
        if !self.enabled {
            return req_size;
        }
        self.pending.push(PendingAlloc {
            req_size,
            caller_pc,
            return_addr,
            old_ptr,
            pad_redzone,
        });
        if pad_redzone {
            req_size.saturating_add(REDZONE_SIZE)
        } else {
            req_size
        }
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn has_pending_return_at(&self, pc: u64) -> bool {
        let n = pc & !1;
        self.pending.iter().any(|p| (p.return_addr & !1) == n)
    }

    pub fn on_alloc_return(
        &mut self,
        mem: &dyn GuestMem,
        ptr: u64,
        return_pc: u64,
    ) -> Option<(usize, u64, usize)> {
        if !self.enabled {
            return None;
        }
        let norm_ret = return_pc & !1;
        let idx = self
            .pending
            .iter()
            .rposition(|p| (p.return_addr & !1) == norm_ret)?;
        let p = self.pending.remove(idx);

        let old_freed = match p.old_ptr {
            Some(old) if old != 0 && (ptr != 0 || p.req_size == 0) => {
                self.live.remove(&old).map(|m| m.req_size).unwrap_or(0)
            }
            _ => 0,
        };

        if ptr == 0 {
            return if old_freed > 0 {
                Some((0, p.caller_pc, old_freed))
            } else {
                None
            };
        }
        let span = p
            .req_size
            .saturating_add(if p.pad_redzone { REDZONE_SIZE } else { 0 })
            .max(1) as u64;
        let new_end = ptr.saturating_add(span);
        self.freed.retain(|&f_base, f_meta| {
            let f_end = f_base.saturating_add(f_meta.req_size as u64);
            !(ptr < f_end && f_base < new_end)
        });
        self.refresh_freelist_headers(mem);

        let rz_ok = if p.pad_redzone {
            let rz = [REDZONE_BYTE; REDZONE_SIZE];
            mem.write_guest(ptr.wrapping_add(p.req_size as u64), &rz)
                .is_ok()
        } else {
            false
        };

        self.live.insert(
            ptr,
            ChunkMeta {
                base: ptr,
                req_size: p.req_size,
                has_redzone: rz_ok,
                alloc_pc: p.caller_pc,
                free_pc: None,
                freed: false,
                freed_shadow: Vec::new(),
            },
        );
        Some((p.req_size, p.caller_pc, old_freed))
    }

    pub fn on_free_entry(
        &mut self,
        mem: &dyn GuestMem,
        ptr: u64,
        caller_pc: u64,
    ) -> (Option<OracleVerdict>, usize) {
        if !self.enabled || ptr == 0 {
            return (None, 0);
        }

        if !self.validation_enabled {
            let freed_size = self.live.remove(&ptr).map(|m| m.req_size).unwrap_or(0);
            return (None, freed_size);
        }

        if let Some(meta) = self.freed.get(&ptr) {
            return (
                Some(OracleVerdict {
                    oracle: OracleKind::HeapDoubleFree,
                    fault_pc: caller_pc,
                    fault_addr: ptr,
                    fault_addr_known: ptr != 0,
                    access_type: Some("write"),
                    pc_tainted: false,
                    arbitrary_write: true,
                    dos_amp_ratio: None,
                    oom_delta_bytes: 0,
                    loop_backedge_pc: None,
                    detail: format!(
                        "double-free of 0x{ptr:x} (alloc@0x{:x}, first_free@0x{:x})",
                        meta.alloc_pc,
                        meta.free_pc.unwrap_or(0)
                    ),
                }),
                0,
            );
        }

        let Some(mut meta) = self.live.remove(&ptr) else {
            return (
                Some(OracleVerdict {
                    oracle: OracleKind::HeapInvalidFree,
                    fault_pc: caller_pc,
                    fault_addr: ptr,
                    fault_addr_known: ptr != 0,
                    access_type: None,
                    pc_tainted: false,
                    arbitrary_write: false,
                    dos_amp_ratio: None,
                    oom_delta_bytes: 0,
                    loop_backedge_pc: None,
                    detail: format!("free() on untracked pointer 0x{ptr:x}"),
                }),
                0,
            );
        };

        let freed_size = meta.req_size;

        if let Some(v) = Self::check_redzone(mem, &meta, caller_pc) {
            return (Some(v), freed_size);
        }

        meta.freed = true;
        meta.free_pc = Some(caller_pc);
        meta.freed_shadow.clear();
        if let Some((_, ret_addr, _)) = self.active_free {
            self.pending_free_shadow.push((ptr, ret_addr));
            if self.pending_free_shadow.len() > 64 {
                self.pending_free_shadow.remove(0);
            }
        }

        self.freed.insert(ptr, meta);
        self.quarantine_order.push_back(ptr);
        while self.quarantine_order.len() > MAX_QUARANTINE {
            if let Some(evicted) = self.quarantine_order.pop_front() {
                self.freed.remove(&evicted);
            }
        }
        (None, freed_size)
    }

    pub fn sweep_redzones_and_quarantine(
        &self,
        mem: &dyn GuestMem,
        end_pc: u64,
    ) -> Option<OracleVerdict> {
        if !self.enabled || !self.validation_enabled {
            return None;
        }
        for meta in self.live.values() {
            if let Some(v) = Self::check_redzone(mem, meta, end_pc) {
                return Some(v);
            }
        }
        for meta in self.freed.values() {
            if meta.freed_shadow.is_empty() {
                continue;
            }
            let check_len = meta.freed_shadow.len();
            let mut buf = vec![0u8; check_len];
            if mem.read_guest(meta.base, &mut buf).is_ok() {
                if let Some(off) = buf
                    .iter()
                    .zip(meta.freed_shadow.iter())
                    .position(|(&cur, &snap)| cur != snap)
                {
                    return Some(OracleVerdict {
                        oracle: OracleKind::HeapUaf,
                        fault_pc: end_pc,
                        fault_addr: meta.base.wrapping_add(off as u64),
                        fault_addr_known: true,
                        access_type: Some("write"),
                        pc_tainted: false,
                        arbitrary_write: true,
                        dos_amp_ratio: None,
                        oom_delta_bytes: 0,
                        loop_backedge_pc: None,
                        detail: format!(
                            "UAF write at 0x{:x}+0x{off:x} (freed@0x{:x})",
                            meta.base,
                            meta.free_pc.unwrap_or(0)
                        ),
                    });
                }
            }
        }
        None
    }

    pub fn overlaps_freed(&self, addr: u64, len: usize) -> Option<&ChunkMeta> {
        let end = addr.saturating_add(len as u64);
        self.freed.values().find(|m| {
            let m_end = m.base.saturating_add(m.req_size as u64);
            addr < m_end && m.base < end
        })
    }

    fn check_redzone(mem: &dyn GuestMem, meta: &ChunkMeta, pc: u64) -> Option<OracleVerdict> {
        if !meta.has_redzone {
            return None;
        }
        let rz_addr = meta.base.wrapping_add(meta.req_size as u64);
        let mut buf = [0u8; REDZONE_SIZE];
        if mem.read_guest(rz_addr, &mut buf).is_ok() {
            if let Some(off) = buf.iter().position(|&b| b != REDZONE_BYTE) {
                return Some(OracleVerdict {
                    oracle: OracleKind::HeapOobWrite,
                    fault_pc: pc,
                    fault_addr: rz_addr.wrapping_add(off as u64),
                    fault_addr_known: true,
                    access_type: Some("write"),
                    pc_tainted: false,
                    arbitrary_write: true,
                    dos_amp_ratio: None,
                    oom_delta_bytes: 0,
                    loop_backedge_pc: None,
                    detail: format!(
                        "heap OOB write past 0x{:x} (size={}, alloc@0x{:x})",
                        meta.base, meta.req_size, meta.alloc_pc
                    ),
                });
            }
        }
        None
    }
}

impl SnapshotResettable for AllocTableOracle {
    fn checkpoint_snapshot(&mut self) {
        self.snap_live = self.live.clone();
        self.snap_freed = self.freed.clone();
        self.snap_quarantine = self.quarantine_order.clone();
        self.snap_validation_enabled = self.validation_enabled;
    }

    fn restore_snapshot(&mut self) {
        self.live = self.snap_live.clone();
        self.freed = self.snap_freed.clone();
        self.quarantine_order = self.snap_quarantine.clone();
        self.validation_enabled = self.snap_validation_enabled;
        self.pending.clear();
        self.active_free = None;
        self.pending_free_shadow.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeMem(RefCell<HashMap<u64, u8>>);
    impl FakeMem {
        fn new() -> Self {
            Self(RefCell::new(HashMap::new()))
        }
    }
    impl GuestMem for FakeMem {
        fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
            let m = self.0.borrow();
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = *m.get(&(addr + i as u64)).unwrap_or(&0);
            }
            Ok(())
        }
        fn write_guest(&self, addr: u64, buf: &[u8]) -> Result<(), ()> {
            let mut m = self.0.borrow_mut();
            for (i, &b) in buf.iter().enumerate() {
                m.insert(addr + i as u64, b);
            }
            Ok(())
        }
    }

    #[test]
    fn nested_allocs_and_pre_injection_frees_are_safe() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);

        let (v, _) = oracle.on_free_entry(&mem, 0x9000_0000, 0x1000);
        assert!(v.is_none());

        assert_eq!(oracle.on_alloc_entry(64, 0x1100, 0x2000, None, true), 80);
        assert_eq!(oracle.on_alloc_entry(16, 0x1200, 0x3000, None, true), 32);
        assert_eq!(
            oracle.on_alloc_return(&mem, 0x5000_0100, 0x3000),
            Some((16, 0x1200, 0))
        );
        assert_eq!(
            oracle.on_alloc_return(&mem, 0x5000_0200, 0x2000),
            Some((64, 0x1100, 0))
        );

        oracle.enable_validation();
        let (v1, sz) = oracle.on_free_entry(&mem, 0x5000_0200, 0x4000);
        assert!(v1.is_none());
        assert_eq!(sz, 64);

        let (v2, _) = oracle.on_free_entry(&mem, 0x5000_0200, 0x4010);
        assert_eq!(v2.unwrap().oracle, OracleKind::HeapDoubleFree);
    }

    #[test]
    fn realloc_to_zero_frees_old_not_leak() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);
        oracle.on_alloc_entry(32, 0x100, 0x200, None, true);
        oracle.on_alloc_return(&mem, 0x1000, 0x200);
        oracle.enable_validation();

        oracle.on_alloc_entry(0, 0x110, 0x210, Some(0x1000), false);
        assert_eq!(
            oracle.on_alloc_return(&mem, 0, 0x210),
            Some((0, 0x110, 32)),
            "realloc(old, 0) must report old (32 bytes) freed"
        );

        let (v, _) = oracle.on_free_entry(&mem, 0x1000, 0x120);
        assert!(v.is_some(), "old must have been retired from the live table");
    }

    #[test]
    fn realloc_failure_keeps_old_valid() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);
        oracle.on_alloc_entry(32, 0x100, 0x200, None, true);
        oracle.on_alloc_return(&mem, 0x1000, 0x200);
        oracle.enable_validation();

        oracle.on_alloc_entry(64, 0x110, 0x210, Some(0x1000), true);
        assert_eq!(
            oracle.on_alloc_return(&mem, 0, 0x210),
            None,
            "failed realloc must not free old"
        );
        let (v, sz) = oracle.on_free_entry(&mem, 0x1000, 0x120);
        assert!(v.is_none(), "old must still be freeable cleanly");
        assert_eq!(sz, 32);
    }

    #[test]
    fn reentrant_tcache_free_and_shadow_uaf_detection() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);
        oracle.enable_validation();

        let _ = oracle.on_alloc_entry(16, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x6000, 0x2000);

        assert!(!oracle.is_reentrant_free(0x6000, 0x2050, 0x7000));
        let (v1, _) = oracle.on_free_entry(&mem, 0x6000, 0x204c);
        assert!(v1.is_none());
        assert!(oracle.is_reentrant_free(0x6000, 0x2050, 0x7000));

        mem.write_guest(0x6000, &[0x11, 0x22, 0x33, 0x44]).unwrap();
        oracle.on_free_return(&mem, 0x2050);

        assert!(oracle.sweep_redzones_and_quarantine(&mem, 0x3000).is_none());

        mem.write_guest(0x6004, &[0x99]).unwrap();
        let uaf = oracle
            .sweep_redzones_and_quarantine(&mem, 0x3000)
            .expect("post-free UAF write should trigger HeapUaf");
        assert_eq!(uaf.oracle, OracleKind::HeapUaf);
        assert_eq!(uaf.fault_addr, 0x6004);
    }

    #[test]
    fn realloc_return_reports_old_freed_size() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);

        let _ = oracle.on_alloc_entry(100, 0x1000, 0x2000, None, true);
        assert_eq!(
            oracle.on_alloc_return(&mem, 0x4000, 0x2000),
            Some((100, 0x1000, 0))
        );

        let _ = oracle.on_alloc_entry(200, 0x1100, 0x2100, Some(0x4000), true);
        assert_eq!(
            oracle.on_alloc_return(&mem, 0x5000, 0x2100),
            Some((200, 0x1100, 100))
        );
    }

    #[test]
    fn nested_free_within_free_preserves_outer_shadow() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);

        let _ = oracle.on_alloc_entry(32, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0xA000, 0x2000);
        let _ = oracle.on_alloc_entry(32, 0x1100, 0x2100, None, true);
        oracle.on_alloc_return(&mem, 0xB000, 0x2100);
        oracle.enable_validation();

        assert!(!oracle.is_reentrant_free(0xA000, 0x3000, 0x7000));
        assert!(oracle.on_free_entry(&mem, 0xA000, 0x30f0).0.is_none());

        assert!(!oracle.is_reentrant_free(0xB000, 0x3100, 0x6000));
        assert!(oracle.on_free_entry(&mem, 0xB000, 0x31f0).0.is_none());
        oracle.on_free_return(&mem, 0x3100);

        oracle.on_free_return(&mem, 0x3000);

        mem.write_guest(0xA000, &[0xde, 0xad]).unwrap();
        let uaf = oracle
            .sweep_redzones_and_quarantine(&mem, 0x9000)
            .expect("UAF into the outer freed chunk A must be detected");
        assert_eq!(uaf.oracle, OracleKind::HeapUaf);
        assert_eq!(uaf.fault_addr, 0xA000);
    }

    #[test]
    fn coalesced_alloc_retires_overlapping_quarantined_chunks() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);

        let _ = oracle.on_alloc_entry(40, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x5000, 0x2000);
        let _ = oracle.on_alloc_entry(24, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x5040, 0x2000);
        oracle.enable_validation();

        assert!(!oracle.is_reentrant_free(0x5000, 0x3000, 0x7000));
        assert!(oracle.on_free_entry(&mem, 0x5000, 0x30f0).0.is_none());
        oracle.on_free_return(&mem, 0x3000);

        assert!(!oracle.is_reentrant_free(0x5040, 0x3000, 0x7000));
        assert!(oracle.on_free_entry(&mem, 0x5040, 0x30f0).0.is_none());
        oracle.on_free_return(&mem, 0x3000);

        let _ = oracle.on_alloc_entry(264, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x5000, 0x2000);

        mem.write_guest(0x5040, &[0x41, 0x42, 0x43, 0x44]).unwrap();
        assert!(oracle.sweep_redzones_and_quarantine(&mem, 0x9000).is_none());
    }

    #[test]
    fn freelist_header_relink_does_not_false_trigger_uaf() {
        let mem = FakeMem::new();
        let mut oracle = AllocTableOracle::new(true);

        let _ = oracle.on_alloc_entry(40, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x5000, 0x2000);
        let _ = oracle.on_alloc_entry(40, 0x1000, 0x2000, None, true);
        oracle.on_alloc_return(&mem, 0x6000, 0x2000);
        oracle.enable_validation();

        assert!(!oracle.is_reentrant_free(0x5000, 0x3000, 0x7000));
        assert!(oracle.on_free_entry(&mem, 0x5000, 0x30f0).0.is_none());
        oracle.on_free_return(&mem, 0x3000);

        assert!(!oracle.is_reentrant_free(0x6000, 0x3100, 0x7000));
        assert!(oracle.on_free_entry(&mem, 0x6000, 0x31f0).0.is_none());
        mem.write_guest(0x5000, &[0x00, 0x60, 0x00, 0x00]).unwrap();
        oracle.on_free_return(&mem, 0x3100);

        assert!(oracle.sweep_redzones_and_quarantine(&mem, 0x9000).is_none());

        mem.write_guest(0x5010, &[0xde, 0xad]).unwrap();
        let uaf = oracle
            .sweep_redzones_and_quarantine(&mem, 0x9000)
            .expect("UAF past freelist header must still trigger");
        assert_eq!(uaf.oracle, OracleKind::HeapUaf);
        assert_eq!(uaf.fault_addr, 0x5010);
    }
}
