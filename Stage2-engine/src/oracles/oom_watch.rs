use super::{OracleKind, OracleVerdict, SnapshotResettable};

pub struct OomWatchOracle {
    pub active: bool,
    pub max_small_input: usize,
    pub tau_mem_bytes: u64,
    input_len: usize,
    vm_delta: i64,
    heap_delta: i64,
    peak_delta: u64,
}

impl Default for OomWatchOracle {
    fn default() -> Self {
        Self {
            active: false,
            max_small_input: 256,
            tau_mem_bytes: 16 * 1024 * 1024,
            input_len: 0,
            vm_delta: 0,
            heap_delta: 0,
            peak_delta: 0,
        }
    }
}

impl OomWatchOracle {
    pub fn begin_iteration(&mut self, input_len: usize) {
        self.active = true;
        self.input_len = input_len;
        self.vm_delta = 0;
        self.heap_delta = 0;
        self.peak_delta = 0;
    }

    #[inline]
    fn check_threshold(&mut self, pc: u64) -> Option<OracleVerdict> {
        let net = self.vm_delta.max(self.heap_delta);
        if net > 0 {
            self.peak_delta = self.peak_delta.max(net as u64);
        }
        if self.input_len < self.max_small_input && self.peak_delta > self.tau_mem_bytes {
            return Some(OracleVerdict {
                oracle: OracleKind::MemoryExhaustionOom,
                fault_pc: pc,
                fault_addr: 0,
                fault_addr_known: false,
                access_type: None,
                pc_tainted: false,
                arbitrary_write: false,
                dos_amp_ratio: None,
                oom_delta_bytes: self.peak_delta,
                loop_backedge_pc: None,
                detail: format!(
                    "small input ({} B) triggered {} B net heap growth (> {} B)",
                    self.input_len, self.peak_delta, self.tau_mem_bytes
                ),
            });
        }
        None
    }

    #[inline]
    pub fn on_vm_alloc(&mut self, bytes: u64, pc: u64) -> Option<OracleVerdict> {
        if !self.active {
            return None;
        }
        self.vm_delta = self.vm_delta.saturating_add(bytes as i64);
        self.check_threshold(pc)
    }

    #[inline]
    pub fn on_vm_free(&mut self, bytes: u64) {
        if !self.active {
            return;
        }
        self.vm_delta = self.vm_delta.saturating_sub(bytes as i64);
    }

    #[inline]
    pub fn on_heap_alloc(&mut self, bytes: u64, pc: u64) -> Option<OracleVerdict> {
        if !self.active {
            return None;
        }
        self.heap_delta = self.heap_delta.saturating_add(bytes as i64);
        self.check_threshold(pc)
    }

    #[inline]
    pub fn on_heap_free(&mut self, bytes: u64) {
        if !self.active {
            return;
        }
        self.heap_delta = self.heap_delta.saturating_sub(bytes as i64);
    }
}

impl SnapshotResettable for OomWatchOracle {
    fn checkpoint_snapshot(&mut self) {}
    fn restore_snapshot(&mut self) {
        self.begin_iteration(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_and_heap_do_not_double_count_and_trip_above_16mib() {
        let mut oracle = OomWatchOracle::default();

        assert!(oracle.on_vm_alloc(64 * 1024 * 1024, 0x1000).is_none());

        oracle.begin_iteration(4);
        for i in 1..=16 {
            assert!(oracle.on_heap_alloc(1024 * 1024, 0x2000).is_none());
            assert!(oracle.on_vm_alloc(1024 * 1024, 0x2004).is_none());
            assert_eq!(oracle.peak_delta, (i as u64) * 1024 * 1024);
        }
        let v = oracle
            .on_vm_alloc(1024 * 1024, 0x2004)
            .expect("17 MiB should trip OomWatchOracle");
        assert_eq!(v.oracle, OracleKind::MemoryExhaustionOom);
        assert_eq!(v.oom_delta_bytes, 17 * 1024 * 1024);
    }
}
