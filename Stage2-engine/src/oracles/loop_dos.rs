use super::{OracleKind, OracleVerdict, SnapshotResettable};

const RECENT_WINDOW: usize = 8;

pub struct LoopDosOracle {
    pub active: bool,
    pub tau_amp: f64,
    pub min_total_insns: u64,
    pub k_loop_max: u64,
    pub n_insn: u64,
    pub input_len: usize,
    last_tb_pc: u64,
    back_edge_streak: u64,
    hot_back_edge_pc: u64,
    recent_tbs: [u64; RECENT_WINDOW],
    recent_idx: usize,
    recent_len: usize,
}

impl Default for LoopDosOracle {
    fn default() -> Self {
        Self {
            active: false,
            tau_amp: 50_000.0,
            min_total_insns: 10_000_000,
            k_loop_max: 100_000,
            n_insn: 0,
            input_len: 1,
            last_tb_pc: 0,
            back_edge_streak: 0,
            hot_back_edge_pc: 0,
            recent_tbs: [0; RECENT_WINDOW],
            recent_idx: 0,
            recent_len: 0,
        }
    }
}

impl LoopDosOracle {
    pub fn begin_iteration(&mut self, input_len: usize) {
        self.active = true;
        self.input_len = input_len.max(1);
        self.n_insn = 0;
        self.last_tb_pc = 0;
        self.back_edge_streak = 0;
        self.hot_back_edge_pc = 0;
        self.recent_tbs = [0; RECENT_WINDOW];
        self.recent_idx = 0;
        self.recent_len = 0;
    }

    #[inline]
    pub fn on_input_read(&mut self) {
        self.back_edge_streak = 0;
    }

    #[inline]
    fn recent_contains(&self, pc: u64) -> bool {
        self.recent_tbs[..self.recent_len].contains(&pc)
    }

    #[inline]
    fn push_recent(&mut self, pc: u64) {
        self.recent_tbs[self.recent_idx] = pc;
        self.recent_idx = (self.recent_idx + 1) % RECENT_WINDOW;
        if self.recent_len < RECENT_WINDOW {
            self.recent_len += 1;
        }
    }

    #[inline]
    pub fn on_tb_exec(&mut self, tb_pc: u64, tb_icount: u32) -> Option<OracleVerdict> {
        if !self.active {
            return None;
        }
        self.n_insn = self.n_insn.saturating_add(tb_icount as u64);

        let seen_recently = self.recent_contains(tb_pc);
        let is_loop_back_edge =
            self.last_tb_pc != 0 && tb_pc <= self.last_tb_pc && seen_recently;

        if is_loop_back_edge {
            self.back_edge_streak += 1;
            self.hot_back_edge_pc = tb_pc;
            let ratio = self.n_insn as f64 / self.input_len as f64;
            if self.back_edge_streak > self.k_loop_max && ratio > self.tau_amp {
                return Some(OracleVerdict {
                    oracle: OracleKind::CpuLoopAmplification,
                    fault_pc: self.hot_back_edge_pc,
                    fault_addr: 0,
                    fault_addr_known: false,
                    access_type: None,
                    pc_tainted: false,
                    arbitrary_write: false,
                    dos_amp_ratio: Some(ratio),
                    oom_delta_bytes: 0,
                    loop_backedge_pc: Some(self.hot_back_edge_pc),
                    detail: format!(
                        "tight back-edge loop at 0x{:x} exceeded {} iterations ({} insns / {} bytes)",
                        self.hot_back_edge_pc, self.k_loop_max, self.n_insn, self.input_len
                    ),
                });
            }
        } else if !seen_recently {
            self.back_edge_streak = 0;
        }

        self.push_recent(tb_pc);
        self.last_tb_pc = tb_pc;

        if self.n_insn >= self.min_total_insns {
            let ratio = self.n_insn as f64 / self.input_len as f64;
            if ratio > self.tau_amp {
                return Some(OracleVerdict {
                    oracle: OracleKind::CpuLoopAmplification,
                    fault_pc: tb_pc,
                    fault_addr: 0,
                    fault_addr_known: false,
                    access_type: None,
                    pc_tainted: false,
                    arbitrary_write: false,
                    dos_amp_ratio: Some(ratio),
                    oom_delta_bytes: 0,
                    loop_backedge_pc: None,
                    detail: format!(
                        "CPU amplification ratio {ratio:.1} > {:.1} ({} insns / {} bytes)",
                        self.tau_amp, self.n_insn, self.input_len
                    ),
                });
            }
        }
        None
    }
}

impl SnapshotResettable for LoopDosOracle {
    fn checkpoint_snapshot(&mut self) {}
    fn restore_snapshot(&mut self) {
        self.begin_iteration(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_lower_address_calls_do_not_false_trigger() {
        let mut oracle = LoopDosOracle::default();
        oracle.begin_iteration(5);

        for i in 0..120_000u64 {
            assert!(oracle.on_tb_exec(0x30_000 + i * 8, 4).is_none());
            assert!(oracle.on_tb_exec(0x10_000 + (i % 64) * 16, 4).is_none());
        }
    }

    #[test]
    fn tight_loop_triggers_cpu_loop_amplification() {
        let mut oracle = LoopDosOracle::default();
        oracle.begin_iteration(5);

        let mut hit = None;
        for _ in 0..=100_005 {
            if let Some(v) = oracle.on_tb_exec(0x10710, 4) {
                hit = Some(v);
                break;
            }
        }
        let v = hit.expect("tight loop should trigger LoopDosOracle");
        assert_eq!(v.oracle, OracleKind::CpuLoopAmplification);
        assert_eq!(v.fault_pc, 0x10710);
        assert!(v.dos_amp_ratio.unwrap() > 1000.0);
    }

    #[test]
    fn tight_loop_proportional_to_large_input_does_not_trigger() {
        let mut oracle = LoopDosOracle::default();
        oracle.begin_iteration(1_000_000);
        for _ in 0..200_000 {
            assert!(oracle.on_tb_exec(0x10710, 4).is_none());
        }
    }
}
