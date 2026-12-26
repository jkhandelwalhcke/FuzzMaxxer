use super::{OracleKind, OracleVerdict, SnapshotResettable};

#[derive(Debug, Clone, Copy)]
struct Frame {
    ret_addr: u64,
    sp: u64,
}

pub struct ShadowStackOracle {
    stack: Vec<Frame>,
    snapshot_stack: Vec<Frame>,
    max_depth: usize,
    dropped: usize,
    snapshot_dropped: usize,
}

impl ShadowStackOracle {
    pub fn new() -> Self {
        Self {
            stack: Vec::with_capacity(256),
            snapshot_stack: Vec::new(),
            max_depth: 4096,
            dropped: 0,
            snapshot_dropped: 0,
        }
    }

    #[inline]
    pub fn on_call(&mut self, ret_addr: u64, sp: u64) {
        if self.stack.len() < self.max_depth {
            self.stack.push(Frame { ret_addr, sp });
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    #[inline]
    pub fn on_synthetic_return(&mut self) {
        if self.dropped > 0 {
            self.dropped -= 1;
        } else {
            self.stack.pop();
        }
    }

    #[inline]
    pub fn on_ret(&mut self, ret_insn_pc: u64, actual_target: u64, current_sp: u64) -> Option<OracleVerdict> {
        let norm_actual = actual_target & !1;

        if self.dropped > 0 {
            self.dropped -= 1;
            return None;
        }

        while let Some(&top) = self.stack.last() {
            if top.sp < current_sp {
                self.stack.pop();
            } else {
                break;
            }
        }

        let expected = self.stack.pop()?;
        let norm_expected = expected.ret_addr & !1;

        if norm_actual != norm_expected {
            return Some(OracleVerdict {
                oracle: OracleKind::ShadowCallStackMismatch,
                fault_pc: ret_insn_pc,
                fault_addr: current_sp,
                fault_addr_known: current_sp != 0,
                access_type: None,
                pc_tainted: true,
                arbitrary_write: false,
                dos_amp_ratio: None,
                oom_delta_bytes: 0,
                loop_backedge_pc: None,
                detail: format!(
                    "expected ret 0x{norm_expected:x}, observed 0x{norm_actual:x} (sp=0x{current_sp:x})"
                ),
            });
        }
        None
    }
}

impl SnapshotResettable for ShadowStackOracle {
    fn checkpoint_snapshot(&mut self) {
        self.snapshot_stack = self.stack.clone();
        self.snapshot_dropped = self.dropped;
    }

    fn restore_snapshot(&mut self) {
        self.stack.clear();
        self.stack.extend_from_slice(&self.snapshot_stack);
        self.dropped = self.snapshot_dropped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_recursion_beyond_max_depth_does_not_desync() {
        let mut ss = ShadowStackOracle::new();
        let depth: u64 = 4096 + 10;
        let sp = 0x7000u64;
        for i in 0..depth {
            ss.on_call(0x8000 + i * 4, sp);
        }
        for i in (0..depth).rev() {
            let target = 0x8000 + i * 4;
            assert!(
                ss.on_ret(0x9000, target, sp).is_none(),
                "unexpected shadow-stack mismatch unwinding frame {i}"
            );
        }
    }

    #[test]
    fn genuine_mismatch_still_detected() {
        let mut ss = ShadowStackOracle::new();
        ss.on_call(0x8000, 0x7000);
        let v = ss.on_ret(0x9000, 0xdead, 0x7000);
        assert_eq!(
            v.expect("wrong return target must mismatch").oracle,
            OracleKind::ShadowCallStackMismatch
        );
    }
}

