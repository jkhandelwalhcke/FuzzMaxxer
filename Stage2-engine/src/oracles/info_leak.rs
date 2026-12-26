use super::alloc_table::{AllocTableOracle, REDZONE_BYTE};
use super::{GuestMem, OracleKind, OracleVerdict};

pub struct InfoLeakOracle {
    pub enabled: bool,
}

impl InfoLeakOracle {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn on_outbound_send(
        &self,
        mem: &dyn GuestMem,
        alloc: &AllocTableOracle,
        buf_addr: u64,
        len: usize,
        pc: u64,
        input: &[u8],
    ) -> Option<OracleVerdict> {
        if !self.enabled || len == 0 {
            return None;
        }
        if let Some(chunk) = alloc.overlaps_freed(buf_addr, len) {
            return Some(OracleVerdict {
                oracle: OracleKind::OutboundInfoLeak,
                fault_pc: pc,
                fault_addr: buf_addr,
                fault_addr_known: buf_addr != 0,
                access_type: Some("read"),
                pc_tainted: false,
                arbitrary_write: false,
                dos_amp_ratio: None,
                oom_delta_bytes: 0,
                loop_backedge_pc: None,
                detail: format!(
                    "outbound send(0x{buf_addr:x}, {len}) overlaps freed chunk 0x{:x}",
                    chunk.base
                ),
            });
        }

        let cap = len.min(4096);
        let mut out = vec![0u8; cap];
        if mem.read_guest(buf_addr, &mut out).is_ok() {
            let rz_run = [REDZONE_BYTE; 8];
            let run_is_fuzzer_input = input.windows(8).any(|w| w == rz_run);
            if !run_is_fuzzer_input && out.windows(8).any(|w| w == rz_run) {
                return Some(OracleVerdict {
                    oracle: OracleKind::OutboundInfoLeak,
                    fault_pc: pc,
                    fault_addr: buf_addr,
                    fault_addr_known: buf_addr != 0,
                    access_type: Some("read"),
                    pc_tainted: false,
                    arbitrary_write: false,
                    dos_amp_ratio: None,
                    oom_delta_bytes: 0,
                    loop_backedge_pc: None,
                    detail: format!("outbound send(0x{buf_addr:x}, {len}) leaked heap poison bytes"),
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracles::alloc_table::AllocTableOracle;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeMem(RefCell<HashMap<u64, u8>>);
    impl FakeMem {
        fn new() -> Self {
            Self(RefCell::new(HashMap::new()))
        }
        fn write(&self, addr: u64, bytes: &[u8]) {
            let mut m = self.0.borrow_mut();
            for (i, &b) in bytes.iter().enumerate() {
                m.insert(addr + i as u64, b);
            }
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
            self.write(addr, buf);
            Ok(())
        }
    }

    #[test]
    fn echoed_fuzzer_input_is_not_flagged_as_a_leak() {
        let mem = FakeMem::new();
        let alloc = AllocTableOracle::new(true);
        let oracle = InfoLeakOracle::new(true);
        let buf_addr = 0x1000;
        let payload = [REDZONE_BYTE; 9];
        mem.write(buf_addr, &payload);

        let verdict = oracle.on_outbound_send(&mem, &alloc, buf_addr, payload.len(), 0x1234, &payload);
        assert!(
            verdict.is_none(),
            "echoing the fuzzer's own input bytes back must not trigger outbound_info_leak"
        );
    }

    #[test]
    fn genuine_redzone_leak_not_present_in_input_is_still_flagged() {
        let mem = FakeMem::new();
        let alloc = AllocTableOracle::new(true);
        let oracle = InfoLeakOracle::new(true);
        let buf_addr = 0x2000;
        let leaked = [REDZONE_BYTE; 9];
        mem.write(buf_addr, &leaked);
        let fuzzer_input = [0x41u8; 16];

        let verdict = oracle.on_outbound_send(
            &mem,
            &alloc,
            buf_addr,
            leaked.len(),
            0x1234,
            &fuzzer_input,
        );
        assert!(
            verdict.is_some(),
            "a real redzone leak not present in the fuzzer's own input must still be flagged"
        );
    }
}
