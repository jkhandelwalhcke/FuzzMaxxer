pub mod alloc_table;
pub mod info_leak;
pub mod loop_dos;
pub mod oom_watch;
pub mod shadow_stack;

use serde::Serialize;

pub trait GuestMem {
    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()>;
    fn write_guest(&self, addr: u64, buf: &[u8]) -> Result<(), ()>;

    fn read_cstr(&self, addr: u64, max_len: usize) -> Option<String> {
        let mut buf = vec![0u8; max_len];
        self.read_guest(addr, &mut buf).ok()?;
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Some(String::from_utf8_lossy(&buf[..nul]).into_owned())
    }
}

pub trait SnapshotResettable {
    fn checkpoint_snapshot(&mut self);
    fn restore_snapshot(&mut self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleKind {
    ShadowCallStackMismatch,
    HeapOobWrite,
    HeapUaf,
    HeapDoubleFree,
    HeapInvalidFree,
    CpuLoopAmplification,
    MemoryExhaustionOom,
    OutboundInfoLeak,
    OsSignalCrash,
}

#[derive(Debug, Clone, Serialize)]
pub struct OracleVerdict {
    pub oracle: OracleKind,
    pub fault_pc: u64,
    pub fault_addr: u64,
    pub fault_addr_known: bool,
    pub access_type: Option<&'static str>,
    pub pc_tainted: bool,
    pub arbitrary_write: bool,
    pub dos_amp_ratio: Option<f64>,
    pub oom_delta_bytes: u64,
    pub loop_backedge_pc: Option<u64>,
    pub detail: String,
}

pub struct OracleSuite {
    pub shadow_stack: shadow_stack::ShadowStackOracle,
    pub alloc_table: alloc_table::AllocTableOracle,
    pub loop_dos: loop_dos::LoopDosOracle,
    pub oom_watch: oom_watch::OomWatchOracle,
    pub info_leak: info_leak::InfoLeakOracle,
    pub first_verdict: Option<OracleVerdict>,
}

impl OracleSuite {
    pub fn new(alloc_enabled: bool, info_leak_enabled: bool) -> Self {
        Self {
            shadow_stack: shadow_stack::ShadowStackOracle::new(),
            alloc_table: alloc_table::AllocTableOracle::new(alloc_enabled),
            loop_dos: loop_dos::LoopDosOracle::default(),
            oom_watch: oom_watch::OomWatchOracle::default(),
            info_leak: info_leak::InfoLeakOracle::new(info_leak_enabled),
            first_verdict: None,
        }
    }

    #[inline]
    pub fn latch(&mut self, verdict: Option<OracleVerdict>) -> bool {
        if self.first_verdict.is_none() {
            if let Some(v) = verdict {
                self.first_verdict = Some(v);
                return true;
            }
        }
        self.first_verdict.is_some()
    }

    pub fn begin_iteration(&mut self, input_len: usize) {
        self.first_verdict = None;
        self.loop_dos.begin_iteration(input_len);
        self.oom_watch.begin_iteration(input_len);
    }

    pub fn finalize_iteration(&mut self, mem: &dyn GuestMem, end_pc: u64) -> Option<OracleVerdict> {
        if self.first_verdict.is_none() {
            let v = self.alloc_table.sweep_redzones_and_quarantine(mem, end_pc);
            self.latch(v);
        }
        self.first_verdict.clone()
    }
}

impl SnapshotResettable for OracleSuite {
    fn checkpoint_snapshot(&mut self) {
        self.shadow_stack.checkpoint_snapshot();
        self.alloc_table.checkpoint_snapshot();
        self.loop_dos.checkpoint_snapshot();
        self.oom_watch.checkpoint_snapshot();
    }

    fn restore_snapshot(&mut self) {
        self.first_verdict = None;
        self.shadow_stack.restore_snapshot();
        self.alloc_table.restore_snapshot();
        self.loop_dos.restore_snapshot();
        self.oom_watch.restore_snapshot();
    }
}
