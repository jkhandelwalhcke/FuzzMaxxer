use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemOp {
    None = 0,
    Read = 1,
    Write = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TraceEvent {
    pub seq_id: u64,
    pub pc: u64,
    pub mem_addr: u64,
    pub mem_op: u8,
    pub mem_size: u8,
    pub _pad: [u8; 6],
}

const _: () = assert!(std::mem::size_of::<TraceEvent>() == 32);

pub struct MemTraceRing {
    buf: Vec<TraceEvent>,
    cap: usize,
    head: usize,
    count: usize,
    seq: u64,
    enabled: bool,
}

impl MemTraceRing {
    pub fn new(capacity: usize, enabled: bool) -> Self {
        let cap = capacity.clamp(100_000, 1_000_000);
        let buf = if enabled {
            vec![TraceEvent::default(); cap]
        } else {
            Vec::new()
        };
        Self {
            buf,
            cap,
            head: 0,
            count: 0,
            seq: 0,
            enabled,
        }
    }

    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline(always)]
    pub fn record(&mut self, pc: u64, mem_op: MemOp, mem_addr: u64, mem_size: u8) {
        if !self.enabled {
            return;
        }
        self.buf[self.head] = TraceEvent {
            seq_id: self.seq,
            pc,
            mem_addr,
            mem_op: mem_op as u8,
            mem_size,
            _pad: [0; 6],
        };
        self.seq = self.seq.wrapping_add(1);
        self.head = (self.head + 1) % self.cap;
        if self.count < self.cap {
            self.count += 1;
        }
    }

    pub fn dump_to_file(&self, path: &Path) -> std::io::Result<usize> {
        let file = File::create(path)?;
        let mut writer = BufWriter::with_capacity(1 << 20, file);

        let start = if self.count == self.cap { self.head } else { 0 };
        for i in 0..self.count {
            let ev = &self.buf[(start + i) % self.cap];
            let mut raw = [0u8; 32];
            raw[0..8].copy_from_slice(&ev.seq_id.to_le_bytes());
            raw[8..16].copy_from_slice(&ev.pc.to_le_bytes());
            raw[16..24].copy_from_slice(&ev.mem_addr.to_le_bytes());
            raw[24] = ev.mem_op;
            raw[25] = ev.mem_size;
            writer.write_all(&raw)?;
        }
        writer.flush()?;
        Ok(self.count)
    }
}
