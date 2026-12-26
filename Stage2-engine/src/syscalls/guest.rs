
pub use crate::oracles::GuestMem;

pub trait GuestMemExt: GuestMem {
    fn read_u16_e(&self, addr: u64, le: bool) -> Result<u16, ()> {
        let mut b = [0u8; 2];
        self.read_guest(addr, &mut b)?;
        Ok(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    fn write_u16_e(&self, addr: u64, v: u16, le: bool) -> Result<(), ()> {
        let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        self.write_guest(addr, &b)
    }

    fn read_u32_e(&self, addr: u64, le: bool) -> Result<u32, ()> {
        let mut b = [0u8; 4];
        self.read_guest(addr, &mut b)?;
        Ok(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    fn write_u32_e(&self, addr: u64, v: u32, le: bool) -> Result<(), ()> {
        let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
        self.write_guest(addr, &b)
    }

    fn read_u64_e(&self, addr: u64, le: bool) -> Result<u64, ()> {
        let mut b = [0u8; 8];
        self.read_guest(addr, &mut b)?;
        Ok(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }

    fn read_word_e(&self, addr: u64, le: bool) -> Result<u64, ()> {
        Ok(self.read_u32_e(addr, le)? as u64)
    }

    fn read_cstr_bytes(&self, addr: u64, max_len: usize) -> Option<Vec<u8>> {
        if addr == 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        for i in 0..max_len {
            if self.read_guest(addr.wrapping_add(i as u64), &mut byte).is_err() {
                return None;
            }
            if byte[0] == 0 {
                return Some(out);
            }
            out.push(byte[0]);
        }
        Some(out)
    }
}

impl<T: GuestMem + ?Sized> GuestMemExt for T {}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    pub struct MockGuest {
        mem: RefCell<BTreeMap<u64, u8>>,
        pub le: bool,
    }

    impl MockGuest {
        pub fn new(le: bool) -> Self {
            Self {
                mem: RefCell::new(BTreeMap::new()),
                le,
            }
        }

        pub fn poke(&self, addr: u64, bytes: &[u8]) {
            let mut m = self.mem.borrow_mut();
            for (i, &b) in bytes.iter().enumerate() {
                m.insert(addr + i as u64, b);
            }
        }

        pub fn poke_cstr(&self, addr: u64, s: &str) {
            self.poke(addr, s.as_bytes());
            self.mem.borrow_mut().insert(addr + s.len() as u64, 0);
        }

        pub fn poke_u32(&self, addr: u64, v: u32) {
            let b = if self.le { v.to_le_bytes() } else { v.to_be_bytes() };
            self.poke(addr, &b);
        }

        pub fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
            let m = self.mem.borrow();
            (0..len)
                .map(|i| *m.get(&(addr + i as u64)).unwrap_or(&0))
                .collect()
        }
    }

    impl GuestMem for MockGuest {
        fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
            let m = self.mem.borrow();
            for (i, slot) in buf.iter_mut().enumerate() {
                *slot = *m.get(&(addr + i as u64)).unwrap_or(&0);
            }
            Ok(())
        }

        fn write_guest(&self, addr: u64, buf: &[u8]) -> Result<(), ()> {
            let mut m = self.mem.borrow_mut();
            for (i, &b) in buf.iter().enumerate() {
                m.insert(addr + i as u64, b);
            }
            Ok(())
        }
    }
}
