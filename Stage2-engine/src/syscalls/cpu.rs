
use crate::syscalls::guest::{GuestMem, GuestMemExt};
use crate::syscalls::syscall_nr::Arch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LReg {
    A0,
    A1,
    A2,
    A3,
    Ret,
    Sp,
    Pc,
    Ra,
}

impl LReg {
    pub fn idx(self) -> usize {
        match self {
            LReg::A0 => 0,
            LReg::A1 => 1,
            LReg::A2 => 2,
            LReg::A3 => 3,
            LReg::Ret => 4,
            LReg::Sp => 5,
            LReg::Pc => 6,
            LReg::Ra => 7,
        }
    }
    pub const COUNT: usize = 8;
}

pub trait Regs {
    fn get(&self, r: LReg) -> u64;
    fn set(&mut self, r: LReg, v: u64);
}

pub struct AbiCpu<'a> {
    pub arch: Arch,
    pub regs: &'a mut dyn Regs,
}

impl<'a> AbiCpu<'a> {
    pub fn new(arch: Arch, regs: &'a mut dyn Regs) -> Self {
        Self { arch, regs }
    }

    pub fn arg(&self, mem: &dyn GuestMem, n: usize) -> u64 {
        let le = self.arch.is_little_endian();
        match self.arch {
            Arch::I386 => {
                let sp = self.regs.get(LReg::Sp);
                mem.read_word_e(sp.wrapping_add(4 * (n as u64 + 1)), le)
                    .unwrap_or(0)
            }
            _ => match n {
                0 => self.regs.get(LReg::A0),
                1 => self.regs.get(LReg::A1),
                2 => self.regs.get(LReg::A2),
                3 => self.regs.get(LReg::A3),
                _ => 0,
            },
        }
    }

    pub fn set_ret(&mut self, v: u64) {
        self.regs.set(LReg::Ret, v);
    }

    pub fn return_from_fn(&mut self, mem: &dyn GuestMem) {
        let le = self.arch.is_little_endian();
        match self.arch {
            Arch::I386 => {
                let sp = self.regs.get(LReg::Sp);
                let ret = mem.read_word_e(sp, le).unwrap_or(0);
                self.regs.set(LReg::Pc, ret);
                self.regs.set(LReg::Sp, sp.wrapping_add(4));
            }
            Arch::X86_64 => {
                let sp = self.regs.get(LReg::Sp);
                let ret = mem.read_u64_e(sp, true).unwrap_or(0);
                self.regs.set(LReg::Pc, ret);
                self.regs.set(LReg::Sp, sp.wrapping_add(8));
            }
            Arch::ArmEabi
            | Arch::ArmebEabi
            | Arch::Mips32Be
            | Arch::Mips32El
            | Arch::Ppc32
            | Arch::Aarch64 => {
                let ra = self.regs.get(LReg::Ra);
                self.regs.set(LReg::Pc, ra);
            }
        }
    }
}

#[cfg(test)]
pub mod mock {
    use super::*;

    pub struct MockRegs {
        file: [u64; LReg::COUNT],
    }

    impl MockRegs {
        pub fn new() -> Self {
            Self {
                file: [0; LReg::COUNT],
            }
        }
    }

    impl Regs for MockRegs {
        fn get(&self, r: LReg) -> u64 {
            self.file[r.idx()]
        }
        fn set(&mut self, r: LReg, v: u64) {
            self.file[r.idx()] = v;
        }
    }
}
