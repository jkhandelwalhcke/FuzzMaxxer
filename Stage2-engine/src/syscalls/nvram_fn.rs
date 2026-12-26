
use super::cpu::AbiCpu;
use super::guest::{GuestMem, GuestMemExt};
use super::nvram_dev::NvramDevVirt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvramFn {
    Get,
    SafeGet,
    DefaultGet,
    GetInt,
    Set,
    Match,
    Unset,
}

#[derive(Clone, Copy, Debug)]
pub struct ModeBConfig {
    pub scratch_base: u64,
    pub scratch_size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvramDispatchResult {
    pub bypassed_body: bool,
}

pub fn dispatch(
    nvram: &mut NvramDevVirt,
    mode_b: Option<ModeBConfig>,
    cpu: &mut AbiCpu,
    mem: &dyn GuestMem,
    which: NvramFn,
) -> NvramDispatchResult {
    match which {
        NvramFn::Get | NvramFn::SafeGet | NvramFn::DefaultGet => {
            let key = read_key(cpu, mem, 0);
            let val = nvram.get_value(&key);
            let ptr = scratch_put(nvram, mode_b, mem, &val);
            cpu.set_ret(ptr);
        }
        NvramFn::GetInt => {
            let key = read_key(cpu, mem, 0);
            let val = nvram.get_value(&key);
            cpu.set_ret(parse_int(&val) as u64);
        }
        NvramFn::Set => {
            let key = read_key(cpu, mem, 0);
            let val = read_bytes(cpu, mem, 1);
            nvram.overrides.insert(key, val);
            cpu.set_ret(0);
        }
        NvramFn::Unset => {
            let key = read_key(cpu, mem, 0);
            nvram.overrides.remove(&key);
            cpu.set_ret(0);
        }
        NvramFn::Match => {
            let key = read_key(cpu, mem, 0);
            let want = read_bytes(cpu, mem, 1);
            let val = nvram.get_value(&key);
            cpu.set_ret(if val == want { 1 } else { 0 });
        }
    }

    cpu.return_from_fn(mem);
    NvramDispatchResult { bypassed_body: true }
}

fn read_key(cpu: &AbiCpu, mem: &dyn GuestMem, argn: usize) -> String {
    let ptr = cpu.arg(mem, argn);
    mem.read_cstr(ptr, 256).unwrap_or_default()
}

fn read_bytes(cpu: &AbiCpu, mem: &dyn GuestMem, argn: usize) -> Vec<u8> {
    let ptr = cpu.arg(mem, argn);
    mem.read_cstr_bytes(ptr, 4096).unwrap_or_default()
}

fn parse_int(bytes: &[u8]) -> i64 {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim();
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let v: i64 = digits.parse().unwrap_or(0);
    if neg { -v } else { v }
}

fn scratch_put(
    nvram: &mut NvramDevVirt,
    mode_b: Option<ModeBConfig>,
    mem: &dyn GuestMem,
    bytes: &[u8],
) -> u64 {
    let Some(mb) = mode_b else {
        return 0;
    };
    let need = bytes.len() + 1;
    if need > mb.scratch_size {
        let fit = mb.scratch_size.saturating_sub(1);
        let _ = mem.write_guest(mb.scratch_base, &bytes[..fit]);
        let _ = mem.write_guest(mb.scratch_base + fit as u64, &[0u8]);
        return mb.scratch_base;
    }
    if nvram.scratch_pos + need > mb.scratch_size {
        nvram.scratch_pos = 0;
    }
    let addr = mb.scratch_base + nvram.scratch_pos as u64;
    let _ = mem.write_guest(addr, bytes);
    let _ = mem.write_guest(addr + bytes.len() as u64, &[0u8]);
    nvram.scratch_pos += need;
    addr
}
