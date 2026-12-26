use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ElfInfo {
    pub is_64: bool,
    pub is_le: bool,
    pub e_type: u16,
    pub e_entry: u64,
    pub base_vaddr: u64,
    pub symbols_rva: HashMap<String, u64>,
}

impl ElfInfo {
    pub fn is_pie(&self) -> bool {
        self.e_type == 3
    }

    pub fn resolve_rva(&self, name: &str) -> Option<u64> {
        self.symbols_rva.get(name).copied()
    }
}

#[inline]
fn u16_at(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

#[inline]
fn u32_at(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

#[inline]
fn u64_at(b: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(if le {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn read_cstr(strtab: &[u8], idx: usize) -> Option<String> {
    if idx >= strtab.len() {
        return None;
    }
    let slice = &strtab[idx..];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

pub fn parse_elf(path: &Path) -> Result<ElfInfo, String> {
    let data = fs::read(path).map_err(|e| format!("Failed reading ELF {}: {e}", path.display()))?;
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return Err(format!("Not an ELF binary: {}", path.display()));
    }

    let is_64 = match data[4] {
        1 => false,
        2 => true,
        other => return Err(format!("Unsupported ELF class {other} in {}", path.display())),
    };
    let is_le = match data[5] {
        1 => true,
        2 => false,
        other => return Err(format!("Unsupported ELF endianness {other} in {}", path.display())),
    };

    let e_type = u16_at(&data, 16, is_le).ok_or("Truncated ELF header")?;
    let (e_entry, phoff, phentsize, phnum, shoff, shentsize, shnum) = if is_64 {
        (
            u64_at(&data, 24, is_le).ok_or("Truncated ELF64 e_entry")?,
            u64_at(&data, 32, is_le).ok_or("Truncated ELF64 e_phoff")? as usize,
            u16_at(&data, 54, is_le).ok_or("Truncated ELF64 e_phentsize")? as usize,
            u16_at(&data, 56, is_le).ok_or("Truncated ELF64 e_phnum")? as usize,
            u64_at(&data, 40, is_le).ok_or("Truncated ELF64 e_shoff")? as usize,
            u16_at(&data, 58, is_le).ok_or("Truncated ELF64 e_shentsize")? as usize,
            u16_at(&data, 60, is_le).ok_or("Truncated ELF64 e_shnum")? as usize,
        )
    } else {
        (
            u32_at(&data, 24, is_le).ok_or("Truncated ELF32 e_entry")? as u64,
            u32_at(&data, 28, is_le).ok_or("Truncated ELF32 e_phoff")? as usize,
            u16_at(&data, 42, is_le).ok_or("Truncated ELF32 e_phentsize")? as usize,
            u16_at(&data, 44, is_le).ok_or("Truncated ELF32 e_phnum")? as usize,
            u32_at(&data, 32, is_le).ok_or("Truncated ELF32 e_shoff")? as usize,
            u16_at(&data, 46, is_le).ok_or("Truncated ELF32 e_shentsize")? as usize,
            u16_at(&data, 48, is_le).ok_or("Truncated ELF32 e_shnum")? as usize,
        )
    };

    let mut min_vaddr: Option<u64> = None;
    for i in 0..phnum {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        let Some(p_type) = u32_at(&data, off, is_le) else {
            break;
        };
        if p_type == 1 {
            let vaddr = if is_64 {
                u64_at(&data, off + 16, is_le)
            } else {
                u32_at(&data, off + 8, is_le).map(|v| v as u64)
            };
            if let Some(v) = vaddr {
                min_vaddr = Some(min_vaddr.map_or(v, |cur| cur.min(v)));
            }
        }
    }
    let base_vaddr = min_vaddr.unwrap_or(0);

    #[derive(Clone, Copy)]
    struct Shdr {
        sh_type: u32,
        sh_offset: usize,
        sh_size: usize,
        sh_link: usize,
        sh_entsize: usize,
    }

    let mut shdrs = Vec::new();
    if shoff > 0 && shentsize >= if is_64 { 64 } else { 40 } {
        for i in 0..shnum {
            let off = shoff.saturating_add(i.saturating_mul(shentsize));
            if off.saturating_add(shentsize) > data.len() {
                break;
            }
            let sh_type = u32_at(&data, off + 4, is_le).unwrap_or(0);
            let (sh_offset, sh_size, sh_link, sh_entsize) = if is_64 {
                (
                    u64_at(&data, off + 24, is_le).unwrap_or(0) as usize,
                    u64_at(&data, off + 32, is_le).unwrap_or(0) as usize,
                    u32_at(&data, off + 40, is_le).unwrap_or(0) as usize,
                    u64_at(&data, off + 56, is_le).unwrap_or(0) as usize,
                )
            } else {
                (
                    u32_at(&data, off + 16, is_le).unwrap_or(0) as usize,
                    u32_at(&data, off + 20, is_le).unwrap_or(0) as usize,
                    u32_at(&data, off + 24, is_le).unwrap_or(0) as usize,
                    u32_at(&data, off + 36, is_le).unwrap_or(0) as usize,
                )
            };
            shdrs.push(Shdr {
                sh_type,
                sh_offset,
                sh_size,
                sh_link,
                sh_entsize,
            });
        }
    }

    let mut symbols_rva = HashMap::new();
    for sh in &shdrs {
        if sh.sh_type != 2 && sh.sh_type != 11 {
            continue;
        }
        let Some(str_sh) = shdrs.get(sh.sh_link) else {
            continue;
        };
        let Some(strtab) = data.get(str_sh.sh_offset..str_sh.sh_offset.saturating_add(str_sh.sh_size)) else {
            continue;
        };
        let min_entsize = if is_64 { 24usize } else { 16usize };
        let entsize = if sh.sh_entsize >= min_entsize {
            sh.sh_entsize
        } else {
            min_entsize
        };
        let Some(sym_bytes) = data.get(sh.sh_offset..sh.sh_offset.saturating_add(sh.sh_size)) else {
            continue;
        };

        let mut pos = 0usize;
        while pos + entsize <= sym_bytes.len() {
            let st_name = u32_at(sym_bytes, pos, is_le).unwrap_or(0) as usize;
            let (st_info, st_shndx, st_value) = if is_64 {
                (
                    sym_bytes[pos + 4],
                    u16_at(sym_bytes, pos + 6, is_le).unwrap_or(0),
                    u64_at(sym_bytes, pos + 8, is_le).unwrap_or(0),
                )
            } else {
                (
                    sym_bytes[pos + 12],
                    u16_at(sym_bytes, pos + 14, is_le).unwrap_or(0),
                    u32_at(sym_bytes, pos + 4, is_le).unwrap_or(0) as u64,
                )
            };
            let st_type = st_info & 0x0f;
            if st_shndx != 0 && st_shndx < 0xff00 && st_value != 0 && (st_type == 2 || st_type == 0) {
                if let Some(name) = read_cstr(strtab, st_name) {
                    let rva = st_value.saturating_sub(base_vaddr);
                    symbols_rva.entry(name.clone()).or_insert(rva);
                    if let Some((bare, _)) = name.split_once('@') {
                        if !bare.is_empty() {
                            symbols_rva.entry(bare.to_string()).or_insert(rva);
                        }
                    }
                }
            }
            pos += entsize;
        }
    }

    Ok(ElfInfo {
        is_64,
        is_le,
        e_type,
        e_entry,
        base_vaddr,
        symbols_rva,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_arm_elf_symbols() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/synthetic_target_arm");
        if !path.exists() {
            return;
        }
        let info = parse_elf(&path).expect("synthetic_target_arm should parse");
        assert!(!info.is_64);
        assert!(info.is_le);
        assert!(!info.is_pie());
        assert_eq!(info.base_vaddr, 0x10000);
        assert!(info.resolve_rva("main").is_some());
    }
}
