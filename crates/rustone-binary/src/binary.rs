use std::path::Path;

use object::{
    Endianness, Object, ObjectSection, ObjectSymbol, elf,
    read::elf::{ElfFile64, FileHeader, ProgramHeader, SectionHeader},
};
use rustone_core::{AddrRange, BinaryId, Error, FileOffset, Result, Rva, Sha256Hex, Va};
use sha2::{Digest, Sha256};

use crate::{backing::Backing, model::*};

/// Upper bound on relocation entries accepted from one table (sanity limit against crafted files;
/// the BDS has ~746 thousand).
const MAX_RELOCS: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct Load {
    vaddr: u64,
    memsz: u64,
    offset: u64,
    filesz: u64,
    perms: Perms,
}

/// A parsed, bounds-checked ELF64 x86-64 executable.
///
/// Every byte access goes through [`Binary::slice_va`] / [`Binary::slice_offset`], which validate
/// against the file length with checked arithmetic. The file is treated as untrusted input.
pub struct Binary {
    data: Backing,
    pub id: BinaryId,
    pub header: HeaderInfo,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub needed: Vec<String>,
    pub imports: Vec<DynSymbol>,
    pub exports: Vec<DynSymbol>,
    /// Soft inconsistencies that did not prevent loading.
    pub warnings: Vec<String>,
    loads: Vec<Load>,
    /// All relocation entries, sorted by slot address.
    relocs: Vec<Reloc>,
    /// Defined dynamic symbols by index, for symbolic relocations.
    dynsyms: Vec<(String, u64, bool)>,
}

impl Binary {
    /// Map `path` read-only and parse it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_backing(Backing::open(path.as_ref())?)
    }

    /// Parse bytes already in memory (tests, fuzzing).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::malformed("file is empty"));
        }
        Self::from_backing(Backing::Owned(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        self.data.as_slice()
    }

    fn from_backing(data: Backing) -> Result<Self> {
        let bytes = data.as_slice();
        precheck(bytes)?;
        let file = ElfFile64::<Endianness>::parse(bytes)
            .map_err(|e| Error::malformed(format!("ELF header: {e}")))?;
        let endian = file.endian();
        let h = file.elf_header();
        let mut warnings = Vec::new();

        let machine = h.e_machine(endian);
        if machine != elf::EM_X86_64 {
            return Err(Error::Unsupported(format!(
                "ELF machine {machine:#x}: only x86-64 is supported"
            )));
        }
        let file_len = bytes.len() as u64;

        // ---- segments
        let mut segments = Vec::new();
        let mut loads = Vec::new();
        let phdrs = file.elf_program_headers();
        for (index, ph) in phdrs.iter().enumerate() {
            let kind = ph.p_type(endian);
            let flags = ph.p_flags(endian);
            let (offset, vaddr, filesz, memsz, align) = (
                ph.p_offset(endian),
                ph.p_vaddr(endian),
                ph.p_filesz(endian),
                ph.p_memsz(endian),
                ph.p_align(endian),
            );
            let perms = Perms {
                read: flags & PF_R != 0,
                write: flags & PF_W != 0,
                exec: flags & PF_X != 0,
            };
            if kind == PT_LOAD {
                if filesz > memsz {
                    return Err(Error::malformed(format!(
                        "PT_LOAD #{index}: p_filesz {filesz:#x} exceeds p_memsz {memsz:#x}"
                    )));
                }
                let file_end = offset.checked_add(filesz).ok_or_else(|| {
                    Error::malformed(format!("PT_LOAD #{index}: offset+filesz overflows"))
                })?;
                if file_end > file_len {
                    return Err(Error::malformed(format!(
                        "PT_LOAD #{index}: file range ends at {file_end:#x}, past the end of the file ({file_len:#x})"
                    )));
                }
                if vaddr.checked_add(memsz).is_none() {
                    return Err(Error::malformed(format!(
                        "PT_LOAD #{index}: vaddr+memsz overflows"
                    )));
                }
                if align > 1 {
                    if !align.is_power_of_two() {
                        return Err(Error::malformed(format!(
                            "PT_LOAD #{index}: alignment {align:#x} is not a power of two"
                        )));
                    }
                    if offset % align != vaddr % align {
                        return Err(Error::malformed(format!(
                            "PT_LOAD #{index}: p_offset {offset:#x} and p_vaddr {vaddr:#x} are not congruent modulo p_align {align:#x}"
                        )));
                    }
                }
                loads.push(Load {
                    vaddr,
                    memsz,
                    offset,
                    filesz,
                    perms,
                });
            }
            segments.push(Segment {
                index,
                kind,
                kind_name: segment_kind_name(kind),
                flags,
                vaddr,
                offset,
                filesz,
                memsz,
                align,
                perms,
            });
        }
        loads.sort_by_key(|l| l.vaddr);
        for w in loads.windows(2) {
            if w[0].vaddr + w[0].memsz > w[1].vaddr {
                return Err(Error::malformed(format!(
                    "PT_LOAD segments overlap in memory: [{:#x}, {:#x}) and [{:#x}, ..)",
                    w[0].vaddr,
                    w[0].vaddr + w[0].memsz,
                    w[1].vaddr
                )));
            }
        }
        if loads.is_empty() {
            return Err(Error::malformed("no PT_LOAD segment"));
        }
        let image_base = loads[0].vaddr & !0xfff;
        let image_end = loads
            .iter()
            .map(|l| l.vaddr + l.memsz)
            .max()
            .unwrap_or(image_base);

        // ---- sections
        let mut sections = Vec::new();
        for (index, s) in file.sections().enumerate() {
            let sh = s.elf_section_header();
            let sh_type = sh.sh_type(endian);
            let flags = sh.sh_flags(endian);
            let (offset, size) = (sh.sh_offset(endian), sh.sh_size(endian));
            let file_backed = sh_type != SHT_NOBITS && sh_type != elf::SHT_NULL;
            if file_backed {
                let end = offset.checked_add(size).ok_or_else(|| {
                    Error::malformed(format!("section #{index}: offset+size overflows"))
                })?;
                if end > file_len {
                    return Err(Error::malformed(format!(
                        "section #{index} ({}): data ends at {end:#x}, past the end of the file",
                        s.name().unwrap_or("?")
                    )));
                }
            }
            let name = match s.name() {
                Ok(n) => n.to_string(),
                Err(_) => {
                    warnings.push(format!("section #{index} has an unreadable name"));
                    format!("<section {index}>")
                }
            };
            let alloc = flags & SHF_ALLOC != 0;
            let addr = sh.sh_addr(endian);
            if alloc && size > 0 && !(flags & 0x400 != 0 && !file_backed) {
                let covered = loads.iter().any(|l| {
                    addr >= l.vaddr
                        && addr
                            .checked_add(size)
                            .is_some_and(|e| e <= l.vaddr + l.memsz)
                });
                if !covered {
                    warnings.push(format!(
                        "section {name} [{addr:#x}+{size:#x}] is not inside any PT_LOAD segment"
                    ));
                }
            }
            sections.push(Section {
                index,
                name,
                sh_type,
                addr,
                offset,
                size,
                flags,
                align: sh.sh_addralign(endian),
                perms: Perms {
                    read: alloc,
                    write: flags & SHF_WRITE != 0,
                    exec: flags & SHF_EXECINSTR != 0,
                },
                file_backed,
                alloc,
            });
        }
        if sections.is_empty() {
            warnings.push(
                "no section headers (stripped of sections): analysis relies on program headers"
                    .into(),
            );
        }

        // ---- identity
        let build_id = find_build_id(&file);
        let sha256 = Sha256Hex::parse(&hex::encode(Sha256::digest(bytes)))?;
        let id = BinaryId {
            sha256,
            size: file_len,
            build_id,
        };

        // ---- header facts
        let e_type = h.e_type(endian);
        let kind = match e_type {
            elf::ET_EXEC => ElfKind::Executable,
            elf::ET_DYN => ElfKind::SharedObject,
            _ => ElfKind::Other,
        };
        let entry = h.e_entry(endian);
        if entry != 0
            && !loads
                .iter()
                .any(|l| l.perms.exec && entry >= l.vaddr && entry < l.vaddr + l.memsz)
        {
            warnings.push(format!(
                "entry point {entry:#x} is not inside an executable PT_LOAD"
            ));
        }

        let (imports, exports, dynsyms) = read_dynamic_symbols(&file);
        let mut me = Binary {
            data,
            id,
            header: HeaderInfo {
                format: BinaryFormat::Elf64,
                machine: "x86_64".into(),
                little_endian: true,
                kind,
                entry,
                pie: false,
                interpreter: None,
                image_base,
                image_end,
            },
            sections,
            segments,
            needed: vec![],
            imports,
            exports,
            warnings,
            loads,
            relocs: vec![],
            dynsyms,
        };
        me.read_interp();
        me.read_dynamic()?;
        Ok(me)
    }

    fn read_interp(&mut self) {
        let Some(seg) = self.segments.iter().find(|s| s.kind == PT_INTERP).cloned() else {
            return;
        };
        if let Ok(b) = self.slice_offset(seg.offset, seg.filesz) {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            self.header.interpreter = Some(String::from_utf8_lossy(&b[..end]).into_owned());
        }
    }

    /// `PT_DYNAMIC`: needed libraries, PIE flag, relocation tables.
    fn read_dynamic(&mut self) -> Result<()> {
        let Some(seg) = self.segments.iter().find(|s| s.kind == PT_DYNAMIC).cloned() else {
            return Ok(());
        };
        let dynb = self
            .slice_offset(seg.offset, seg.filesz.min(1 << 20))?
            .to_vec();
        let (mut strtab, mut strsz) = (0u64, 0u64);
        let (mut rela, mut relasz, mut relaent) = (0u64, 0u64, 24u64);
        let (mut jmprel, mut pltrelsz, mut pltrel) = (0u64, 0u64, 7i64);
        let (mut relr, mut relrsz) = (0u64, 0u64);
        let mut flags1 = 0u64;
        let mut needed = Vec::new();
        for e in dynb.as_chunks::<16>().0 {
            let tag = i64::from_le_bytes(e[..8].try_into().expect("8 bytes"));
            let val = u64::from_le_bytes(e[8..].try_into().expect("8 bytes"));
            match tag as u64 {
                0 => break,
                1 => needed.push(val),
                5 => strtab = val,
                10 => strsz = val,
                7 => rela = val,
                8 => relasz = val,
                9 => relaent = val,
                23 => jmprel = val,
                2 => pltrelsz = val,
                20 => pltrel = val as i64,
                36 => relrsz = val,
                35 => relr = val,
                0x6fff_fffb => flags1 = val,
                _ => {}
            }
        }
        if strtab != 0 && strsz > 0 {
            match self.slice_va(Va(strtab), strsz) {
                Ok(st) => {
                    let mut names = Vec::new();
                    for off in needed {
                        if let Some(rest) = usize::try_from(off).ok().and_then(|o| st.get(o..)) {
                            let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
                            names.push(String::from_utf8_lossy(&rest[..end]).into_owned());
                        }
                    }
                    self.needed = names;
                }
                Err(_) => self
                    .warnings
                    .push("DT_STRTAB is not inside the file".into()),
            }
        }
        self.header.pie = self.header.kind == ElfKind::SharedObject && flags1 & 0x0800_0000 != 0;

        let mut relocs: Vec<Reloc> = Vec::new();
        if rela != 0 && relasz != 0 {
            if relaent != 24 {
                return Err(Error::malformed(format!(
                    "DT_RELAENT is {relaent}, expected 24"
                )));
            }
            self.parse_rela(rela, relasz, &mut relocs)?;
        }
        if jmprel != 0 && pltrelsz != 0 && pltrel == 7 {
            self.parse_rela(jmprel, pltrelsz, &mut relocs)?;
        }
        if relr != 0 && relrsz != 0 {
            self.parse_relr(relr, relrsz, &mut relocs)?;
        }
        relocs.sort_by_key(|r| r.offset);
        if relocs.windows(2).any(|w| w[0].offset == w[1].offset) {
            self.warnings
                .push("several relocations target the same slot; the last one wins".into());
        }
        self.relocs = relocs;
        Ok(())
    }

    fn parse_rela(&self, va: u64, size: u64, out: &mut Vec<Reloc>) -> Result<()> {
        if !size.is_multiple_of(24) {
            return Err(Error::malformed(format!(
                "relocation table size {size:#x} is not a multiple of 24"
            )));
        }
        if size / 24 > MAX_RELOCS {
            return Err(Error::malformed("relocation table is implausibly large"));
        }
        let b = self.slice_va(Va(va), size)?;
        out.reserve((size / 24) as usize);
        for e in b.as_chunks::<24>().0 {
            let offset = u64::from_le_bytes(e[..8].try_into().expect("8"));
            let info = u64::from_le_bytes(e[8..16].try_into().expect("8"));
            let addend = i64::from_le_bytes(e[16..].try_into().expect("8"));
            out.push(Reloc {
                offset,
                r_type: info as u32,
                sym: (info >> 32) as u32,
                addend,
            });
        }
        Ok(())
    }

    /// SHT_RELR / DT_RELR packed relative relocations: the addend is the value already in the file.
    fn parse_relr(&self, va: u64, size: u64, out: &mut Vec<Reloc>) -> Result<()> {
        if !size.is_multiple_of(8) {
            return Err(Error::malformed("DT_RELRSZ is not a multiple of 8"));
        }
        let b = self.slice_va(Va(va), size)?;
        let mut next = 0u64;
        let mut slots: Vec<u64> = Vec::new();
        for e in b.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*e);
            if v & 1 == 0 {
                slots.push(v);
                next = v
                    .checked_add(8)
                    .ok_or_else(|| Error::malformed("RELR address overflow"))?;
            } else {
                let mut bits = v >> 1;
                let mut p = next;
                while bits != 0 {
                    if bits & 1 != 0 {
                        slots.push(p);
                    }
                    bits >>= 1;
                    p = p
                        .checked_add(8)
                        .ok_or_else(|| Error::malformed("RELR bitmap overflow"))?;
                }
                next = next
                    .checked_add(63 * 8)
                    .ok_or_else(|| Error::malformed("RELR bitmap overflow"))?;
            }
            if slots.len() as u64 > MAX_RELOCS {
                return Err(Error::malformed("RELR table is implausibly large"));
            }
        }
        for s in slots {
            let v = self
                .slice_va(Va(s), 8)
                .map(|x| u64::from_le_bytes(x.try_into().expect("8")))?;
            out.push(Reloc {
                offset: s,
                r_type: R_X86_64_RELATIVE,
                sym: 0,
                addend: v as i64,
            });
        }
        Ok(())
    }

    // ------------------------------------------------------------------ address translation

    /// Whole-image `[image_base, image_end)` in virtual addresses.
    pub fn image_range(&self) -> AddrRange {
        AddrRange {
            start: self.header.image_base,
            end: self.header.image_end,
        }
    }

    pub fn va_to_rva(&self, va: Va) -> Result<Rva> {
        va.0.checked_sub(self.header.image_base)
            .map(Rva)
            .ok_or_else(|| {
                Error::OutOfBounds(format!(
                    "{va} is below the image base {:#x}",
                    self.header.image_base
                ))
            })
    }

    pub fn rva_to_va(&self, rva: Rva) -> Result<Va> {
        Va(self.header.image_base).checked_add(rva.0)
    }

    /// File offset of `va`. Fails for addresses in a zero-filled tail (`.bss`) or outside the image.
    pub fn va_to_offset(&self, va: Va) -> Result<FileOffset> {
        let l = self
            .load_containing(va.0)
            .ok_or_else(|| Error::OutOfBounds(format!("{va} is not inside any PT_LOAD segment")))?;
        let d = va.0 - l.vaddr;
        if d >= l.filesz {
            return Err(Error::OutOfBounds(format!(
                "{va} is in the zero-filled (not file-backed) part of its segment"
            )));
        }
        Ok(FileOffset(l.offset + d))
    }

    pub fn offset_to_va(&self, off: FileOffset) -> Result<Va> {
        self.loads
            .iter()
            .find(|l| off.0 >= l.offset && off.0 < l.offset + l.filesz)
            .map(|l| Va(l.vaddr + (off.0 - l.offset)))
            .ok_or_else(|| {
                Error::OutOfBounds(format!(
                    "file offset {off} is not mapped by any PT_LOAD segment"
                ))
            })
    }

    fn load_containing(&self, a: u64) -> Option<&Load> {
        let i = self.loads.partition_point(|l| l.vaddr <= a);
        let l = self.loads.get(i.checked_sub(1)?)?;
        (a < l.vaddr + l.memsz).then_some(l)
    }

    /// `len` file-backed bytes at `va`, entirely inside one segment.
    pub fn slice_va(&self, va: Va, len: u64) -> Result<&[u8]> {
        let l = self
            .load_containing(va.0)
            .ok_or_else(|| Error::OutOfBounds(format!("{va} is not inside any PT_LOAD segment")))?;
        let d = va.0 - l.vaddr;
        let end = d
            .checked_add(len)
            .ok_or_else(|| Error::Overflow(format!("{va} + {len:#x}")))?;
        if end > l.filesz {
            return Err(Error::OutOfBounds(format!(
                "{va}+{len:#x} extends past the file-backed bytes of its segment"
            )));
        }
        self.slice_offset(l.offset + d, len)
    }

    /// Like [`slice_va`](Self::slice_va) but returns what is available when the range runs off the
    /// file-backed part of its segment (never crosses a segment).
    pub fn slice_va_clamped(&self, va: Va, max: u64) -> Result<&[u8]> {
        let l = self
            .load_containing(va.0)
            .ok_or_else(|| Error::OutOfBounds(format!("{va} is not inside any PT_LOAD segment")))?;
        let d = va.0 - l.vaddr;
        if d >= l.filesz {
            return Err(Error::OutOfBounds(format!("{va} is not file-backed")));
        }
        self.slice_offset(l.offset + d, max.min(l.filesz - d))
    }

    pub fn slice_offset(&self, offset: u64, len: u64) -> Result<&[u8]> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::Overflow(format!("file offset {offset:#x} + {len:#x}")))?;
        self.bytes()
            .get(offset as usize..end as usize)
            .filter(|_| end <= self.bytes().len() as u64)
            .ok_or_else(|| {
                Error::OutOfBounds(format!(
                    "file range [{offset:#x}, {end:#x}) is outside the file"
                ))
            })
    }

    pub fn read_u64_literal(&self, va: Va) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.slice_va(va, 8)?.try_into().expect("8 bytes"),
        ))
    }

    pub fn read_u32_literal(&self, va: Va) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.slice_va(va, 4)?.try_into().expect("4 bytes"),
        ))
    }

    // ------------------------------------------------------------------ queries

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Bytes of a file-backed section.
    pub fn section_bytes(&self, name: &str) -> Result<&[u8]> {
        let s = self
            .section(name)
            .ok_or_else(|| Error::NotFound(format!("section {name}")))?;
        if !s.file_backed {
            return Err(Error::NotFound(format!("section {name} has no file data")));
        }
        self.slice_offset(s.offset, s.size)
    }

    /// The allocated section containing `va`, if any.
    pub fn section_at(&self, va: u64) -> Option<&Section> {
        self.sections
            .iter()
            .filter(|s| s.alloc && s.size > 0 && s.flags & 0x400 == 0) // skip TLS .tbss overlap
            .find(|s| va >= s.addr && va < s.addr.saturating_add(s.size))
    }

    pub fn is_executable(&self, va: u64) -> bool {
        self.load_containing(va).is_some_and(|l| l.perms.exec)
    }

    pub fn is_mapped(&self, va: u64) -> bool {
        self.load_containing(va).is_some()
    }

    /// Executable PT_LOAD ranges (memory view).
    pub fn executable_ranges(&self) -> Vec<AddrRange> {
        self.loads
            .iter()
            .filter(|l| l.perms.exec)
            .map(|l| AddrRange {
                start: l.vaddr,
                end: l.vaddr + l.memsz,
            })
            .collect()
    }

    /// Executable sections that have file data, sorted by address.
    pub fn executable_sections(&self) -> Vec<&Section> {
        let mut v: Vec<&Section> = self
            .sections
            .iter()
            .filter(|s| s.perms.exec && s.alloc && s.file_backed && s.size > 0)
            .collect();
        v.sort_by_key(|s| s.addr);
        v
    }

    /// Symbols of the static symbol table (`.symtab`) — empty for stripped binaries such as the BDS.
    pub fn static_symbols(&self) -> Vec<DynSymbol> {
        let Ok(file) = ElfFile64::<Endianness>::parse(self.bytes()) else {
            return vec![];
        };
        file.symbols()
            .filter(|s| !s.name().unwrap_or("").is_empty())
            .map(|s| DynSymbol {
                index: s.index().0,
                name: s.name().unwrap_or("").to_string(),
                address: s.address(),
                size: s.size(),
                kind: match s.kind() {
                    object::SymbolKind::Text => SymbolKind::Function,
                    object::SymbolKind::Data => SymbolKind::Object,
                    object::SymbolKind::Tls => SymbolKind::Tls,
                    _ => SymbolKind::Other,
                },
                weak: s.is_weak(),
                defined: !s.is_undefined(),
                version: None,
            })
            .collect()
    }

    pub fn relocations(&self) -> &[Reloc] {
        &self.relocs
    }

    pub fn reloc_at(&self, slot: u64) -> Option<&Reloc> {
        self.relocs
            .binary_search_by_key(&slot, |r| r.offset)
            .ok()
            .map(|i| &self.relocs[i])
    }

    /// Addresses of the GOT / PLT slots the dynamic linker fills with the address of the dynamic
    /// symbol `name` (`GLOB_DAT`, `JUMP_SLOT` and `R_X86_64_64` relocations). Sorted.
    pub fn import_slots(&self, name: &str) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .relocs
            .iter()
            .filter(|r| {
                matches!(
                    r.r_type,
                    R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT
                ) && r.sym != 0
                    && self.dynsym_name(r.sym) == Some(name)
            })
            .map(|r| r.offset)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Name of dynamic symbol `idx`.
    pub fn dynsym_name(&self, idx: u32) -> Option<&str> {
        self.dynsyms.get(idx as usize).map(|s| s.0.as_str())
    }

    /// What the 8-byte slot at `slot` holds *at load time*: follows relocations, so it works for
    /// PIE data where the file bytes are zero and the value lives in the relocation addend.
    pub fn pointer_at(&self, slot: Va) -> Result<Pointer> {
        let lit = self.read_u64_literal(slot).ok();
        let Some(r) = self.reloc_at(slot.0) else {
            return lit.map(Pointer::Literal).ok_or_else(|| {
                Error::OutOfBounds(format!(
                    "slot {slot} is not file-backed and has no relocation"
                ))
            });
        };
        Ok(match r.r_type {
            R_X86_64_RELATIVE => Pointer::Relative(r.addend as u64),
            R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => {
                let (name, value, defined) = self
                    .dynsyms
                    .get(r.sym as usize)
                    .cloned()
                    .unwrap_or_default();
                if defined {
                    Pointer::Symbol {
                        name,
                        value: value.wrapping_add(r.addend as u64),
                    }
                } else {
                    Pointer::Imported {
                        name,
                        addend: r.addend,
                    }
                }
            }
            _ => Pointer::Imported {
                name: format!("<reloc type {}>", r.r_type),
                addend: r.addend,
            },
        })
    }

    /// First `len` bytes of every section-less executable region are the same as the section data;
    /// this returns the code bytes of `[va, va+len)` for decoding, clamped to the file-backed part.
    pub fn code_bytes(&self, va: Va, len: u64) -> Result<&[u8]> {
        if !self.is_executable(va.0) {
            return Err(Error::OutOfBounds(format!(
                "{va} is not in an executable region"
            )));
        }
        self.slice_va_clamped(va, len)
    }
}

type DynSymTable = (Vec<DynSymbol>, Vec<DynSymbol>, Vec<(String, u64, bool)>);

fn read_dynamic_symbols(file: &ElfFile64<'_, Endianness>) -> DynSymTable {
    let (mut imports, mut exports) = (vec![], vec![]);
    let mut table: Vec<(String, u64, bool)> = Vec::new();
    for s in file.dynamic_symbols() {
        let name = s.name().unwrap_or("").to_string();
        let defined = !s.is_undefined();
        let kind = match s.kind() {
            object::SymbolKind::Text => SymbolKind::Function,
            object::SymbolKind::Data => SymbolKind::Object,
            object::SymbolKind::Tls => SymbolKind::Tls,
            _ => SymbolKind::Other,
        };
        let idx = s.index().0;
        if table.len() <= idx {
            table.resize(idx + 1, (String::new(), 0, false));
        }
        table[idx] = (name.clone(), s.address(), defined);
        if idx == 0 {
            continue;
        }
        let sym = DynSymbol {
            index: idx,
            name,
            address: s.address(),
            size: s.size(),
            kind,
            weak: s.is_weak(),
            defined,
            version: None,
        };
        if defined {
            exports.push(sym)
        } else {
            imports.push(sym)
        }
    }
    (imports, exports, table)
}

fn precheck(b: &[u8]) -> Result<()> {
    if b.len() >= 2 && &b[..2] == b"MZ" {
        return Err(Error::Unsupported(
            "PE/COFF (Windows) is detected but not supported in this version".into(),
        ));
    }
    if b.len() < 64 || &b[..4] != b"\x7fELF" {
        return Err(Error::malformed(
            "not an ELF file (bad magic or shorter than an ELF header)",
        ));
    }
    match b[4] {
        2 => {}
        1 => return Err(Error::Unsupported("ELF32 is not supported".into())),
        c => return Err(Error::malformed(format!("invalid ELF class {c}"))),
    }
    match b[5] {
        1 => {}
        2 => return Err(Error::Unsupported("big-endian ELF is not supported".into())),
        c => return Err(Error::malformed(format!("invalid ELF data encoding {c}"))),
    }
    Ok(())
}

fn segment_kind_name(k: u32) -> String {
    match k {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        5 => "SHLIB",
        6 => "PHDR",
        7 => "TLS",
        0x6474_e550 => "GNU_EH_FRAME",
        0x6474_e551 => "GNU_STACK",
        0x6474_e552 => "GNU_RELRO",
        0x6474_e553 => "GNU_PROPERTY",
        _ => return format!("{k:#x}"),
    }
    .to_string()
}

/// GNU Build ID from `.note.gnu.build-id` (note owner "GNU", type 3).
fn find_build_id(file: &ElfFile64<'_, Endianness>) -> Option<String> {
    let s = file.section_by_name(".note.gnu.build-id")?;
    let d = s.data().ok()?;
    let namesz = u32::from_le_bytes(d.get(0..4)?.try_into().ok()?) as usize;
    let descsz = u32::from_le_bytes(d.get(4..8)?.try_into().ok()?) as usize;
    let ty = u32::from_le_bytes(d.get(8..12)?.try_into().ok()?);
    if ty != 3 {
        return None;
    }
    let name_end = 12usize.checked_add(namesz.checked_add(3)? & !3)?;
    let desc = d.get(name_end..name_end.checked_add(descsz)?)?;
    Some(hex::encode(desc))
}
