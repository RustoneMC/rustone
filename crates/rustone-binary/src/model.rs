use serde::{Deserialize, Serialize};

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const SHT_NOBITS: u32 = 8;
pub const SHF_WRITE: u64 = 1;
pub const SHF_ALLOC: u64 = 2;
pub const SHF_EXECINSTR: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf64,
    /// Detected only, so that a clear error can be given. Not supported in this version.
    Pe32Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfKind {
    Executable,
    SharedObject,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderInfo {
    pub format: BinaryFormat,
    pub machine: String,
    pub little_endian: bool,
    pub kind: ElfKind,
    pub entry: u64,
    /// Position-independent executable: `ET_DYN` carrying `DF_1_PIE`. `false` for a plain shared
    /// object or an `ET_EXEC`.
    pub pie: bool,
    pub interpreter: Option<String>,
    pub image_base: u64,
    pub image_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Perms {
    pub fn rwx(self) -> String {
        format!(
            "{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.exec { 'x' } else { '-' }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub index: usize,
    pub name: String,
    pub sh_type: u32,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub flags: u64,
    pub align: u64,
    pub perms: Perms,
    /// Has bytes in the file (everything except `SHT_NOBITS`).
    pub file_backed: bool,
    /// Occupies memory at run time (`SHF_ALLOC`).
    pub alloc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    pub index: usize,
    pub kind: u32,
    pub kind_name: String,
    pub flags: u32,
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
    pub perms: Perms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Object,
    Tls,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynSymbol {
    pub index: usize,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: SymbolKind,
    pub weak: bool,
    pub defined: bool,
    pub version: Option<String>,
}

/// One entry of a relocation table, as stored. `r_info = (sym << 32) | type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reloc {
    pub offset: u64,
    pub r_type: u32,
    pub sym: u32,
    pub addend: i64,
}

pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_IRELATIVE: u32 = 37;

/// The value stored in an 8-byte slot, with how it came to be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pointer {
    /// A load-time-relocated address inside the image (`R_X86_64_RELATIVE`, or a packed RELR slot).
    Relative(u64),
    /// Address of a *defined* symbol plus addend (`R_X86_64_64`, `GLOB_DAT`, `JUMP_SLOT`).
    Symbol { name: String, value: u64 },
    /// Symbol defined outside the image (imported): the address is only known at load time.
    Imported { name: String, addend: i64 },
    /// No relocation applies: the bytes in the file are the value.
    Literal(u64),
}

impl Pointer {
    /// The in-image address this slot resolves to at load time, if it is known statically.
    pub fn target(&self) -> Option<u64> {
        match self {
            Pointer::Relative(v) | Pointer::Literal(v) => Some(*v),
            Pointer::Symbol { value, .. } => Some(*value),
            Pointer::Imported { .. } => None,
        }
    }
}
