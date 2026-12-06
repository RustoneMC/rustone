//! Read-only file mapping.
#![allow(unsafe_code)]

use std::{fs::File, path::Path};

use memmap2::Mmap;
use rustone_core::{Error, Result};

/// The bytes of an executable: memory-mapped from disk, or owned (tests, in-memory inputs).
pub enum Backing {
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    pub fn open(path: &Path) -> Result<Self> {
        let f = File::open(path).map_err(|e| Error::io(path, e))?;
        let len = f.metadata().map_err(|e| Error::io(path, e))?.len();
        if len == 0 {
            return Err(Error::malformed("file is empty"));
        }
        // SAFETY: the mapping is read-only and private. The one hazard of mmap — another process
        // truncating or rewriting the file while it is mapped, which would make reads fault or
        // change under us — is outside what this process can prevent. Rustone never writes to the
        // analysed file, and the SHA-256 identity is computed from this same mapping, so a stable
        // file yields consistent results. All accesses go through bounds-checked slices of
        // `as_slice`; no raw pointers escape this module.
        let map = unsafe { Mmap::map(&f) }.map_err(|e| Error::io(path, e))?;
        Ok(Backing::Mapped(map))
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Backing::Mapped(m) => m,
            Backing::Owned(v) => v,
        }
    }
}
