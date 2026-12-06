//! Test support: a tiny, correct ELF64 builder.
//!
//! Real compiler-built fixtures live in `fixtures/` (see `rustone_core::testing`); this builder is
//! for unit tests that need exact control over the bytes — including deliberately broken files.

/// Describes a small x86-64 ELF64 image. Layout (offset == virtual address, image base 0):
/// headers, optional build-id note, rodata, RELA table, `.dynamic`, then page-aligned text and data.
#[derive(Clone)]
pub struct MiniElf {
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    /// Writable, file-backed data.
    pub data: Vec<u8>,
    /// Zero-filled tail after `data`.
    pub bss: u64,
    /// `(slot virtual address, addend)` emitted as `R_X86_64_RELATIVE`.
    pub relocs: Vec<(u64, i64)>,
    pub pie: bool,
    pub build_id: Option<Vec<u8>>,
    pub entry: Option<u64>,
    pub sections: bool,
}

/// Addresses computed by [`MiniElf::build`].
#[derive(Debug, Clone, Copy)]
pub struct MiniLayout {
    pub rodata: u64,
    pub rela: u64,
    pub dynamic: u64,
    pub text: u64,
    pub data: u64,
    pub bss: u64,
}

impl Default for MiniElf {
    fn default() -> Self {
        MiniElf {
            text: vec![0xC3; 16],
            rodata: b"hello\0world\0".to_vec(),
            data: vec![0; 64],
            bss: 0x100,
            relocs: vec![],
            pie: true,
            build_id: None,
            entry: None,
            sections: true,
        }
    }
}

const fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

impl MiniElf {
    pub fn layout(&self) -> MiniLayout {
        let rodata = 0x400;
        let rela = align_up(rodata + self.rodata.len() as u64, 8);
        let dynamic = align_up(rela + 24 * self.relocs.len() as u64, 8);
        let r_end = dynamic + 16 * 5;
        let text = align_up(r_end, 0x1000);
        let data = align_up(text + self.text.len() as u64, 0x1000);
        MiniLayout {
            rodata,
            rela,
            dynamic,
            text,
            data,
            bss: data + self.data.len() as u64,
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let l = self.layout();
        let r_end = l.dynamic + 16 * 5;
        let data_end = l.data + self.data.len() as u64;
        let mut f = vec![0u8; data_end as usize];
        // ---- headers
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        let w16 = |f: &mut [u8], o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |f: &mut [u8], o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let w64 = |f: &mut [u8], o: usize, v: u64| f[o..o + 8].copy_from_slice(&v.to_le_bytes());
        w16(&mut f, 16, if self.pie { 3 } else { 2 });
        w16(&mut f, 18, 62);
        w32(&mut f, 20, 1);
        w64(&mut f, 24, self.entry.unwrap_or(l.text));
        w64(&mut f, 32, 64); // phoff
        w16(&mut f, 52, 64);
        w16(&mut f, 54, 56);
        let nph = 4;
        w16(&mut f, 56, nph);
        w16(&mut f, 58, 64);
        // ---- program headers
        let ph = |f: &mut Vec<u8>,
                  i: usize,
                  ty: u32,
                  fl: u32,
                  off: u64,
                  va: u64,
                  fsz: u64,
                  msz: u64,
                  al: u64| {
            let o = 64 + i * 56;
            f[o..o + 4].copy_from_slice(&ty.to_le_bytes());
            f[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
            f[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            f[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            f[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
            f[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
            f[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
            f[o + 48..o + 56].copy_from_slice(&al.to_le_bytes());
        };
        ph(&mut f, 0, 1, 4, 0, 0, r_end, r_end, 0x1000);
        ph(
            &mut f,
            1,
            1,
            5,
            l.text,
            l.text,
            self.text.len() as u64,
            self.text.len() as u64,
            0x1000,
        );
        ph(
            &mut f,
            2,
            1,
            6,
            l.data,
            l.data,
            self.data.len() as u64,
            self.data.len() as u64 + self.bss,
            0x1000,
        );
        ph(&mut f, 3, 2, 6, l.dynamic, l.dynamic, 16 * 5, 16 * 5, 8);
        // ---- contents
        if let Some(id) = &self.build_id {
            let o = 0x300;
            f[o..o + 4].copy_from_slice(&4u32.to_le_bytes());
            f[o + 4..o + 8].copy_from_slice(&(id.len() as u32).to_le_bytes());
            f[o + 8..o + 12].copy_from_slice(&3u32.to_le_bytes());
            f[o + 12..o + 16].copy_from_slice(b"GNU\0");
            f[o + 16..o + 16 + id.len()].copy_from_slice(id);
        }
        f[l.rodata as usize..l.rodata as usize + self.rodata.len()].copy_from_slice(&self.rodata);
        for (i, (slot, add)) in self.relocs.iter().enumerate() {
            let o = l.rela as usize + i * 24;
            f[o..o + 8].copy_from_slice(&slot.to_le_bytes());
            f[o + 8..o + 16].copy_from_slice(&8u64.to_le_bytes());
            f[o + 16..o + 24].copy_from_slice(&add.to_le_bytes());
        }
        let dynv: [(u64, u64); 5] = [
            (7, l.rela),
            (8, 24 * self.relocs.len() as u64),
            (9, 24),
            (0x6fff_fffb, if self.pie { 0x0800_0000 } else { 0 }),
            (0, 0),
        ];
        for (i, (t, v)) in dynv.iter().enumerate() {
            let o = l.dynamic as usize + i * 16;
            f[o..o + 8].copy_from_slice(&t.to_le_bytes());
            f[o + 8..o + 16].copy_from_slice(&v.to_le_bytes());
        }
        f[l.text as usize..l.text as usize + self.text.len()].copy_from_slice(&self.text);
        f[l.data as usize..l.data as usize + self.data.len()].copy_from_slice(&self.data);

        if self.sections {
            // (name, type, flags, addr, size, nobits)
            let mut secs: Vec<(&str, u32, u64, u64, u64)> = Vec::new();
            if self.build_id.is_some() {
                secs.push((
                    ".note.gnu.build-id",
                    7,
                    2,
                    0x300,
                    16 + self.build_id.as_ref().map_or(0, |b| b.len() as u64),
                ));
            }
            secs.push((".rodata", 1, 2, l.rodata, self.rodata.len() as u64));
            if !self.relocs.is_empty() {
                secs.push((".rela.dyn", 4, 2, l.rela, 24 * self.relocs.len() as u64));
            }
            secs.push((".dynamic", 6, 3, l.dynamic, 16 * 5));
            secs.push((".text", 1, 6, l.text, self.text.len() as u64));
            secs.push((".data", 1, 3, l.data, self.data.len() as u64));
            secs.push((".bss", 8, 3, l.bss, self.bss));
            let mut strtab = vec![0u8];
            let mut name_off = vec![];
            for (n, ..) in &secs {
                name_off.push(strtab.len() as u32);
                strtab.extend_from_slice(n.as_bytes());
                strtab.push(0);
            }
            let shstr_name = strtab.len() as u32;
            strtab.extend_from_slice(b".shstrtab\0");
            let str_off = f.len() as u64;
            f.extend_from_slice(&strtab);
            while !f.len().is_multiple_of(8) {
                f.push(0);
            }
            let sh_off = f.len() as u64;
            let n = secs.len() + 2;
            f.resize(f.len() + n * 64, 0);
            let put = |f: &mut Vec<u8>,
                       i: usize,
                       name: u32,
                       ty: u32,
                       fl: u64,
                       addr: u64,
                       off: u64,
                       size: u64| {
                let o = sh_off as usize + i * 64;
                f[o..o + 4].copy_from_slice(&name.to_le_bytes());
                f[o + 4..o + 8].copy_from_slice(&ty.to_le_bytes());
                f[o + 8..o + 16].copy_from_slice(&fl.to_le_bytes());
                f[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
                f[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
                f[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
                f[o + 48..o + 56].copy_from_slice(&1u64.to_le_bytes());
            };
            for (i, (_, ty, fl, addr, size)) in secs.iter().enumerate() {
                put(
                    &mut f,
                    i + 1,
                    name_off[i],
                    *ty,
                    *fl,
                    *addr,
                    if *ty == 8 { 0 } else { *addr },
                    *size,
                );
            }
            put(
                &mut f,
                n - 1,
                shstr_name,
                3,
                0,
                0,
                str_off,
                strtab.len() as u64,
            );
            f[40..48].copy_from_slice(&sh_off.to_le_bytes());
            f[58..60].copy_from_slice(&64u16.to_le_bytes());
            f[60..62].copy_from_slice(&(n as u16).to_le_bytes());
            f[62..64].copy_from_slice(&((n - 1) as u16).to_le_bytes());
        }
        f
    }
}
