//! `.eh_frame` parsing.

use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use rustone_binary::Binary;
use rustone_core::{Error, Result};

/// `(start, length)` of every FDE, plus problems met. Order follows the section.
#[derive(Default)]
pub struct Fdes {
    pub ranges: Vec<(u64, u64)>,
    pub errors: Vec<String>,
}

pub fn read_fdes(bin: &Binary) -> Result<Fdes> {
    let Some(sec) = bin.section(".eh_frame") else {
        return Ok(Fdes {
            ranges: vec![],
            errors: vec!["no .eh_frame section".into()],
        });
    };
    let data = bin.section_bytes(".eh_frame")?;
    let eh = EhFrame::new(data, LittleEndian);
    let bases = BaseAddresses::default().set_eh_frame(sec.addr);
    let mut out = Fdes {
        ranges: Vec::with_capacity(data.len() / 48),
        errors: vec![],
    };
    let mut it = eh.entries(&bases);
    loop {
        match it.next() {
            Ok(None) => break,
            Ok(Some(CieOrFde::Cie(_))) => {}
            Ok(Some(CieOrFde::Fde(partial))) => match partial.parse(EhFrame::cie_from_offset) {
                Ok(fde) => out.ranges.push((fde.initial_address(), fde.len())),
                Err(e) => {
                    if out.errors.len() < 20 {
                        out.errors
                            .push(format!("FDE at offset {:#x}: {e}", partial.offset()));
                    }
                }
            },
            Err(e) => {
                out.errors.push(format!(".eh_frame iteration stopped: {e}"));
                break;
            }
        }
    }
    if out.ranges.is_empty() && out.errors.is_empty() {
        return Err(Error::Other(".eh_frame is empty".into()));
    }
    Ok(out)
}
