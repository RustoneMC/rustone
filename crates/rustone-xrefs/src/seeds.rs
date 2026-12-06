//! Bridge to advanced function recovery: the references that can name a function start.

use rustone_binary::Binary;
use rustone_functions::recovery::seeds::{RefKind, RefSeed};

use crate::index::{XrefIndex, XrefKind};

/// References whose target lies in executable memory and whose kind can name a function start:
/// calls, jumps that leave their function, address-taking, relocated and literal code pointers.
/// Data accesses and indirect-through-memory operands are not function references.
pub fn recovery_refs(index: &XrefIndex, bin: &Binary) -> Vec<RefSeed> {
    index
        .iter()
        .filter_map(|x| {
            let kind = match x.kind {
                XrefKind::Call => RefKind::Call,
                XrefKind::Jump => RefKind::Jump,
                XrefKind::CondJump => RefKind::CondJump,
                XrefKind::AddressOf => RefKind::AddressOf,
                XrefKind::Pointer => RefKind::Pointer,
                XrefKind::LiteralPointer => RefKind::LiteralPointer,
                _ => return None,
            };
            bin.is_executable(x.to).then_some(RefSeed {
                target: x.to as u32,
                from: x.from as u32,
                kind,
            })
        })
        .collect()
}
