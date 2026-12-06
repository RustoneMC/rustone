use rustone_functions::ThunkInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metatype {
    /// `__class_type_info`: no base classes.
    Class,
    /// `__si_class_type_info`: exactly one non-virtual public base at offset 0.
    SingleInheritance,
    /// `__vmi_class_type_info`: multiple, virtual or non-public bases.
    MultipleInheritance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseRef {
    /// Typeinfo address of the base inside this image; 0 when the base lives elsewhere.
    pub typeinfo: u64,
    /// Name of the external typeinfo symbol, when the base is imported.
    pub external: Option<String>,
    pub offset: i64,
    pub is_virtual: bool,
    pub is_public: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiType {
    pub typeinfo: u64,
    pub name_addr: u64,
    /// As stored in the binary (`5Level`, `N3foo3BarE`).
    pub mangled: String,
    /// Demangled; equals `mangled` when demangling failed.
    pub name: String,
    pub metatype: Metatype,
    pub bases: Vec<BaseRef>,
    /// Every base was read and resolves to a recovered type (or an imported typeinfo).
    pub hierarchy_proven: bool,
    /// Indices into [`RttiTable::vtables`].
    pub vtables: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotTarget {
    Function(u64),
    /// `__cxa_pure_virtual`.
    PureVirtual,
    /// Function imported from another object.
    External(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VSlot {
    pub index: u32,
    pub target: SlotTarget,
    /// Set when the target is an adjust-and-jump thunk.
    pub thunk: Option<ThunkInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VtableRole {
    /// The vtable whose `offset_to_top` is zero (lowest address when several).
    Primary,
    /// Any other vtable naming the same typeinfo: bases at non-zero offsets, or construction vtables.
    Secondary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vtable {
    pub typeinfo: u64,
    pub type_name: String,
    pub role: VtableRole,
    /// Address of the `offset_to_top` word.
    pub start: u64,
    /// Address that objects store in their vptr (`start + 16`).
    pub address_point: u64,
    pub offset_to_top: i64,
    pub slots: Vec<VSlot>,
    /// Slot list hit the safety cap rather than a natural end.
    pub truncated: bool,
    /// Functions that form the address of this vtable (`lea reg, [rip+address_point]`): the
    /// constructors and destructors that install it — or code that merely compares vptrs.
    pub installers: Vec<u64>,
}

/// How a metatype vtable address was identified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetatypeEvidence {
    pub metatype: Metatype,
    /// Identifier of the vptr value: an address, or a vtable symbol name.
    pub key: String,
    pub method: String,
    /// Typeinfo objects carrying this value.
    pub typeinfo_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiStats {
    pub typeinfo_candidates: u64,
    pub unclassified: u64,
    pub classes: u64,
    pub single_inheritance: u64,
    pub multiple_inheritance: u64,
    pub demangle_failures: u64,
    pub hierarchies_proven: u64,
    pub vtables: u64,
    pub secondary_vtables: u64,
    pub vtable_slots: u64,
    pub vtables_truncated: u64,
    pub pure_virtual_slots: u64,
    pub thunk_slots: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiTable {
    /// Sorted by typeinfo address.
    pub types: Vec<RttiType>,
    /// Sorted by start address.
    pub vtables: Vec<Vtable>,
    pub metatypes: Vec<MetatypeEvidence>,
    pub stats: RttiStats,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityEntry {
    pub class: String,
    pub found: bool,
    pub typeinfo: Vec<u64>,
    pub vtables: Vec<u64>,
    pub virtual_slots: usize,
}

impl RttiTable {
    pub fn type_at(&self, typeinfo: u64) -> Option<&RttiType> {
        self.types
            .binary_search_by_key(&typeinfo, |t| t.typeinfo)
            .ok()
            .map(|i| &self.types[i])
    }
    /// Types whose demangled name is exactly `name` (names are not unique across namespaces
    /// and anonymous scopes, so this may return several).
    pub fn types_named(&self, name: &str) -> impl Iterator<Item = &RttiType> + use<'_> {
        let name = name.to_string();
        self.types.iter().filter(move |t| t.name == name)
    }
    pub fn vtable_at(&self, start: u64) -> Option<&Vtable> {
        self.vtables
            .binary_search_by_key(&start, |v| v.start)
            .ok()
            .map(|i| &self.vtables[i])
    }
    pub fn vtables_of(&self, t: &RttiType) -> impl Iterator<Item = &Vtable> {
        t.vtables
            .iter()
            .filter_map(|&i| self.vtables.get(i as usize))
    }
    /// Transitive base typeinfo addresses of `typeinfo`, nearest first; stops at unproven links.
    pub fn ancestors(&self, typeinfo: u64) -> Vec<u64> {
        let mut out = vec![];
        let mut cur = vec![typeinfo];
        while let Some(t) = cur.pop() {
            let Some(ty) = self.type_at(t) else { continue };
            for b in &ty.bases {
                if b.typeinfo != 0 && !out.contains(&b.typeinfo) && out.len() < 256 {
                    out.push(b.typeinfo);
                    cur.insert(0, b.typeinfo);
                }
            }
        }
        out
    }
    pub fn priority_report(&self, names: &[&str]) -> Vec<PriorityEntry> {
        names
            .iter()
            .map(|n| {
                let ts: Vec<&RttiType> = self.types_named(n).collect();
                let vts: Vec<&Vtable> = ts.iter().flat_map(|t| self.vtables_of(t)).collect();
                PriorityEntry {
                    class: (*n).to_string(),
                    found: !ts.is_empty(),
                    typeinfo: ts.iter().map(|t| t.typeinfo).collect(),
                    vtables: vts.iter().map(|v| v.start).collect(),
                    virtual_slots: vts
                        .iter()
                        .filter(|v| v.role == VtableRole::Primary)
                        .map(|v| v.slots.len())
                        .sum(),
                }
            })
            .collect()
    }
}
