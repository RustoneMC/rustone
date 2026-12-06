use std::collections::{HashMap, HashSet};

use rustone_binary::{Binary, Pointer};
use rustone_core::Va;
use rustone_functions::FunctionTable;
use rustone_xrefs::{XrefIndex, XrefKind};

use crate::model::*;

/// Classes the spec asks to look for first.
pub const PRIORITY_CLASSES: [&str; 12] = [
    "Minecraft",
    "Level",
    "ServerLevel",
    "ServerInstance",
    "CommandRegistry",
    "MinecraftCommands",
    "Actor",
    "Player",
    "ServerPlayer",
    "Dimension",
    "NetworkSystem",
    "ServerNetworkHandler",
];

const VT_NAMES: [(&str, Metatype); 3] = [
    ("_ZTVN10__cxxabiv117__class_type_infoE", Metatype::Class),
    (
        "_ZTVN10__cxxabiv120__si_class_type_infoE",
        Metatype::SingleInheritance,
    ),
    (
        "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
        Metatype::MultipleInheritance,
    ),
];
const NAME_CLASS_TI: &str = "N10__cxxabiv117__class_type_infoE";
const NAME_SI_TI: &str = "N10__cxxabiv120__si_class_type_infoE";
const NAME_VMI_TI: &str = "N10__cxxabiv121__vmi_class_type_infoE";
const NAME_TYPE_INFO: &str = "St9type_info";

const MAX_SLOTS: u32 = 4096;
const MAX_BASES: u32 = 256;
/// Longest type-name string read. Real template instantiations reach well over 1 KiB of mangled
/// name; a name that does not end inside this window is reported, never silently dropped.
const MAX_NAME: u64 = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Addr(u64),
    Sym(String),
}

impl Key {
    fn show(&self) -> String {
        match self {
            Key::Addr(a) => format!("{a:#x}"),
            Key::Sym(s) => s.clone(),
        }
    }
}

struct Cand {
    t: u64,
    name_addr: u64,
    key: Key,
    mangled: String,
}

struct VtSyms(Vec<(String, u64, u64)>);

impl VtSyms {
    fn new(bin: &Binary) -> Self {
        let mut v = Vec::new();
        for s in bin.exports.iter().cloned().chain(bin.static_symbols()) {
            if s.defined && VT_NAMES.iter().any(|(n, _)| *n == s.name) {
                v.push((s.name, s.address, s.size.max(16)));
            }
        }
        VtSyms(v)
    }
    fn containing(&self, a: u64) -> Option<&str> {
        self.0
            .iter()
            .find(|(_, s, n)| a >= *s && a < s + n)
            .map(|(n, ..)| n.as_str())
    }
}

fn key_of(bin: &Binary, syms: &VtSyms, p: &Pointer) -> Option<Key> {
    match p {
        Pointer::Relative(v) | Pointer::Literal(v) if *v != 0 && bin.is_mapped(*v) => Some(
            syms.containing(*v)
                .map_or(Key::Addr(*v), |n| Key::Sym(n.to_string())),
        ),
        Pointer::Symbol { name, value } => Some(if VT_NAMES.iter().any(|(n, _)| n == name) {
            Key::Sym(name.clone())
        } else {
            syms.containing(*value)
                .map_or(Key::Addr(*value), |n| Key::Sym(n.to_string()))
        }),
        Pointer::Imported { name, .. } => Some(Key::Sym(name.clone())),
        _ => None,
    }
}

fn cstring(bin: &Binary, a: u64) -> Option<String> {
    let b = bin.slice_va_clamped(Va(a), MAX_NAME).ok()?;
    let n = b.iter().position(|&c| c == 0)?;
    let s = &b[..n];
    (!s.is_empty()
        && s.iter().all(|c| (0x21..=0x7e).contains(c))
        && (s[0].is_ascii_alphanumeric() || s[0] == b'*'))
        .then(|| String::from_utf8_lossy(s).into_owned())
}

fn demangle(mangled: &str) -> Option<String> {
    let m = mangled.strip_prefix('*').unwrap_or(mangled);
    let sym = cpp_demangle::Symbol::new(format!("_ZTI{m}")).ok()?;
    sym.to_string()
        .strip_prefix("typeinfo for ")
        .map(str::to_string)
}

fn type_size(mt: Metatype, count: u32) -> u64 {
    match mt {
        Metatype::Class => 16,
        Metatype::SingleInheritance => 24,
        Metatype::MultipleInheritance => 24 + 16 * u64::from(count.min(MAX_BASES)),
    }
}

/// Does `t` have the layout of a `__vmi_class_type_info`?
fn vmi_shaped(bin: &Binary, t: u64, known: &HashSet<u64>) -> bool {
    let (Ok(flags), Ok(count)) = (
        bin.read_u32_literal(Va(t + 16)),
        bin.read_u32_literal(Va(t + 20)),
    ) else {
        return false;
    };
    if flags > 3 || count == 0 || count > MAX_BASES {
        return false;
    }
    (0..u64::from(count)).all(|i| {
        let base = bin.pointer_at(Va(t + 24 + 16 * i)).ok();
        let of = bin.read_u64_literal(Va(t + 32 + 16 * i)).ok();
        let base_ok = match base {
            Some(Pointer::Relative(v) | Pointer::Literal(v)) => known.contains(&v),
            Some(Pointer::Symbol { .. } | Pointer::Imported { .. }) => true,
            None => false,
        };
        base_ok && of.is_some_and(|o| o & !0x3 & 0xff == 0)
    })
}

fn si_shaped(bin: &Binary, t: u64, known: &HashSet<u64>) -> bool {
    match bin.pointer_at(Va(t + 16)) {
        Ok(Pointer::Relative(v) | Pointer::Literal(v)) => known.contains(&v),
        Ok(Pointer::Symbol { .. } | Pointer::Imported { .. }) => true,
        Err(_) => false,
    }
}

/// Recover RTTI. Requires the cross-reference index (pointer references name the typeinfo).
pub fn recover_rtti(bin: &Binary, ix: &XrefIndex, ft: &FunctionTable) -> RttiTable {
    let mut out = RttiTable::default();
    let syms = VtSyms::new(bin);

    // ---- 1. typeinfo candidates: an 8-aligned slot that points at a type-name string, preceded by
    //         a vptr-like relocated word.
    let mut cands: Vec<Cand> = Vec::new();
    for x in ix.iter().filter(|x| x.kind.is_data_pointer()) {
        let (s, name_addr) = (x.from, x.to);
        if s < 8 || s % 8 != 0 || bin.is_executable(name_addr) {
            continue;
        }
        let t = s - 8;
        let Some(key) = bin
            .pointer_at(Va(t))
            .ok()
            .and_then(|p| key_of(bin, &syms, &p))
        else {
            continue;
        };
        let Some(mangled) = cstring(bin, name_addr) else {
            continue;
        };
        cands.push(Cand {
            t,
            name_addr,
            key,
            mangled,
        });
    }
    cands.sort_by_key(|c| (c.t, c.name_addr));
    cands.dedup_by_key(|c| c.t);
    out.stats.typeinfo_candidates = cands.len() as u64;
    let known: HashSet<u64> = cands.iter().map(|c| c.t).collect();

    // ---- 2. metatype identification
    let mut map: HashMap<Key, (Metatype, String)> = HashMap::new();
    for (name, mt) in VT_NAMES {
        if cands.iter().any(|c| c.key == Key::Sym(name.into())) {
            map.insert(Key::Sym(name.into()), (mt, "vtable symbol".into()));
        }
    }
    let by_name = |n: &str| cands.iter().find(|c| c.mangled == n);
    // Strongest evidence: the vtable *of* each runtime class names that class's typeinfo in its
    // second word, and its address point is exactly the vptr every typeinfo of that metatype carries.
    for (name, mt) in [
        (NAME_CLASS_TI, Metatype::Class),
        (NAME_SI_TI, Metatype::SingleInheritance),
        (NAME_VMI_TI, Metatype::MultipleInheritance),
    ] {
        let Some(c) = by_name(name) else { continue };
        for r in ix
            .refs_to(c.t)
            .into_iter()
            .filter(|r| r.kind.is_data_pointer() && r.from >= 8 && r.from % 8 == 0)
        {
            if !matches!(bin.pointer_at(Va(r.from - 8)), Ok(Pointer::Literal(0))) {
                continue;
            }
            let key = Key::Addr(r.from + 8);
            match map.get(&key) {
                None => {
                    map.insert(key, (mt, format!("address point of the vtable of {name} (found through that class's typeinfo)")));
                }
                Some((have, _)) if *have != mt => out.warnings.push(format!(
                    "metatype conflict at {:#x}: {have:?} vs {mt:?}",
                    r.from + 8
                )),
                _ => {}
            }
        }
    }
    let note = |m: String, w: &mut Vec<String>| w.push(m);
    let self_described = [
        (
            NAME_CLASS_TI,
            Metatype::SingleInheritance,
            "typeinfo of __class_type_info (derives std::type_info: single inheritance)",
        ),
        (
            NAME_SI_TI,
            Metatype::SingleInheritance,
            "typeinfo of __si_class_type_info (derives __class_type_info: single inheritance)",
        ),
        (
            NAME_VMI_TI,
            Metatype::SingleInheritance,
            "typeinfo of __vmi_class_type_info (derives __class_type_info: single inheritance)",
        ),
        (
            NAME_TYPE_INFO,
            Metatype::Class,
            "typeinfo of std::type_info (no bases: plain class)",
        ),
    ];
    for (name, mt, why) in self_described {
        let Some(c) = by_name(name) else { continue };
        match map.get(&c.key) {
            None => {
                map.insert(c.key.clone(), (mt, format!("self-describing: {why}")));
            }
            Some((have, _)) if *have != mt => note(
                format!(
                    "metatype conflict for {}: {have:?} vs {mt:?} ({name})",
                    c.key.show()
                ),
                &mut out.warnings,
            ),
            _ => {}
        }
    }
    if !map
        .values()
        .any(|(m, _)| *m == Metatype::MultipleInheritance)
    {
        let mut groups: HashMap<&Key, Vec<u64>> = HashMap::new();
        for c in cands.iter().filter(|c| !map.contains_key(&c.key)) {
            groups.entry(&c.key).or_default().push(c.t);
        }
        let mut scored: Vec<(f64, usize, &Key)> = groups
            .iter()
            .filter(|(_, v)| v.len() >= 2)
            .map(|(k, v)| {
                (
                    v.iter().filter(|&&t| vmi_shaped(bin, t, &known)).count() as f64
                        / v.len() as f64,
                    v.len(),
                    *k,
                )
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
        match scored.as_slice() {
            [(r, n, k), rest @ ..] if *r >= 0.9 && rest.first().is_none_or(|s| s.0 < 0.5) => {
                map.insert((*k).clone(), (Metatype::MultipleInheritance, format!("structural: {:.1}% of {n} typeinfo match the vmi layout", r * 100.0)));
            }
            _ => note("could not identify the multiple-inheritance metatype: no unique vptr group matches the __vmi_class_type_info layout".into(), &mut out.warnings),
        }
    }
    for (k, (mt, method)) in &map {
        out.metatypes.push(MetatypeEvidence {
            metatype: *mt,
            key: k.show(),
            method: method.clone(),
            typeinfo_count: cands.iter().filter(|c| &c.key == k).count() as u64,
        });
    }
    out.metatypes.sort_by(|a, b| a.key.cmp(&b.key));

    // ---- 3. types
    let mut types: Vec<RttiType> = Vec::new();
    for c in &cands {
        let Some((mt, _)) = map.get(&c.key) else {
            out.stats.unclassified += 1;
            continue;
        };
        let (name, failed) = demangle(&c.mangled).map_or((c.mangled.clone(), true), |n| (n, false));
        out.stats.demangle_failures += u64::from(failed);
        let (bases, proven) = read_bases(bin, c.t, *mt, &known);
        match mt {
            Metatype::Class => out.stats.classes += 1,
            Metatype::SingleInheritance => out.stats.single_inheritance += 1,
            Metatype::MultipleInheritance => out.stats.multiple_inheritance += 1,
        }
        out.stats.hierarchies_proven += u64::from(proven);
        types.push(RttiType {
            typeinfo: c.t,
            name_addr: c.name_addr,
            mangled: c.mangled.clone(),
            name,
            metatype: *mt,
            bases,
            hierarchy_proven: proven,
            vtables: vec![],
        });
    }
    // typeinfo bodies, to keep their inner pointers from being mistaken for vtable slots
    let spans: Vec<(u64, u64)> = types
        .iter()
        .map(|t| {
            (
                t.typeinfo,
                t.typeinfo + type_size(t.metatype, t.bases.len() as u32),
            )
        })
        .collect();
    let in_typeinfo = |a: u64| {
        let i = spans.partition_point(|s| s.0 <= a);
        i > 0 && a < spans[i - 1].1
    };

    // ---- 4. vtables: pointer slots that name a typeinfo and are preceded by a plausible offset_to_top
    let mut found: Vec<(usize, u64, i64)> = Vec::new();
    for (ti, ty) in types.iter().enumerate() {
        for r in ix
            .refs_to(ty.typeinfo)
            .into_iter()
            .filter(|r| r.kind.is_data_pointer())
        {
            let s = r.from;
            if s < 8 || s % 8 != 0 || in_typeinfo(s) {
                continue;
            }
            let Ok(Pointer::Literal(v)) = bin.pointer_at(Va(s - 8)) else {
                continue;
            };
            let off = v as i64;
            if off.unsigned_abs() >= 1 << 24 || off % 8 != 0 {
                continue;
            }
            found.push((ti, s, off));
        }
    }
    let slot_set: HashSet<u64> = found.iter().map(|f| f.1).collect();
    let mut vts: Vec<(usize, Vtable)> = Vec::new();
    for (ti, s, off) in found {
        let ty = &types[ti];
        let (slots, truncated) = read_slots(bin, ft, s + 8, &slot_set);
        let ap = s + 8;
        let mut installers: Vec<u64> = ix
            .refs_to(ap)
            .into_iter()
            .filter(|r| r.kind == XrefKind::AddressOf)
            .filter_map(|r| ft.containing(r.from).map(|c| c.function.start))
            .collect();
        installers.sort_unstable();
        installers.dedup();
        vts.push((
            ti,
            Vtable {
                typeinfo: ty.typeinfo,
                type_name: ty.name.clone(),
                role: VtableRole::Secondary,
                start: s - 8,
                address_point: ap,
                offset_to_top: off,
                slots,
                truncated,
                installers,
            },
        ));
    }
    vts.sort_by_key(|(_, v)| v.start);
    vts.dedup_by_key(|(_, v)| v.start);
    // primary = lowest-address vtable with offset_to_top == 0, per type
    let mut seen_primary: HashSet<usize> = HashSet::new();
    for (ti, v) in vts.iter_mut() {
        if v.offset_to_top == 0 && seen_primary.insert(*ti) {
            v.role = VtableRole::Primary;
        }
    }
    for (vi, (ti, v)) in vts.iter().enumerate() {
        types[*ti].vtables.push(vi as u32);
        out.stats.vtables += 1;
        out.stats.secondary_vtables += u64::from(v.role == VtableRole::Secondary);
        out.stats.vtable_slots += v.slots.len() as u64;
        out.stats.vtables_truncated += u64::from(v.truncated);
        out.stats.pure_virtual_slots += v
            .slots
            .iter()
            .filter(|s| s.target == SlotTarget::PureVirtual)
            .count() as u64;
        out.stats.thunk_slots += v.slots.iter().filter(|s| s.thunk.is_some()).count() as u64;
    }
    out.types = types;
    out.vtables = vts.into_iter().map(|(_, v)| v).collect();

    // consistency report on the identified metatypes
    for (k, (mt, _)) in &map {
        let group: Vec<u64> = cands.iter().filter(|c| &c.key == k).map(|c| c.t).collect();
        let ok = group
            .iter()
            .filter(|&&t| match mt {
                Metatype::SingleInheritance => si_shaped(bin, t, &known),
                Metatype::MultipleInheritance => vmi_shaped(bin, t, &known),
                Metatype::Class => true,
            })
            .count();
        if ok != group.len() {
            out.warnings.push(format!(
                "metatype {mt:?} ({}): {} of {} typeinfo do not match the expected layout",
                k.show(),
                group.len() - ok,
                group.len()
            ));
        }
    }
    out
}

fn base_ref(
    bin: &Binary,
    slot: u64,
    known: &HashSet<u64>,
    offset: i64,
    is_virtual: bool,
    is_public: bool,
) -> Option<BaseRef> {
    match bin.pointer_at(Va(slot)).ok()? {
        Pointer::Relative(v) | Pointer::Literal(v) if known.contains(&v) => Some(BaseRef {
            typeinfo: v,
            external: None,
            offset,
            is_virtual,
            is_public,
        }),
        Pointer::Symbol { name, .. } | Pointer::Imported { name, .. } => Some(BaseRef {
            typeinfo: 0,
            external: Some(name),
            offset,
            is_virtual,
            is_public,
        }),
        _ => None,
    }
}

fn read_bases(bin: &Binary, t: u64, mt: Metatype, known: &HashSet<u64>) -> (Vec<BaseRef>, bool) {
    match mt {
        Metatype::Class => (vec![], true),
        Metatype::SingleInheritance => base_ref(bin, t + 16, known, 0, false, true)
            .map_or((vec![], false), |b| (vec![b], true)),
        Metatype::MultipleInheritance => {
            let (Ok(_flags), Ok(count)) = (
                bin.read_u32_literal(Va(t + 16)),
                bin.read_u32_literal(Va(t + 20)),
            ) else {
                return (vec![], false);
            };
            if count == 0 || count > MAX_BASES {
                return (vec![], false);
            }
            let mut v = Vec::new();
            for i in 0..u64::from(count) {
                let Ok(of) = bin.read_u64_literal(Va(t + 32 + 16 * i)) else {
                    return (v, false);
                };
                let of = of as i64;
                match base_ref(
                    bin,
                    t + 24 + 16 * i,
                    known,
                    of >> 8,
                    of & 1 != 0,
                    of & 2 != 0,
                ) {
                    Some(b) => v.push(b),
                    None => return (v, false),
                }
            }
            (v, true)
        }
    }
}

fn read_slots(
    bin: &Binary,
    ft: &FunctionTable,
    first: u64,
    slot_set: &HashSet<u64>,
) -> (Vec<VSlot>, bool) {
    let mut slots = Vec::new();
    for i in 0..MAX_SLOTS {
        let a = first + 8 * u64::from(i);
        // `a` is the next vtable's offset_to_top: this vtable has ended.
        if slot_set.contains(&(a + 8)) {
            break;
        }
        let target =
            match bin.pointer_at(Va(a)) {
                Ok(
                    Pointer::Relative(v) | Pointer::Literal(v) | Pointer::Symbol { value: v, .. },
                ) if v != 0 && bin.is_executable(v) => SlotTarget::Function(v),
                Ok(Pointer::Imported { name, .. }) => {
                    if name == "__cxa_pure_virtual" {
                        SlotTarget::PureVirtual
                    } else {
                        SlotTarget::External(name)
                    }
                }
                _ => break,
            };
        let thunk = match &target {
            SlotTarget::Function(f) => ft.thunk(*f).cloned(),
            _ => None,
        };
        slots.push(VSlot {
            index: i,
            target,
            thunk,
        });
        if i == MAX_SLOTS - 1 {
            return (slots, true);
        }
    }
    (slots, false)
}
