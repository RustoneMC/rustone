use rustone_core::{Result, Va};
use rustone_disasm::Disassembler;
use rustone_functions::FunctionClass;
use rustone_rtti::{PRIORITY_CLASSES, VtableRole};
use serde_json::json;

use super::{Ctx, parse_addr};
use crate::cli::{BinaryCmd, FuncClass};
use crate::render::{Out, hex, limit_slice, table, truncated};

pub fn run(ctx: &Ctx, c: &BinaryCmd) -> Result<Out> {
    match c {
        BinaryCmd::Info(a) => info(ctx, &a.binary),
        BinaryCmd::Sections(a) => sections(ctx, &a.binary),
        BinaryCmd::Functions {
            bin,
            class,
            containing,
            min_size,
        } => functions(ctx, &bin.binary, *class, containing.as_deref(), *min_size),
        BinaryCmd::Strings {
            bin,
            min_len,
            contains,
        } => strings(ctx, &bin.binary, *min_len, contains.as_deref()),
        BinaryCmd::Disasm {
            bin,
            address,
            count,
            function,
        } => disasm(ctx, &bin.binary, address, *count, *function),
        BinaryCmd::Xrefs {
            bin,
            string,
            address,
        } => xrefs(ctx, &bin.binary, string.as_deref(), address.as_deref()),
        BinaryCmd::Rtti {
            bin,
            name,
            priority,
        } => rtti(ctx, &bin.binary, name.as_deref(), *priority),
        BinaryCmd::Vtables { bin, name, slots } => {
            vtables(ctx, &bin.binary, name.as_deref(), *slots)
        }
    }
}

fn info(ctx: &Ctx, path: &std::path::Path) -> Result<Out> {
    // `info` needs no analysis, so it never touches the database.
    let s = crate::pipeline::Session::open(path, Default::default(), None)?;
    let b = &s.bin;
    let h = &b.header;
    let exec: u64 = b.executable_ranges().iter().map(|r| r.len()).sum();
    let text = format!(
        "file         {}\nsha256       {}\nbuild id     {}\nsize         {} bytes\nformat       {:?} {} {}\ntype         {:?}{}\nentry        {}\nimage        {} .. {}\ninterpreter  {}\nsections     {}\nsegments     {}\nrelocations  {}\nimports      {}\nneeded       {}\nexecutable   {} bytes in {} range(s)\nopen+hash    {:.1} ms{}",
        path.display(),
        b.id.sha256,
        b.id.build_id.as_deref().unwrap_or("(none)"),
        b.id.size,
        h.format,
        h.machine,
        if h.little_endian {
            "little-endian"
        } else {
            "big-endian"
        },
        h.kind,
        if h.pie { " (PIE)" } else { "" },
        hex(h.entry),
        hex(h.image_base),
        hex(h.image_end),
        h.interpreter.as_deref().unwrap_or("(none)"),
        b.sections.len(),
        b.segments.len(),
        b.relocations().len(),
        b.imports.len(),
        b.needed.join(", "),
        exec,
        b.executable_ranges().len(),
        s.timings.first().map_or(0.0, |t| t.millis),
        if b.warnings.is_empty() {
            String::new()
        } else {
            format!("\nwarnings:\n  - {}", b.warnings.join("\n  - "))
        },
    );
    let _ = ctx;
    let json = json!({
        "file": path.display().to_string(), "sha256": b.id.sha256, "build_id": b.id.build_id, "size": b.id.size,
        "header": h, "sections": b.sections.len(), "segments": b.segments.len(), "relocations": b.relocations().len(),
        "imports": b.imports.len(), "needed": b.needed, "executable_bytes": exec, "warnings": b.warnings, "open_millis": s.timings.first().map(|t| t.millis),
    });
    Ok(Out::new(text, json))
}

fn sections(_ctx: &Ctx, path: &std::path::Path) -> Result<Out> {
    let s = crate::pipeline::Session::open(path, Default::default(), None)?;
    let rows: Vec<Vec<String>> = s
        .bin
        .sections
        .iter()
        .map(|x| {
            vec![
                x.index.to_string(),
                x.name.clone(),
                hex(x.addr),
                hex(x.offset),
                hex(x.size),
                x.perms.rwx(),
                if x.file_backed { "file" } else { "nobits" }.into(),
            ]
        })
        .collect();
    Ok(Out::new(
        table(
            &["#", "name", "address", "offset", "size", "perm", "backing"],
            &rows,
        ),
        json!({ "sections": s.bin.sections }),
    ))
}

fn functions(
    ctx: &Ctx,
    path: &std::path::Path,
    class: FuncClass,
    containing: Option<&str>,
    min_size: u32,
) -> Result<Out> {
    let mut s = ctx.session(path)?;
    let core = s.core()?;
    let ft = &core.functions;
    if class == FuncClass::Unknown {
        let rows: Vec<Vec<String>> = limit_slice(&ft.unknown, ctx.limit)
            .iter()
            .map(|u| {
                vec![
                    hex(u.range.start),
                    hex(u.range.end),
                    hex(u.range.len()),
                    u.section.clone(),
                ]
            })
            .collect();
        let text = format!(
            "{}{}\n{} unknown region(s), {} bytes (padding excluded: {} bytes)",
            table(&["start", "end", "size", "section"], &rows),
            truncated(rows.len(), ft.unknown.len()),
            ft.unknown.len(),
            ft.stats.unknown_region_bytes,
            ft.stats.padding_bytes
        );
        return Ok(Out::new(
            text,
            json!({ "unknown_regions": limit_slice(&ft.unknown, ctx.limit), "total": ft.unknown.len(), "stats": ft.stats }),
        ));
    }
    let sel: Vec<_> = if let Some(a) = containing {
        let a = parse_addr(a)?;
        ft.containing(a)
            .map(|c| vec![(*c.function, c.exact)])
            .unwrap_or_default()
    } else {
        ft.functions
            .iter()
            .filter(|f| match class {
                FuncClass::All | FuncClass::Unknown => true,
                FuncClass::Confirmed => f.class == FunctionClass::Confirmed,
                FuncClass::Candidate => f.class == FunctionClass::Candidate,
                FuncClass::Thunk => f.thunk,
            })
            .filter(|f| f.len >= min_size)
            .map(|f| (*f, true))
            .collect()
    };
    let shown = limit_slice(&sel, ctx.limit);
    let rows: Vec<Vec<String>> = shown
        .iter()
        .map(|(f, exact)| {
            vec![
                hex(f.start),
                if f.len == 0 {
                    "?".into()
                } else {
                    f.len.to_string()
                },
                format!("{:?}", f.class).to_lowercase()
                    + if f.thunk { "+thunk" } else { "" }
                    + if *exact { "" } else { " (approx)" },
                f.source_names().join("+"),
            ]
        })
        .collect();
    let text = format!(
        "{}{}\n{} matching; table holds {} confirmed, {} candidates, {} thunks, {} interior targets",
        table(&["start", "size", "class", "sources"], &rows),
        truncated(shown.len(), sel.len()),
        sel.len(),
        ft.stats.confirmed,
        ft.stats.candidates,
        ft.stats.thunks,
        ft.stats.interior_targets
    );
    let json = json!({ "functions": shown.iter().map(|(f, e)| json!({"start": f.start, "len": f.len, "class": f.class, "thunk": f.thunk, "sources": f.source_names(), "limitation": f.limitation(), "exact_containment": e})).collect::<Vec<_>>(), "total": sel.len(), "stats": ft.stats });
    Ok(Out::new(text, json))
}

fn strings(
    ctx: &Ctx,
    path: &std::path::Path,
    min_len: usize,
    contains: Option<&str>,
) -> Result<Out> {
    let s = ctx.session(path)?;
    let all = rustone_binary::scan_strings(&s.bin, min_len);
    let sel: Vec<_> = all
        .iter()
        .filter(|x| contains.is_none_or(|c| x.text.contains(c)))
        .collect();
    let shown = limit_slice(&sel, ctx.limit);
    let rows: Vec<Vec<String>> = shown
        .iter()
        .map(|x| vec![hex(x.address), x.section.clone(), format!("{:?}", x.text)])
        .collect();
    Ok(Out::new(
        format!(
            "{}{}\n{} matching of {} strings",
            table(&["address", "section", "text"], &rows),
            truncated(shown.len(), sel.len()),
            sel.len(),
            all.len()
        ),
        json!({ "strings": shown, "total": sel.len(), "all": all.len() }),
    ))
}

fn disasm(
    ctx: &Ctx,
    path: &std::path::Path,
    address: &str,
    count: usize,
    function: bool,
) -> Result<Out> {
    let a = parse_addr(address)?;
    let mut s = ctx.session(path)?;
    let (start, len) = if function {
        let ft = &s.core()?.functions;
        let c = ft.containing(a).ok_or_else(|| {
            rustone_core::Error::NotFound(format!("no function contains {}", hex(a)))
        })?;
        let f = c.function;
        (f.start, if f.len == 0 { 256 } else { u64::from(f.len) })
    } else {
        (a, 15 * count as u64)
    };
    let bytes = s.bin.code_bytes(Va(start), len)?;
    let take = if function { usize::MAX } else { count };
    let insns: Vec<_> = Disassembler::new(bytes, start).take(take).collect();
    let shown = if function {
        limit_slice(&insns, ctx.limit)
    } else {
        &insns[..]
    };
    let text: Vec<String> = shown
        .iter()
        .map(|i| {
            format!(
                "{:#012x}  {:<24} {}",
                i.address,
                i.bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                i.text
            )
        })
        .collect();
    let more = if function {
        truncated(shown.len(), insns.len())
    } else {
        String::new()
    };
    Ok(Out::new(
        format!("{}{more}", text.join("\n")),
        json!({ "start": start, "instructions": shown }),
    ))
}

fn xrefs(
    ctx: &Ctx,
    path: &std::path::Path,
    string: Option<&str>,
    address: Option<&str>,
) -> Result<Out> {
    let mut s = ctx.session(path)?;
    let targets: Vec<(u64, Option<String>)> = match (string, address) {
        (Some(t), None) => rustone_binary::find_exact_string(&s.bin, t)?
            .into_iter()
            .map(|a| (a.0, Some(t.to_string())))
            .collect(),
        (None, Some(a)) => vec![(parse_addr(a)?, None)],
        _ => {
            return Err(rustone_core::Error::Invalid(
                "give exactly one of --string or --address".into(),
            ));
        }
    };
    if targets.is_empty() {
        return Ok(Out::new(
            format!(
                "string {:?} does not occur in the executable (exact, NUL-delimited match)",
                string.unwrap_or("")
            ),
            json!({ "targets": [], "references": [] }),
        ));
    }
    s.ensure_core()?;
    let core = s.core_data()?;
    let mut rows = Vec::new();
    let mut js = Vec::new();
    for (t, _) in &targets {
        for r in core.xrefs.refs_to(*t) {
            let f = core.functions.containing(r.from);
            let (fs, ex) = f.map_or((None, false), |c| (Some(c.function.start), c.exact));
            rows.push(vec![
                hex(*t),
                hex(r.from),
                r.kind.name().into(),
                format!("{:?}", r.class(&s.bin)).to_lowercase(),
                fs.map_or("-".into(), hex),
            ]);
            js.push(json!({"target": t, "from": r.from, "kind": r.kind, "function": fs, "function_exact": ex}));
        }
    }
    let shown = limit_slice(&rows, ctx.limit);
    let funcs: std::collections::BTreeSet<u64> =
        js.iter().filter_map(|j| j["function"].as_u64()).collect();
    let text = format!(
        "{}{}\n{} reference(s) from {} function(s): {}",
        table(&["target", "from", "kind", "class", "function"], shown),
        truncated(shown.len(), rows.len()),
        rows.len(),
        funcs.len(),
        funcs
            .iter()
            .take(10)
            .map(|f| hex(*f))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(Out::new(
        text,
        json!({ "targets": targets.iter().map(|t| t.0).collect::<Vec<_>>(), "references": limit_slice(&js, ctx.limit), "total": js.len(), "functions": funcs }),
    ))
}

fn rtti(ctx: &Ctx, path: &std::path::Path, name: Option<&str>, priority: bool) -> Result<Out> {
    let mut s = ctx.session(path)?;
    let r = s.rtti()?;
    if priority {
        let rep = r.priority_report(&PRIORITY_CLASSES);
        let rows: Vec<Vec<String>> = rep
            .iter()
            .map(|e| {
                vec![
                    e.class.clone(),
                    if e.found { "found" } else { "NOT FOUND" }.into(),
                    e.typeinfo
                        .iter()
                        .map(|a| hex(*a))
                        .collect::<Vec<_>>()
                        .join(","),
                    e.vtables.len().to_string(),
                    e.virtual_slots.to_string(),
                ]
            })
            .collect();
        return Ok(Out::new(
            table(
                &["class", "rtti", "typeinfo", "vtables", "virtual slots"],
                &rows,
            ),
            json!({ "priority": rep, "stats": r.stats }),
        ));
    }
    if let Some(n) = name {
        let ts: Vec<_> = r.types_named(n).collect();
        if ts.is_empty() {
            return Ok(Out::new(
                format!("no RTTI type named {n:?}"),
                json!({ "types": [] }),
            ));
        }
        let mut text = String::new();
        for t in &ts {
            text.push_str(&format!(
                "{} typeinfo {}  {:?}  hierarchy {}\n",
                t.name,
                hex(t.typeinfo),
                t.metatype,
                if t.hierarchy_proven {
                    "proven"
                } else {
                    "NOT proven"
                }
            ));
            for b in &t.bases {
                let bn = r.type_at(b.typeinfo).map_or_else(
                    || b.external.clone().unwrap_or_else(|| "(unknown)".into()),
                    |x| x.name.clone(),
                );
                text.push_str(&format!(
                    "    base {bn} at offset {}{}{}\n",
                    b.offset,
                    if b.is_virtual { " virtual" } else { "" },
                    if b.is_public { "" } else { " non-public" }
                ));
            }
            for v in r.vtables_of(t) {
                text.push_str(&format!(
                    "    vtable {} ({:?}) address point {} offset_to_top {} slots {}\n",
                    hex(v.start),
                    v.role,
                    hex(v.address_point),
                    v.offset_to_top,
                    v.slots.len()
                ));
            }
        }
        return Ok(Out::new(
            text.trim_end().to_string(),
            json!({ "types": ts }),
        ));
    }
    let shown = limit_slice(&r.types, ctx.limit);
    let rows: Vec<Vec<String>> = shown
        .iter()
        .map(|t| {
            vec![
                hex(t.typeinfo),
                format!("{:?}", t.metatype),
                t.bases.len().to_string(),
                t.vtables.len().to_string(),
                t.name.chars().take(80).collect(),
            ]
        })
        .collect();
    let st = &r.stats;
    let text = format!(
        "{}{}\n{} types ({} class, {} single-inheritance, {} multiple-inheritance), {} unclassified candidates, {} vtables{}",
        table(&["typeinfo", "metatype", "bases", "vtables", "name"], &rows),
        truncated(shown.len(), r.types.len()),
        r.types.len(),
        st.classes,
        st.single_inheritance,
        st.multiple_inheritance,
        st.unclassified,
        st.vtables,
        if r.warnings.is_empty() {
            String::new()
        } else {
            format!("\nwarnings:\n  - {}", r.warnings.join("\n  - "))
        }
    );
    Ok(Out::new(
        text,
        json!({ "types": shown, "total": r.types.len(), "stats": st, "metatypes": r.metatypes, "warnings": r.warnings }),
    ))
}

fn vtables(ctx: &Ctx, path: &std::path::Path, name: Option<&str>, slots: bool) -> Result<Out> {
    let mut s = ctx.session(path)?;
    let thunks = s.core()?.functions.thunks.len();
    let r = s.rtti()?;
    let sel: Vec<_> = r
        .vtables
        .iter()
        .filter(|v| name.is_none_or(|n| v.type_name == n))
        .collect();
    let shown = limit_slice(&sel, ctx.limit);
    let mut text = String::new();
    for v in shown {
        text.push_str(&format!(
            "{} {}  {}  offset_to_top {}  {} slot(s){}\n",
            hex(v.start),
            if v.role == VtableRole::Primary {
                "primary  "
            } else {
                "secondary"
            },
            v.type_name,
            v.offset_to_top,
            v.slots.len(),
            if v.installers.is_empty() {
                String::new()
            } else {
                format!("  installed by {} function(s)", v.installers.len())
            }
        ));
        if slots {
            for sl in &v.slots {
                let t = match &sl.target {
                    rustone_rtti::SlotTarget::Function(f) => format!(
                        "{}{}",
                        hex(*f),
                        sl.thunk.as_ref().map_or(String::new(), |t| format!(
                            "  thunk {:?} -> {}",
                            t.kind,
                            t.target.map_or("dynamic".into(), hex)
                        ))
                    ),
                    rustone_rtti::SlotTarget::PureVirtual => "__cxa_pure_virtual".into(),
                    rustone_rtti::SlotTarget::External(n) => format!("extern {n}"),
                };
                text.push_str(&format!("    [{}] {t}\n", sl.index));
            }
        }
    }
    text.push_str(&format!(
        "{} vtable(s) match{}{} ({} thunks in the function table)",
        sel.len(),
        if shown.len() < sel.len() {
            ", first "
        } else {
            ""
        },
        if shown.len() < sel.len() {
            shown.len().to_string()
        } else {
            String::new()
        },
        thunks
    ));
    Ok(Out::new(
        text,
        json!({ "vtables": shown, "total": sel.len() }),
    ))
}
