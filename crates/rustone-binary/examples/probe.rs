use rustone_core::Va;
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let t = std::time::Instant::now();
    let b = rustone_binary::Binary::open(&p).unwrap();
    println!("open {:?}", t.elapsed());
    println!(
        "{} {:?} pie={} entry={:#x} base={:#x} end={:#x}",
        b.id.sha256,
        b.id.build_id,
        b.header.pie,
        b.header.entry,
        b.header.image_base,
        b.header.image_end
    );
    println!(
        "sections={} segs={} relocs={} imports={} exports={} needed={:?} warnings={:?}",
        b.sections.len(),
        b.segments.len(),
        b.relocations().len(),
        b.imports.len(),
        b.exports.len(),
        b.needed,
        b.warnings
    );
    println!("{:?}", b.pointer_at(Va(0xf6a6360)));
    println!("interp {:?}", b.header.interpreter);
}
