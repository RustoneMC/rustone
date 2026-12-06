//! Test support (feature `testing`): compile the C/C++ sources in `fixtures/src` with GCC.
//!
//! Fixtures are built on demand into `target/rustone-fixtures/<digest>/` and reused. When the
//! toolchain is missing, [`build`] returns `None` and the calling test skips itself — but CI sets
//! `RUSTONE_REQUIRE_FIXTURES=1`, which turns a missing toolchain into a failure instead.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

/// One compiler invocation.
#[derive(Debug, Clone)]
pub struct Variant {
    /// Source file name under `fixtures/src`.
    pub source: &'static str,
    /// Extra compiler flags, e.g. `["-O2", "-fno-pie", "-no-pie"]`.
    pub flags: Vec<&'static str>,
    /// `-static-libstdc++ -static-libgcc` (self-contained RTTI like the BDS) instead of dynamic.
    pub static_runtime: bool,
    pub compiler: Compiler,
}

/// Which C/C++ compiler builds a fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compiler {
    Gcc,
    Clang,
}

impl Compiler {
    fn driver(self, cxx: bool) -> &'static str {
        match (self, cxx) {
            (Self::Gcc, false) => "gcc",
            (Self::Gcc, true) => "g++",
            (Self::Clang, false) => "clang",
            (Self::Clang, true) => "clang++",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Gcc => "gcc",
            Self::Clang => "clang",
        }
    }
}

impl Variant {
    pub fn new(source: &'static str, flags: &[&'static str]) -> Self {
        Variant {
            source,
            flags: flags.to_vec(),
            static_runtime: false,
            compiler: Compiler::Gcc,
        }
    }
    /// Build with clang instead of gcc. Skipped where clang is missing, unless
    /// `RUSTONE_REQUIRE_CLANG` is set (CI sets it).
    pub fn clang(mut self) -> Self {
        self.compiler = Compiler::Clang;
        self
    }
    pub fn static_runtime(mut self) -> Self {
        self.static_runtime = true;
        self
    }
}

/// An unstripped build (ground truth in `.symtab`) and a stripped copy of it.
#[derive(Debug, Clone)]
pub struct Built {
    pub unstripped: PathBuf,
    pub stripped: PathBuf,
}

/// Serialises builds inside one test process; names below are unique across processes too.
static BUILD_LOCK: Mutex<()> = Mutex::new(());
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn out_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/rustone-fixtures")
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Build (or reuse) a fixture. `None` = toolchain unavailable and not required.
pub fn build(v: &Variant) -> Option<Built> {
    let cxx = v.source.ends_with(".cpp");
    let cc = v.compiler.driver(cxx);
    if !have(cc) || !have("strip") {
        let required = if v.compiler == Compiler::Clang {
            "RUSTONE_REQUIRE_CLANG"
        } else {
            "RUSTONE_REQUIRE_FIXTURES"
        };
        assert!(
            std::env::var_os(required).is_none(),
            "{required} is set but {cc}/strip is not available"
        );
        return None;
    }
    let src = fixtures_root().join("src").join(v.source);
    let text =
        std::fs::read(&src).unwrap_or_else(|e| panic!("fixture source {}: {e}", src.display()));
    let mut h = Sha256::new();
    h.update(&text);
    h.update(format!("{:?}|{}|{cc}", v.flags, v.static_runtime));
    if let Ok(o) = Command::new(cc).arg("--version").output() {
        h.update(&o.stdout);
    }
    let digest = hex::encode(&h.finalize()[..8]);
    let stem = v.source.rsplit_once('.').map_or(v.source, |(a, _)| a);
    let dir = out_root().join(format!("{stem}-{digest}"));
    let (full, stripped) = (dir.join("unstripped"), dir.join("stripped"));
    if full.exists() && stripped.exists() {
        return Some(Built {
            unstripped: full,
            stripped,
        });
    }
    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if full.exists() && stripped.exists() {
        return Some(Built {
            unstripped: full,
            stripped,
        });
    }
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    let uniq = format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let tmp = dir.join(format!("tmp-{uniq}"));
    let mut cmd = Command::new(cc);
    cmd.arg(&src).arg("-o").arg(&tmp).args(&v.flags);
    if cxx {
        cmd.arg("-std=c++17");
    }
    if v.static_runtime {
        cmd.args(["-static-libstdc++", "-static-libgcc"]);
    }
    let out = cmd.output().expect("run compiler");
    assert!(
        out.status.success(),
        "compiling {} failed:\n{}",
        v.source,
        String::from_utf8_lossy(&out.stderr)
    );
    let tmp2 = dir.join(format!("tmp2-{uniq}"));
    let st = Command::new("strip")
        .arg("-s")
        .arg("-o")
        .arg(&tmp2)
        .arg(&tmp)
        .status()
        .expect("run strip");
    assert!(st.success(), "strip failed");
    // Atomic publish; a concurrent builder producing identical bytes is harmless.
    std::fs::rename(&tmp, &full).expect("publish unstripped");
    std::fs::rename(&tmp2, &stripped).expect("publish stripped");
    Some(Built {
        unstripped: full,
        stripped,
    })
}

/// A copy of the stripped binary without any unwind metadata (`.eh_frame`, `.eh_frame_hdr`):
/// what function recovery faces when the compiler was told not to emit it, or when it was removed.
/// `None` when `objcopy` is not available (an error under `RUSTONE_REQUIRE_FIXTURES`).
pub fn without_unwind(b: &Built) -> Option<PathBuf> {
    if !have("objcopy") {
        assert!(
            std::env::var_os("RUSTONE_REQUIRE_FIXTURES").is_none(),
            "RUSTONE_REQUIRE_FIXTURES is set but objcopy is not available"
        );
        return None;
    }
    let out = b.stripped.with_file_name("stripped-no-unwind");
    if out.exists() {
        return Some(out);
    }
    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = b.stripped.with_file_name(format!(
        "tmp-nounwind-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let st = Command::new("objcopy")
        .args(["-R", ".eh_frame", "-R", ".eh_frame_hdr"])
        .arg(&b.stripped)
        .arg(&tmp)
        .status()
        .expect("run objcopy");
    assert!(st.success(), "objcopy failed");
    std::fs::rename(&tmp, &out).expect("publish");
    Some(out)
}

/// Build every variant, skipping the ones that cannot be built.
pub fn build_all(vs: &[Variant]) -> Vec<(Variant, Built)> {
    vs.iter()
        .filter_map(|v| build(v).map(|b| (v.clone(), b)))
        .collect()
}
