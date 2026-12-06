//! One module per command group. Every command returns an [`Out`](crate::render::Out).

mod analyze;
mod binary;
mod cache_cmd;
mod events;
mod symbols;

use std::path::{Path, PathBuf};

use rustone_core::{Error, Result};
use rustone_symbols::SymbolDef;

use crate::cache::{Cache, Codec, default_dir};
use crate::cli::{Cli, Command, KnowledgeArgs};
use crate::pipeline::{AnalysisConfig, Session};
use crate::render::Out;

/// Settings shared by all commands.
pub struct Ctx {
    pub limit: usize,
    pub cache: Option<Cache>,
    pub cache_root: PathBuf,
}

impl Ctx {
    pub fn from_cli(cli: &Cli) -> Self {
        let root = cli.cache_dir.clone().unwrap_or_else(default_dir);
        Ctx {
            limit: cli.limit,
            cache: (!cli.no_cache).then(|| Cache::new(&root, DEFAULT_CODEC)),
            cache_root: root,
        }
    }
    pub fn session(&self, path: &Path) -> Result<Session> {
        Session::open(path, AnalysisConfig::default(), self.cache.clone())
    }
}

/// Storage format of the analysis database, chosen by `examples/format_bench` (see docs/benchmarks.md).
pub const DEFAULT_CODEC: Codec = Codec::Postcard;

pub fn run(cli: &Cli) -> Result<Out> {
    let ctx = Ctx::from_cli(cli);
    match &cli.command {
        Command::Binary(c) => binary::run(&ctx, c),
        Command::Symbols(c) => symbols::run(&ctx, c),
        Command::Analyze(a) => analyze::run(&ctx, a),
        Command::Events(c) => events::run(&ctx, c),
        Command::Cache(c) => cache_cmd::run(&ctx, c),
    }
}

/// `0x1000`, `1000h`-less: hexadecimal with `0x`, or decimal.
pub fn parse_addr(s: &str) -> Result<u64> {
    let t = s.trim();
    let r = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse::<u64>(),
    };
    r.map_err(|_| Error::Invalid(format!("not an address: {s:?} (use 0x… for hexadecimal)")))
}

pub fn load_knowledge(k: &KnowledgeArgs) -> Result<Vec<SymbolDef>> {
    let mut files = Vec::new();
    if !k.no_builtin_knowledge {
        for (name, text) in rustone_symbols::BUILTIN_KNOWLEDGE {
            files.push(
                rustone_symbols::load_str(name, text).map_err(|e| Error::Invalid(e.to_string()))?,
            );
        }
    }
    for p in &k.knowledge {
        files.push(rustone_symbols::parse_file(p).map_err(|e| Error::Invalid(e.to_string()))?);
    }
    if files.is_empty() {
        return Err(Error::Invalid(
            "no knowledge: --no-builtin-knowledge needs at least one --knowledge file".into(),
        ));
    }
    rustone_symbols::merge(files).map_err(|e| Error::Invalid(e.to_string()))
}

/// The reference data shipped with the tool.
pub const SHIPPED_REFERENCE: &str =
    include_str!("../../../../knowledge/reference/ida-bds-1.26.66.1-linux.toml");
