use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "rustone",
    version,
    about = "Binary intelligence for Minecraft Bedrock Dedicated Server",
    long_about = "Rustone 0.0.1 \"Foundation\": static analysis of ELF64 executables — functions, cross-references, RTTI, vtables and symbol recovery with evidence. Nothing here runs, patches or hooks a server."
)]
pub struct Cli {
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    pub json: bool,
    /// Analysis database directory (default: $RUSTONE_CACHE_DIR, $XDG_CACHE_HOME/rustone or ~/.cache/rustone).
    #[arg(long, global = true, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Do not read or write the analysis database.
    #[arg(long, global = true)]
    pub no_cache: bool,
    /// Maximum rows to print (0 = no limit).
    #[arg(long, global = true, default_value_t = 50, value_name = "N")]
    pub limit: usize,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inspect an executable.
    #[command(subcommand)]
    Binary(BinaryCmd),
    /// Resolve and inspect symbols.
    #[command(subcommand)]
    Symbols(SymbolsCmd),
    /// Full analysis of one executable, optionally cross-checked with a Bedrock Data registry.
    Analyze(AnalyzeArgs),
    /// Work with Bedrock Data events.
    #[command(subcommand)]
    Events(EventsCmd),
    /// The analysis database.
    #[command(subcommand)]
    Cache(CacheCmd),
}

#[derive(Debug, Args)]
pub struct BinaryArg {
    /// Path to the executable.
    pub binary: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum FuncClass {
    All,
    Confirmed,
    Candidate,
    Thunk,
    Unknown,
}

#[derive(Debug, Subcommand)]
pub enum BinaryCmd {
    /// Identity, header and counts.
    Info(BinaryArg),
    /// Section table.
    Sections(BinaryArg),
    /// Recovered functions.
    Functions {
        #[command(flatten)]
        bin: BinaryArg,
        #[arg(long, value_enum, default_value = "all")]
        class: FuncClass,
        /// Only the function containing this address.
        #[arg(long, value_name = "ADDR")]
        containing: Option<String>,
        /// Only functions at least this long (bytes; unknown length counts as 0).
        #[arg(long, default_value_t = 0)]
        min_size: u32,
    },
    /// Printable strings.
    Strings {
        #[command(flatten)]
        bin: BinaryArg,
        #[arg(long, default_value_t = 6)]
        min_len: usize,
        /// Only strings containing this text.
        #[arg(long)]
        contains: Option<String>,
    },
    /// Disassemble from an address.
    Disasm {
        #[command(flatten)]
        bin: BinaryArg,
        #[arg(long, value_name = "ADDR")]
        address: String,
        /// Instructions to decode.
        #[arg(long, default_value_t = 20)]
        count: usize,
        /// Decode the whole function containing the address.
        #[arg(long)]
        function: bool,
    },
    /// Cross-references to a string or an address.
    Xrefs {
        #[command(flatten)]
        bin: BinaryArg,
        /// Exact string to look for.
        #[arg(long, conflicts_with = "address")]
        string: Option<String>,
        #[arg(long, value_name = "ADDR")]
        address: Option<String>,
    },
    /// RTTI types.
    Rtti {
        #[command(flatten)]
        bin: BinaryArg,
        /// Exact demangled type name.
        #[arg(long)]
        name: Option<String>,
        /// Report the priority classes.
        #[arg(long)]
        priority: bool,
    },
    /// Vtables.
    Vtables {
        #[command(flatten)]
        bin: BinaryArg,
        /// Type name.
        #[arg(long)]
        name: Option<String>,
        /// Show every slot.
        #[arg(long)]
        slots: bool,
    },
}

#[derive(Debug, Args)]
pub struct KnowledgeArgs {
    /// Additional knowledge file(s), merged with the built-in knowledge.
    #[arg(long, value_name = "FILE")]
    pub knowledge: Vec<PathBuf>,
    /// Use only the files given with --knowledge.
    #[arg(long)]
    pub no_builtin_knowledge: bool,
}

#[derive(Debug, Subcommand)]
pub enum SymbolsCmd {
    /// Resolve every symbol (ignores a cached symbol report).
    Scan {
        #[command(flatten)]
        bin: BinaryArg,
        #[command(flatten)]
        k: KnowledgeArgs,
    },
    /// Show symbol results (from the database when available).
    List {
        #[command(flatten)]
        bin: BinaryArg,
        #[command(flatten)]
        k: KnowledgeArgs,
        /// Only this status.
        #[arg(long)]
        status: Option<String>,
    },
    /// How one symbol was (or was not) resolved.
    Explain {
        #[command(flatten)]
        bin: BinaryArg,
        #[command(flatten)]
        k: KnowledgeArgs,
        #[arg(long, value_name = "ID")]
        symbol: String,
    },
    /// Per-symbol account of identity, evidence, strategies run and failed, and recomputed checks;
    /// exit status 2 when a check fails.
    Audit {
        #[command(flatten)]
        bin: BinaryArg,
        #[command(flatten)]
        k: KnowledgeArgs,
    },
    /// Independently re-check the results; exit status 2 when a check fails.
    Verify {
        #[command(flatten)]
        bin: BinaryArg,
        #[command(flatten)]
        k: KnowledgeArgs,
        /// Compare with manual reference data (TOML).
        #[arg(long, value_name = "FILE")]
        reference: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    #[command(flatten)]
    pub bin: BinaryArg,
    /// Bedrock Data registry directory (read only).
    #[arg(long, value_name = "PATH")]
    pub registry: Option<PathBuf>,
    #[command(flatten)]
    pub k: KnowledgeArgs,
    /// Manual reference data to compare with (default: the shipped one, if it is for this executable).
    #[arg(long, value_name = "FILE")]
    pub reference: Option<PathBuf>,
    /// Also write the full JSON report here.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum EventsCmd {
    /// Validate events (file, JSON lines, or a registry events directory) and show the plan each implies.
    Consume {
        path: PathBuf,
        /// Registry to check the builds against.
        #[arg(long, value_name = "PATH")]
        registry: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum CacheCmd {
    /// Size and contents.
    Stats,
    /// Remove cached data.
    Clear {
        /// Only this executable (SHA-256).
        #[arg(long, value_name = "SHA256")]
        executable: Option<String>,
    },
}
