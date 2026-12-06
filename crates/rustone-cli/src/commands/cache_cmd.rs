use rustone_core::Result;
use serde_json::json;

use super::Ctx;
use crate::cache::Cache;
use crate::cli::CacheCmd;
use crate::render::{Out, human_bytes, table};

pub fn run(ctx: &Ctx, c: &CacheCmd) -> Result<Out> {
    // `cache` works even with --no-cache: it manages the directory, it does not use it.
    let cache = ctx
        .cache
        .clone()
        .unwrap_or_else(|| Cache::new(&ctx.cache_root, super::DEFAULT_CODEC));
    match c {
        CacheCmd::Stats => {
            let st = cache.stats()?;
            let rows: Vec<Vec<String>> = st
                .executables
                .iter()
                .map(|e| {
                    vec![
                        e.sha256[..12].to_string(),
                        e.files.to_string(),
                        human_bytes(e.bytes),
                        e.sets.join(", "),
                    ]
                })
                .collect();
            let text = format!(
                "{}\n{}\n{} executable(s), {} file(s), {}",
                cache.root().display(),
                if rows.is_empty() {
                    "(empty)".to_string()
                } else {
                    table(&["executable", "files", "size", "analysis sets"], &rows)
                },
                st.executables.len(),
                st.total_files,
                human_bytes(st.total_bytes)
            );
            let text = if st.stale_temp_files > 0 {
                format!(
                    "{text}\n{} temporary file(s) left by an interrupted write (never read; `cache clear` removes them)",
                    st.stale_temp_files
                )
            } else {
                text
            };
            Ok(Out::new(text, json!(st)))
        }
        CacheCmd::Clear { executable } => {
            let freed = cache.clear(executable.as_deref())?;
            Ok(Out::new(
                format!(
                    "removed {} from {}",
                    human_bytes(freed),
                    cache.root().display()
                ),
                json!({ "freed_bytes": freed, "root": cache.root().display().to_string() }),
            ))
        }
    }
}
