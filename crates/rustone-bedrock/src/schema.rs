use std::sync::OnceLock;

use boon::{Compiler, SchemaIndex, Schemas};
use rustone_core::{Error, Result};
use serde_json::Value;

const EVENT: &str = include_str!("../../../schemas/event.schema.json");
const BUILD: &str = include_str!("../../../schemas/build.schema.json");

struct Compiled {
    schemas: Schemas,
    event: SchemaIndex,
    build: SchemaIndex,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let mut schemas = Schemas::new();
        let mut c = Compiler::new();
        c.enable_format_assertions();
        let mut add = |url: &str, text: &str| {
            let v: Value = serde_json::from_str(text).expect("vendored schema is valid JSON");
            c.add_resource(url, v)
                .expect("vendored schema is a valid resource");
            c.compile(url, &mut schemas)
                .expect("vendored schema compiles")
        };
        let event = add(
            "https://github.com/RustoneMC/bedrock-data/schemas/event.schema.json",
            EVENT,
        );
        let build = add(
            "https://github.com/RustoneMC/bedrock-data/schemas/build.schema.json",
            BUILD,
        );
        Compiled {
            schemas,
            event,
            build,
        }
    })
}

fn check(idx: impl Fn(&Compiled) -> SchemaIndex, what: &str, v: &Value) -> Result<()> {
    let c = compiled();
    c.schemas
        .validate(v, idx(c))
        .map_err(|e| Error::Schema(format!("{what} violates its schema: {e}")))
}

pub fn validate_event(v: &Value) -> Result<()> {
    check(|c| c.event, "event", v)
}

pub fn validate_build(v: &Value) -> Result<()> {
    check(|c| c.build, "build manifest", v)
}
