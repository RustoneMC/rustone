Sample registry data for the Bedrock Data integration tests.

`index.json` and `builds/dba89ef4….json` are copies of files published by the Bedrock Data
registry (layout 1) — metadata about a build (hashes, sections, imports…), never the executable.
Tests patch the hashes in memory to make the manifest describe a locally compiled fixture, so no
test depends on the proprietary binary or on the sibling repository being present.

`events/` holds the 8 events that Bedrock Data's own commands produced (release and preview
discovered, and a build recorded for each platform), exported from a scratch copy of its registry
migrated to layout 2. They are metadata only, kept unmodified, and are what the `schemas` CI job
validates against `schemas/event.schema.json`.
