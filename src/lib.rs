//! Ingest transport and routing for `pandion`.
//!
//! Responsibilities (see `docs/DESIGN.md`, `docs/PARSING.md`, `docs/IPC.md`):
//! - HTTP/1 server over a thread-per-core event loop (no work stealing).
//! - Authentication hooks, request/body/header limits, bounded streaming
//!   decompression (gzip/zstd), and routing by signal/format.
//! - Hands raw payload bytes to `pandion-parse-*`; does not interpret OTLP/Datadog
//!   field semantics and does not write storage.
//!
//! Planned dependencies (not yet wired): `pandion-core`, parser crates, `httparse`,
//! `bytes`, `flate2`/`zstd`.
