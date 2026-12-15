//! Ingest transport, routing, and bounded request handling for `pandion`.
//!
//! - HTTP/1 server over `pandion-runtime`'s per-core runtimes.
//! - OTLP/HTTP (`/v1/traces`, `/v1/metrics`, `/v1/logs`) and Datadog HTTP
//!   routes; content-type selects the parser.
//! - Bounded request/decoded bodies, bounded decompression, auth hook,
//!   per-request timeout, and overload (`503`) responses.
//! - Transport code never names epoll, IOCP, or io_uring directly.

#![forbid(unsafe_code)]

mod handler;
mod service;

use std::time::Duration;

use pandion_core::CanonicalBatch;

pub use service::serve;

/// Maximum header buffer accepted by the HTTP/1 parser.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Ingest transport configuration (validated by the server composition root).
#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub max_connections: usize,
    pub max_request_body: usize,
    pub max_decompressed_body: usize,
    pub max_header_bytes: usize,
    pub max_batch_records: usize,
    pub max_batch_bytes: usize,
    pub max_attributes_per_record: usize,
    pub request_timeout: Duration,
    pub keep_alive: bool,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_request_body: 32 * 1024 * 1024,
            max_decompressed_body: 128 * 1024 * 1024,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_batch_records: 10_000,
            max_batch_bytes: 4 * 1024 * 1024,
            max_attributes_per_record: 1024,
            request_timeout: Duration::from_secs(30),
            keep_alive: true,
        }
    }
}

/// Authentication hook inputs. The server injects the concrete policy.
pub struct AuthInfo<'a> {
    pub path: &'a str,
    pub headers: &'a http::HeaderMap,
}

impl AuthInfo<'_> {
    /// Read a header as UTF-8 text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Bearer token from `Authorization: Bearer ...`.
    pub fn bearer(&self) -> Option<&str> {
        self.header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
    }
}

/// Authentication decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Allow,
    Deny,
}

/// Injected authentication policy.
pub trait Authenticator {
    fn authenticate(&self, info: &AuthInfo<'_>) -> AuthResult;
}

/// Authenticator that allows every request (tests / development).
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl Authenticator for AllowAll {
    fn authenticate(&self, _info: &AuthInfo<'_>) -> AuthResult {
        AuthResult::Allow
    }
}

/// Sink for parsed canonical batches (implemented by the pipeline).
pub trait IngestSink {
    /// Non-blocking submit; `Err` signals backpressure.
    fn try_submit(&self, batch: CanonicalBatch) -> Result<(), Backpressure>;
}

/// Sink refused the batch due to a full queue/budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backpressure;

/// Sink that drops batches (useful in transport tests).
#[derive(Debug, Clone, Copy, Default)]
pub struct NullSink;

impl IngestSink for NullSink {
    fn try_submit(&self, _batch: CanonicalBatch) -> Result<(), Backpressure> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
