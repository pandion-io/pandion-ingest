//! Ingest transport and routing for `pandion`.
//!
//! Responsibilities (see `docs/DESIGN.md`, `docs/PARSING.md`, `docs/IPC.md`):
//! - HTTP/1 server over per-core runtimes (one `current_thread` runtime per OS
//!   thread, no work stealing).
//! - Authentication hooks, request/body/header limits, bounded streaming
//!   decompression (gzip/zstd), and routing by signal/format.
//! - Hands raw payload bytes to `pandion-parse-*`; does not interpret OTLP/Datadog
//!   field semantics and does not write storage.
//!
//! Transport is accessed only through `pandion-runtime`'s [`Listener`] and
//! [`Connection`] traits: this crate must never name epoll, IOCP, or io_uring.

#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::io;

use pandion_runtime::Listener;

/// Wait for the next connection on any runtime backend (native or simulated).
pub async fn accept<L: Listener>(listener: &mut L) -> io::Result<L::Conn> {
    poll_fn(|cx| listener.poll_accept(cx)).await
}

#[cfg(test)]
mod tests {
    use pandion_runtime::sim::{self, SimConfig};
    use pandion_runtime::{CoreConfig, CoreRuntime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn accept_works_over_sim_backend() {
        let runtime = CoreRuntime::build(CoreConfig::new(0)).expect("runtime");
        runtime.block_on(async {
            let (mut listener, connector) = sim::listener(4);
            let (server, client) = tokio::join!(
                super::accept(&mut listener),
                connector.connect(SimConfig::new(64)),
            );
            let mut server = server.expect("accept");
            let mut client = client.expect("connect");

            client
                .write_all(b"POST /v1/traces")
                .await
                .expect("write request line");
            let mut buffer = [0u8; 9];
            server
                .read_exact(&mut buffer)
                .await
                .expect("read request line");
            assert_eq!(&buffer, b"POST /v1/");
        });
    }
}
