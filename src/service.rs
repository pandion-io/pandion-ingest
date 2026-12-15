//! Per-core HTTP/1 serving over a `pandion-runtime` listener.

use std::io;
use std::rc::Rc;

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pandion_runtime::{Listener, Shutdown, serve_listener};

use crate::handler;
use crate::{Authenticator, IngestConfig, IngestSink};

/// Serve ingest HTTP/1 traffic on `listener` until `shutdown` is requested.
///
/// Connections are bounded by `config.max_connections` through
/// `pandion_runtime::serve_listener`; each request body and decompressed size
/// is bounded by the config limits.
pub async fn serve<L, A, S>(
    listener: L,
    shutdown: Shutdown,
    config: IngestConfig,
    authenticator: Rc<A>,
    sink: Rc<S>,
) -> io::Result<()>
where
    L: Listener,
    A: Authenticator + 'static,
    S: IngestSink + 'static,
{
    let max_connections = config.max_connections;
    let config = Rc::new(config);
    serve_listener(listener, max_connections, shutdown, move |conn| {
        let config = Rc::clone(&config);
        let authenticator = Rc::clone(&authenticator);
        let sink = Rc::clone(&sink);
        async move {
            let io = TokioIo::new(conn);
            let keep_alive = config.keep_alive;
            let max_buf_size = config.max_header_bytes.max(8192);
            let service_config = Rc::clone(&config);
            let service = service_fn(move |request| {
                let config = Rc::clone(&service_config);
                let authenticator = Rc::clone(&authenticator);
                let sink = Rc::clone(&sink);
                async move {
                    let timeout = config.request_timeout;
                    let response = tokio::time::timeout(
                        timeout,
                        handler::handle(
                            request,
                            config.as_ref(),
                            authenticator.as_ref(),
                            sink.as_ref(),
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| handler::timeout_response());
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.keep_alive(keep_alive).max_buf_size(max_buf_size);
            let _ = builder.serve_connection(io, service).await;
        }
    })
    .await
}
