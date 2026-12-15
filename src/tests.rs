use std::cell::Cell;
use std::rc::Rc;

use flate2::Compression as GzCompression;
use flate2::write::GzEncoder;
use pandion_core::CanonicalBatch;
use pandion_runtime::sim::{self, SimConfig};
use pandion_runtime::{CoreConfig, CoreRuntime, Shutdown};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    AllowAll, AuthInfo, AuthResult, Authenticator, Backpressure, IngestConfig, IngestSink, serve,
};

struct CountSink {
    count: Rc<Cell<usize>>,
    busy: bool,
}

impl IngestSink for CountSink {
    fn try_submit(&self, _batch: CanonicalBatch) -> Result<(), Backpressure> {
        if self.busy {
            Err(Backpressure)
        } else {
            self.count.set(self.count.get() + 1);
            Ok(())
        }
    }
}

struct BearerAuth;

impl Authenticator for BearerAuth {
    fn authenticate(&self, info: &AuthInfo<'_>) -> AuthResult {
        if info.bearer() == Some("good") {
            AuthResult::Allow
        } else {
            AuthResult::Deny
        }
    }
}

fn build_request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (key, value) in headers {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn send<A, S>(config: IngestConfig, auth: Rc<A>, sink: Rc<S>, raw: Vec<u8>) -> String
where
    A: Authenticator + 'static,
    S: IngestSink + 'static,
{
    let (listener, connector) = sim::listener(8);
    let (trigger, shutdown) = Shutdown::channel();
    let server = tokio::task::spawn_local(serve(listener, shutdown, config, auth, sink));
    let mut client = connector
        .connect(SimConfig::new(256))
        .await
        .expect("connect");
    let _ = client.write_all(&raw).await;
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .await
        .expect("read response");
    trigger.cancel();
    server
        .await
        .expect("server task")
        .expect("server returns Ok on shutdown");
    String::from_utf8_lossy(&response).into_owned()
}

fn status(response: &str) -> u16 {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn runtime() -> CoreRuntime {
    CoreRuntime::build(CoreConfig::new(0)).expect("runtime")
}

const TRACE_JSON: &[u8] = br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"GET /","startTimeUnixNano":"1","endTimeUnixNano":"2"}]}]}]}"#;

#[test]
fn otlp_json_trace_is_parsed_and_submitted() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let response = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "application/json")],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&response), 200, "{response}");
        assert_eq!(count.get(), 1);
    });
}

#[test]
fn otlp_protobuf_empty_request_is_accepted() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let response = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/logs",
                &[("Content-Type", "application/x-protobuf")],
                &[],
            ),
        )
        .await;
        assert_eq!(status(&response), 200, "{response}");
    });
}

#[test]
fn auth_hook_is_enforced() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let denied = send(
            IngestConfig::default(),
            Rc::new(BearerAuth),
            Rc::clone(&sink),
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "application/json")],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&denied), 401, "{denied}");

        let allowed = send(
            IngestConfig::default(),
            Rc::new(BearerAuth),
            sink,
            build_request(
                "POST",
                "/v1/traces",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer good"),
                ],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&allowed), 200, "{allowed}");
        assert_eq!(count.get(), 1);
    });
}

#[test]
fn routes_methods_and_content_types_are_validated() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let not_found = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            Rc::clone(&sink),
            build_request("POST", "/nope", &[], &[]),
        )
        .await;
        assert_eq!(status(&not_found), 404);

        let wrong_method = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            Rc::clone(&sink),
            build_request("GET", "/v1/traces", &[], &[]),
        )
        .await;
        assert_eq!(status(&wrong_method), 405);

        let bad_type = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            Rc::clone(&sink),
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "text/plain")],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&bad_type), 415);

        let bad_body = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "application/json")],
                b"not json",
            ),
        )
        .await;
        assert_eq!(status(&bad_body), 400);
        assert_eq!(count.get(), 0);
    });
}

#[test]
fn body_and_decompressed_limits_return_413() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let tiny_body = IngestConfig {
            max_request_body: 8,
            ..IngestConfig::default()
        };
        let response = send(
            tiny_body,
            Rc::new(AllowAll),
            Rc::clone(&sink),
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "application/json")],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&response), 413, "{response}");

        let mut encoder = GzEncoder::new(Vec::new(), GzCompression::default());
        use std::io::Write as _;
        encoder.write_all(&[b'x'; 500]).expect("gzip write");
        let compressed = encoder.finish().expect("gzip finish");
        let tiny_decoded = IngestConfig {
            max_decompressed_body: 64,
            ..IngestConfig::default()
        };
        let response = send(
            tiny_decoded,
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/logs",
                &[
                    ("Content-Type", "application/json"),
                    ("Content-Encoding", "gzip"),
                ],
                &compressed,
            ),
        )
        .await;
        assert_eq!(status(&response), 413, "{response}");
    });
}

#[test]
fn gzip_otlp_body_is_decompressed() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let mut encoder = GzEncoder::new(Vec::new(), GzCompression::default());
        use std::io::Write as _;
        encoder.write_all(TRACE_JSON).expect("gzip write");
        let compressed = encoder.finish().expect("gzip finish");
        let response = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/traces",
                &[
                    ("Content-Type", "application/json"),
                    ("Content-Encoding", "gzip"),
                ],
                &compressed,
            ),
        )
        .await;
        assert_eq!(status(&response), 200, "{response}");
        assert_eq!(count.get(), 1);
    });
}

#[test]
fn datadog_routes_parse_and_return_202() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: false,
        });
        let logs = br#"[{"message":"hello","status":"info","service":"api"}]"#;
        let response = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/api/v2/logs",
                &[("Content-Type", "application/json")],
                logs,
            ),
        )
        .await;
        assert_eq!(status(&response), 202, "{response}");
        assert_eq!(count.get(), 1);
    });
}

#[test]
fn sink_backpressure_maps_to_503() {
    let rt = runtime();
    rt.block_on(async {
        let count = Rc::new(Cell::new(0));
        let sink = Rc::new(CountSink {
            count: Rc::clone(&count),
            busy: true,
        });
        let response = send(
            IngestConfig::default(),
            Rc::new(AllowAll),
            sink,
            build_request(
                "POST",
                "/v1/traces",
                &[("Content-Type", "application/json")],
                TRACE_JSON,
            ),
        )
        .await;
        assert_eq!(status(&response), 503, "{response}");
        assert_eq!(count.get(), 0);
    });
}
