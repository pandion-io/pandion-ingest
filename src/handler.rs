//! HTTP request handling: routing, auth hook, bounded body/decompression, parse, submit.

use std::io::Read as _;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use pandion_core::{CanonicalBatch, ErrorKind, PandionError, Signal};
use pandion_parse_datadog::{Compression, DatadogFormat, DatadogLimits};
use pandion_parse_otlp::{ParseLimits, WireFormat};

use crate::{AuthInfo, AuthResult, Authenticator, IngestConfig, IngestSink};

pub(crate) type Body = Full<Bytes>;
pub(crate) type HttpResponse = Response<Body>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Identity,
    Gzip,
    Deflate,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Otlp(Signal),
    DatadogTraces,
    DatadogMetrics,
    DatadogLogs,
}

enum DecodeError {
    UnsupportedEncoding,
    BadEncoding,
    TooLarge,
}

pub(crate) fn response(status: StatusCode, content_type: &str, body: &[u8]) -> HttpResponse {
    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

pub(crate) fn timeout_response() -> HttpResponse {
    response(
        StatusCode::REQUEST_TIMEOUT,
        "application/json",
        b"{\"error\":\"timeout\"}",
    )
}

fn error_response(error: &PandionError) -> HttpResponse {
    let status = match error.kind() {
        ErrorKind::Limit => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorKind::Parse => StatusCode::BAD_REQUEST,
        ErrorKind::Auth => StatusCode::UNAUTHORIZED,
        ErrorKind::Route => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let body = format!("{{\"error\":\"{}\"}}", error.code());
    response(status, "application/json", body.as_bytes())
}

fn route_for(path: &str) -> Option<Route> {
    match path {
        "/v1/traces" => Some(Route::Otlp(Signal::Traces)),
        "/v1/metrics" => Some(Route::Otlp(Signal::Metrics)),
        "/v1/logs" => Some(Route::Otlp(Signal::Logs)),
        "/v0.4/traces" | "/v0.3/traces" => Some(Route::DatadogTraces),
        "/api/v2/series" | "/api/v1/series" => Some(Route::DatadogMetrics),
        "/api/v2/logs" | "/v1/input" => Some(Route::DatadogLogs),
        _ => None,
    }
}

fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

fn parse_encoding(headers: &HeaderMap) -> Result<Encoding, DecodeError> {
    let Some(value) = headers.get(header::CONTENT_ENCODING) else {
        return Ok(Encoding::Identity);
    };
    let value = value
        .to_str()
        .map_err(|_| DecodeError::UnsupportedEncoding)?
        .trim()
        .to_ascii_lowercase();
    match value.as_str() {
        "" | "identity" => Ok(Encoding::Identity),
        "gzip" | "x-gzip" => Ok(Encoding::Gzip),
        "deflate" => Ok(Encoding::Deflate),
        "zstd" => Ok(Encoding::Zstd),
        _ => Err(DecodeError::UnsupportedEncoding),
    }
}

fn read_bounded(reader: impl std::io::Read, max: usize) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let mut limited = reader.take(max as u64 + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|_| DecodeError::BadEncoding)?;
    if out.len() > max {
        return Err(DecodeError::TooLarge);
    }
    Ok(out)
}

fn decompress(bytes: Vec<u8>, encoding: Encoding, max: usize) -> Result<Vec<u8>, DecodeError> {
    match encoding {
        Encoding::Identity => Ok(bytes),
        Encoding::Gzip => read_bounded(GzDecoder::new(&bytes[..]), max),
        Encoding::Deflate => match read_bounded(ZlibDecoder::new(&bytes[..]), max) {
            Ok(out) => Ok(out),
            Err(DecodeError::TooLarge) => Err(DecodeError::TooLarge),
            Err(_) => read_bounded(DeflateDecoder::new(&bytes[..]), max),
        },
        Encoding::Zstd => {
            let decoder = zstd::stream::read::Decoder::new(&bytes[..])
                .map_err(|_| DecodeError::BadEncoding)?;
            read_bounded(decoder, max)
        }
    }
}

async fn collect_body(body: Incoming, max: usize) -> Result<Vec<u8>, DecodeError> {
    let mut body = body;
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| DecodeError::BadEncoding)?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            if out.len() + data.len() > max {
                return Err(DecodeError::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

enum Parsed {
    Otlp(Vec<CanonicalBatch>),
    Datadog(Vec<CanonicalBatch>),
}

fn parse_otlp(
    signal: Signal,
    headers: &HeaderMap,
    payload: &[u8],
    config: &IngestConfig,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    let content_type = content_type(headers).to_ascii_lowercase();
    let format = if content_type.starts_with("application/x-protobuf")
        || content_type.starts_with("application/protobuf")
    {
        WireFormat::Protobuf
    } else if content_type.starts_with("application/json") || content_type.contains("+json") {
        WireFormat::Json
    } else {
        return Err(PandionError::new(
            ErrorKind::Route,
            "ingest.unsupported_content_type",
        ));
    };
    let limits = ParseLimits {
        max_input_bytes: config.max_decompressed_body,
        max_records_per_batch: config.max_batch_records,
        max_batch_bytes: config.max_batch_bytes,
        max_attributes_per_record: config.max_attributes_per_record,
    };
    pandion_parse_otlp::parse(signal, format, payload, &limits)
}

fn parse_datadog_route(
    route: Route,
    headers: &HeaderMap,
    payload: &[u8],
    config: &IngestConfig,
) -> Result<Vec<CanonicalBatch>, PandionError> {
    let content_type = content_type(headers).to_ascii_lowercase();
    let format = if content_type.starts_with("application/json") || content_type.contains("+json") {
        DatadogFormat::Json
    } else if content_type.starts_with("application/msgpack")
        || content_type.starts_with("application/x-msgpack")
    {
        DatadogFormat::MsgPack
    } else {
        return Err(PandionError::new(
            ErrorKind::Route,
            "ingest.unsupported_content_type",
        ));
    };
    let limits = DatadogLimits {
        max_input_bytes: config.max_decompressed_body,
        max_decompressed_bytes: config.max_decompressed_body,
        max_records_per_batch: config.max_batch_records,
        max_batch_bytes: config.max_batch_bytes,
        max_attributes_per_record: config.max_attributes_per_record,
    };
    match route {
        Route::DatadogTraces => {
            pandion_parse_datadog::parse_traces(payload, format, Compression::None, &limits)
        }
        Route::DatadogMetrics => {
            pandion_parse_datadog::parse_metrics(payload, format, Compression::None, &limits)
        }
        Route::DatadogLogs => {
            pandion_parse_datadog::parse_logs(payload, format, Compression::None, &limits)
        }
        Route::Otlp(_) => Ok(Vec::new()),
    }
}

pub(crate) async fn handle<A: Authenticator, S: IngestSink>(
    request: Request<Incoming>,
    config: &IngestConfig,
    authenticator: &A,
    sink: &S,
) -> HttpResponse {
    if request.method() != http::Method::POST {
        return response(
            StatusCode::METHOD_NOT_ALLOWED,
            "application/json",
            b"{\"error\":\"method_not_allowed\"}",
        );
    }
    let Some(route) = route_for(request.uri().path()) else {
        return response(
            StatusCode::NOT_FOUND,
            "application/json",
            b"{\"error\":\"not_found\"}",
        );
    };
    let auth_info = AuthInfo {
        path: request.uri().path(),
        headers: request.headers(),
    };
    if authenticator.authenticate(&auth_info) == AuthResult::Deny {
        return response(
            StatusCode::UNAUTHORIZED,
            "application/json",
            b"{\"error\":\"unauthorized\"}",
        );
    }
    let encoding = match parse_encoding(request.headers()) {
        Ok(encoding) => encoding,
        Err(_) => {
            return response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "application/json",
                b"{\"error\":\"unsupported_encoding\"}",
            );
        }
    };
    let headers = request.headers().clone();
    let body = match collect_body(request.into_body(), config.max_request_body).await {
        Ok(body) => body,
        Err(DecodeError::TooLarge) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "application/json",
                b"{\"error\":\"request_too_large\"}",
            );
        }
        Err(_) => {
            return response(
                StatusCode::BAD_REQUEST,
                "application/json",
                b"{\"error\":\"bad_body\"}",
            );
        }
    };
    let decoded = match decompress(body, encoding, config.max_decompressed_body) {
        Ok(decoded) => decoded,
        Err(DecodeError::TooLarge) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "application/json",
                b"{\"error\":\"decompressed_too_large\"}",
            );
        }
        Err(DecodeError::UnsupportedEncoding) => {
            return response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "application/json",
                b"{\"error\":\"unsupported_encoding\"}",
            );
        }
        Err(DecodeError::BadEncoding) => {
            return response(
                StatusCode::BAD_REQUEST,
                "application/json",
                b"{\"error\":\"bad_encoding\"}",
            );
        }
    };
    let parsed = match route {
        Route::Otlp(signal) => match parse_otlp(signal, &headers, &decoded, config) {
            Ok(batches) => Parsed::Otlp(batches),
            Err(error) => {
                if error.kind() == ErrorKind::Route {
                    return response(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "application/json",
                        b"{\"error\":\"unsupported_content_type\"}",
                    );
                }
                return error_response(&error);
            }
        },
        datadog => match parse_datadog_route(datadog, &headers, &decoded, config) {
            Ok(batches) => Parsed::Datadog(batches),
            Err(error) => {
                if error.kind() == ErrorKind::Route {
                    return response(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "application/json",
                        b"{\"error\":\"unsupported_content_type\"}",
                    );
                }
                return error_response(&error);
            }
        },
    };
    let (batches, datadog) = match parsed {
        Parsed::Otlp(batches) => (batches, false),
        Parsed::Datadog(batches) => (batches, true),
    };
    for batch in batches {
        if sink.try_submit(batch).is_err() {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                "application/json",
                b"{\"error\":\"overloaded\"}",
            );
        }
    }
    if datadog {
        return response(StatusCode::ACCEPTED, "application/json", b"{}");
    }
    let content_type = content_type(&headers).to_ascii_lowercase();
    if content_type.starts_with("application/json") {
        response(StatusCode::OK, "application/json", b"{}")
    } else {
        response(StatusCode::OK, "application/x-protobuf", b"")
    }
}
