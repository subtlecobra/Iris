//! The endpoint side of the proxy: a transparent gRPC stand-in for the game's endpoint connection.
//!
//! Every request passes through to the real endpoint, but `GetLastAssignment` — the call that names the hub — gets its
//! `Assignment.endpoint` rewritten to point the client at our hub listen address. The proxy shows the `--cert`/`--key`
//! certificate towards the game (the client trusts it, placed in the folder the game reads) and verifies the endpoint's
//! certificate against the OS root store and the `--ca` certificates. Every request body goes through
//! `address_swap`, so what the game reports (its analytics) names the real shard, not the proxy's shard address.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use http::{header::CONTENT_LENGTH, request::Builder as RequestBuilder};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{
    body::Incoming, client::conn::http2 as client_http2, server::conn::http2 as server_http2,
    service::service_fn, Request, Response,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{
    address_swap::{self, SwapBody, SwapSource, GRPC_ENCODING_GZIP, GRPC_ENCODING_HEADER},
    hub, Shared, Stats,
};

/// The ALPN protocol gRPC clients insist on being offered back.
const ALPN_H2: &[u8] = b"h2";

/// The call whose response names the hub.
const GET_LAST_ASSIGNMENT: &str = "/GetLastAssignment";
/// The response header a gRPC call that failed at once carries its status in (the others send it as a trailer).
const GRPC_STATUS_HEADER: &str = "grpc-status";

/// An error any of the proxy's sources (io, tls, hyper) can become.
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The endpoint the game's gRPC is relayed to, and the hub address to name in the rewritten assignment.
#[derive(Clone)]
struct Upstream {
    /// The real endpoint's `host:port`.
    address: String,
    /// The TLS name for the endpoint.
    name: ServerName<'static>,
    /// The TLS towards the endpoint (verified against the OS root store).
    connector: TlsConnector,
    /// The hub host the rewritten assignment names.
    hub_host: String,
    /// The hub port the rewritten assignment names.
    hub_port: u16,
}

/// Listens on `listen` and relays each gRPC connection to `endpoint`, rewriting the hub address the assignment names.
pub async fn serve(
    listen: SocketAddr,
    endpoint: String,
    cert: &Path,
    key: &Path,
    ca: &[PathBuf],
    hub_listen: SocketAddr,
    shared: Arc<Shared>,
) -> Result<(), String> {
    let acceptor = TlsAcceptor::from(hub::server_config(cert, key, &[ALPN_H2])?);
    let name = ServerName::try_from(hub::host_of(&endpoint))
        .map_err(|e| format!("endpoint host {}: {e}", hub::host_of(&endpoint)))?;
    let upstream = Upstream {
        address: endpoint.clone(),
        name,
        connector: TlsConnector::from(hub::client_config(ca, &[ALPN_H2])?),
        hub_host: hub_listen.ip().to_string(),
        hub_port: hub_listen.port(),
    };
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("endpoint bind {listen}: {e}"))?;
    shared
        .note(format!("endpoint proxy: {listen} -> {endpoint}"))
        .await;
    loop {
        let (socket, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("endpoint accept: {e}"))?;
        let (acceptor, upstream, shared) = (acceptor.clone(), upstream.clone(), shared.clone());
        tokio::spawn(async move {
            shared.debug(|| format!("endpoint {peer}: accepted")).await;
            shared.debug_first_bytes("endpoint", peer, &socket).await;
            let tls = match acceptor.accept(socket).await {
                Ok(tls) => {
                    shared
                        .debug(|| {
                            format!(
                                "endpoint {peer}: client tls ok: {}",
                                hub::tls_summary(tls.get_ref().1)
                            )
                        })
                        .await;
                    tls
                }
                Err(error) => {
                    shared
                        .note(format!(
                            "endpoint {peer}: tls: {}",
                            hub::tls_failure(&error)
                        ))
                        .await;
                    return;
                }
            };
            let request_shared = shared.clone();
            let connection = server_http2::Builder::new(TokioExecutor::new()).serve_connection(
                TokioIo::new(tls),
                service_fn(move |request| {
                    handle_request(request, upstream.clone(), request_shared.clone(), peer)
                }),
            );
            if let Err(error) = connection.await {
                shared
                    .note(format!("endpoint {peer}: http2: {error}"))
                    .await;
            } else {
                shared
                    .debug(|| format!("endpoint {peer}: connection closed"))
                    .await;
            }
        });
    }
}

/// The body of a relayed request or response: the game's or the endpoint's, streamed through, or a rewritten one.
type ProxyBody = BoxBody<Bytes, BoxError>;

/// One gRPC request from the game: relayed to the real endpoint with its body streamed both ways (a gRPC call can be a
/// long-lived stream), except `GetLastAssignment`, whose response is read whole to name the proxy's hub.
async fn handle_request(
    request: Request<Incoming>,
    upstream: Upstream,
    shared: Arc<Shared>,
    peer: SocketAddr,
) -> Result<Response<ProxyBody>, BoxError> {
    let path = request.uri().path().to_string();
    Stats::add(&shared.stats.endpoint_calls, 1);
    shared
        .debug(|| format!("endpoint {peer}: C>U {} {path}", request.method()))
        .await;

    let response = match forward(&upstream, &shared, peer, request).await {
        Ok(response) => response,
        Err(error) => {
            shared
                .note(format!("endpoint {peer}: {path}: {error}"))
                .await;
            return Err(error);
        }
    };
    let (mut parts, body) = response.into_parts();
    shared
        .debug(|| {
            let status = parts
                .headers
                .get(GRPC_STATUS_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("-");
            format!(
                "endpoint {peer}: U>C {path} {} grpc-status {status}",
                parts.status
            )
        })
        .await;
    let body = if path.ends_with(GET_LAST_ASSIGNMENT) {
        // The rewritten message has another length, and the trailers (the call's grpc-status) must follow it.
        let collected = body.collect().await?;
        let trailers = collected.trailers().cloned();
        let rewritten = rewrite_grpc(&collected.to_bytes(), &upstream.hub_host, upstream.hub_port);
        parts.headers.remove(CONTENT_LENGTH);
        Full::new(Bytes::from(rewritten))
            .map_err(|never| match never {})
            .with_trailers(async move { trailers.map(Ok) })
            .boxed()
    } else {
        body.map_err(|error| Box::new(error) as BoxError).boxed()
    };
    Ok(Response::from_parts(parts, body))
}

/// One request to the real endpoint over a fresh TLS + HTTP/2 connection (ALPN `h2`, which its front end requires); the
/// response comes back with its body still streaming.
async fn forward(
    upstream: &Upstream,
    shared: &Arc<Shared>,
    peer: SocketAddr,
    request: Request<Incoming>,
) -> Result<Response<Incoming>, BoxError> {
    shared
        .debug(|| format!("endpoint {peer}: connecting to {}", upstream.address))
        .await;
    let socket = hub::connect_preferring_ipv6(&upstream.address).await?;
    // The pcap's server side is the endpoint's real address, as resolved by the connect.
    let mut port = 0;
    if let (Ok(actual), Ok(local)) = (socket.peer_addr(), socket.local_addr()) {
        shared
            .debug(|| format!("endpoint {peer}: connected to {actual}"))
            .await;
        port = shared
            .pcap_connection(local, actual, crate::Transport::Tcp)
            .await;
    }
    shared
        .debug(|| format!("endpoint {peer}: tls handshake to {}", upstream.address))
        .await;
    let tls = upstream
        .connector
        .connect(upstream.name.clone(), socket)
        .await?;
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| hub::fingerprint(certificate.as_ref()))
        .unwrap_or_else(|| "no certificate".to_string());
    shared
        .debug(|| {
            format!(
                "endpoint {peer}: endpoint tls ok: {}, certificate {certificate}",
                hub::tls_summary(tls.get_ref().1)
            )
        })
        .await;
    // Everything under this TLS layer (the HTTP/2 stream) goes to the pcap as it passes.
    let tls = shared.pcap_tap(tls, port);
    let (mut sender, connection) = client_http2::Builder::new(TokioExecutor::new())
        .handshake::<_, ProxyBody>(TokioIo::new(tls))
        .await?;
    let closer = shared.clone();
    tokio::spawn(async move {
        let _ = connection.await;
        closer.pcap_close(port).await;
    });

    let (parts, body) = request.into_parts();
    let path = parts.uri.path().to_string();
    let gzip = parts
        .headers
        .get(GRPC_ENCODING_HEADER)
        .is_some_and(|value| {
            value
                .as_bytes()
                .eq_ignore_ascii_case(GRPC_ENCODING_GZIP.as_bytes())
        });
    // HTTP/2 carries the scheme and authority in the request's URI: the real endpoint's, not the proxy's.
    let target = format!(
        "https://{}{}",
        upstream.address,
        parts.uri.path_and_query().map_or("/", |path| path.as_str())
    );
    let mut builder = RequestBuilder::new().method(parts.method).uri(target);
    // A rewritten message has another length, so a declared body length would be wrong.
    for (name, value) in parts
        .headers
        .iter()
        .filter(|(name, _)| *name != CONTENT_LENGTH)
    {
        builder = builder.header(name, value);
    }
    let body = SwapBody::new(body, gzip, swap_source(shared, peer, path));
    let request = builder.body(body.boxed())?;
    Ok(sender.send_request(request).await?)
}

/// The replacements for one request from `peer` to `path`: the proxy's shard address to the shard the hub last named (none
/// while there is none), with a note each time a message is changed.
fn swap_source(shared: &Arc<Shared>, peer: SocketAddr, path: String) -> Arc<SwapSource> {
    let (reader, noter) = (shared.clone(), shared.clone());
    Arc::new(SwapSource {
        swaps: Box::new(move || {
            reader
                .current_shard()
                .map(|real| address_swap::address_swaps(reader.listen, &real))
                .unwrap_or_default()
        }),
        on_swap: Box::new(move || {
            let (shared, path) = (noter.clone(), path.clone());
            tokio::spawn(async move {
                shared
                    .note(format!(
                        "endpoint {peer}: {path}: the proxy's shard address replaced by the real shard's"
                    ))
                    .await
            });
        }),
    })
}

/// Rewrites the hub address in every `GetLastAssignment` response message of a gRPC message stream, leaving other messages alone.
fn rewrite_grpc(stream: &[u8], host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(stream.len());
    let mut cursor = 0usize;
    while cursor < stream.len() {
        if stream.len() - cursor < 5 {
            out.extend_from_slice(&stream[cursor..]);
            break;
        }
        let flag = stream[cursor];
        let length =
            u32::from_be_bytes(stream[cursor + 1..cursor + 5].try_into().unwrap()) as usize;
        if cursor + 5 + length > stream.len() {
            out.extend_from_slice(&stream[cursor..]);
            break;
        }
        let message = &stream[cursor + 5..cursor + 5 + length];
        let message = rewrite_response(message, host, port);
        out.push(flag);
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(&message);
        cursor += 5 + length;
    }
    out
}

/// The rewritten `GetLastAssignmentResponse`: its `assignment` (field 1) names the new hub; every other field is kept.
fn rewrite_response(response: &[u8], host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(response.len());
    let mut cursor = 0usize;
    while cursor < response.len() {
        let Some((tag, value_start)) = hub::varint_at(response, cursor) else {
            out.extend_from_slice(&response[cursor..]);
            break;
        };
        let (field, wire) = (tag >> 3, tag & 7);
        let Some(value_end) = hub::field_extent(response, wire, value_start) else {
            out.extend_from_slice(&response[cursor..]);
            break;
        };
        if field == 1 && wire == 2 {
            // The value of a length-delimited field starts after its length varint.
            let (_, after) = hub::varint_at(response, value_start)
                .expect("a length-delimited field has a length");
            let assignment = rewrite_assignment(&response[after..value_end], host, port);
            out.extend_from_slice(&hub::varint((1u64 << 3) | 2));
            out.extend_from_slice(&hub::varint(assignment.len() as u64));
            out.extend_from_slice(&assignment);
        } else {
            out.extend_from_slice(&response[cursor..value_end]);
        }
        cursor = value_end;
    }
    out
}

/// The rewritten `Assignment`: its `endpoint` (field 1) names the new hub; every other field is kept.
fn rewrite_assignment(assignment: &[u8], host: &str, port: u16) -> Vec<u8> {
    let endpoint = encode_endpoint(host, port);
    let mut out = Vec::with_capacity(assignment.len());
    let mut cursor = 0usize;
    let mut saw_endpoint = false;
    while cursor < assignment.len() {
        let Some((tag, value_start)) = hub::varint_at(assignment, cursor) else {
            out.extend_from_slice(&assignment[cursor..]);
            break;
        };
        let (field, wire) = (tag >> 3, tag & 7);
        let Some(value_end) = hub::field_extent(assignment, wire, value_start) else {
            out.extend_from_slice(&assignment[cursor..]);
            break;
        };
        if field == 1 && wire == 2 {
            saw_endpoint = true;
            out.extend_from_slice(&hub::varint((1u64 << 3) | 2));
            out.extend_from_slice(&hub::varint(endpoint.len() as u64));
            out.extend_from_slice(&endpoint);
        } else {
            out.extend_from_slice(&assignment[cursor..value_end]);
        }
        cursor = value_end;
    }
    if !saw_endpoint {
        out.extend_from_slice(&hub::varint((1u64 << 3) | 2));
        out.extend_from_slice(&hub::varint(endpoint.len() as u64));
        out.extend_from_slice(&endpoint);
    }
    out
}

/// An `Endpoint { host, port }`, the two fields in order.
fn encode_endpoint(host: &str, port: u16) -> Vec<u8> {
    let host = host.as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(&hub::varint((1u64 << 3) | 2));
    out.extend_from_slice(&hub::varint(host.len() as u64));
    out.extend_from_slice(host);
    out.extend_from_slice(&hub::varint(2u64 << 3));
    out.extend_from_slice(&hub::varint(port as u64));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A length-delimited proto field: `number` with wire type 2, value `value`.
    fn length_field(number: u64, value: &[u8]) -> Vec<u8> {
        let mut out = hub::varint((number << 3) | 2);
        out.extend_from_slice(&hub::varint(value.len() as u64));
        out.extend_from_slice(value);
        out
    }

    /// A string proto field: `number` with wire type 2, value `value`.
    fn string_field(number: u64, value: &str) -> Vec<u8> {
        length_field(number, value.as_bytes())
    }

    /// A varint proto field: `field` with wire type 0, value `value`.
    fn varint_field(field: u64, value: u64) -> Vec<u8> {
        let mut out = hub::varint(field << 3);
        out.extend_from_slice(&hub::varint(value));
        out
    }

    /// Decodes the `endpoint` (field 1) of the `assignment` (field 1) in a `GetLastAssignmentResponse`, into `host` and `port`.
    fn endpoint_of(response: &[u8]) -> (String, u32) {
        let assignment = field_value(response, 1).expect("the response names an assignment");
        let endpoint = field_value(&assignment, 1).expect("the assignment names an endpoint");
        let host =
            String::from_utf8(field_value(&endpoint, 1).expect("the endpoint has a host")).unwrap();
        let port = varint_value(&endpoint, 2).expect("the endpoint has a port") as u32;
        (host, port)
    }

    /// The value of the length-delimited `field` in `bytes`, or `None` when it is not there.
    fn field_value(bytes: &[u8], field: u64) -> Option<Vec<u8>> {
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let (tag, value_start) = hub::varint_at(bytes, cursor)?;
            let (this, wire) = (tag >> 3, tag & 7);
            let value_end = hub::field_extent(bytes, wire, value_start)?;
            if this == field {
                if wire == 2 {
                    let (_, after) = hub::varint_at(bytes, value_start)?;
                    return Some(bytes[after..value_end].to_vec());
                }
                return None;
            }
            cursor = value_end;
        }
        None
    }

    /// The value of the varint `field` in `bytes`, or `None` when it is not there.
    fn varint_value(bytes: &[u8], field: u64) -> Option<u64> {
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let (tag, value_start) = hub::varint_at(bytes, cursor)?;
            let (this, wire) = (tag >> 3, tag & 7);
            let value_end = hub::field_extent(bytes, wire, value_start)?;
            if this == field && wire == 0 {
                return Some(hub::varint_at(bytes, value_start)?.0);
            }
            cursor = value_end;
        }
        None
    }

    /// A gRPC-framed message: `[1 byte flag][4 bytes big-endian length][message]`.
    fn grpc(message: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + message.len());
        out.push(0);
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(&message);
        out
    }

    /// A `GetLastAssignmentResponse` naming `host:port`, with a ticket, an instance and a credential.
    fn response(host: &str, port: u16, ticket: &str, instance: &str) -> Vec<u8> {
        let endpoint = encode_endpoint(host, port);
        let assignment = length_field(1, &endpoint)
            .into_iter()
            .chain(string_field(3, ticket))
            .chain(string_field(4, instance))
            .chain(length_field(2, b"credential"))
            .collect::<Vec<u8>>();
        length_field(1, &assignment)
    }

    #[test]
    fn rewrites_the_hub_address() {
        let message = grpc(response("10.1.2.3", 40091, "ticket-1", "instance-1"));
        let out = rewrite_grpc(&message, "127.0.0.1", 8000);
        let response = &out[5..];
        let (host, port) = endpoint_of(response);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 8000);
    }

    #[test]
    fn keeps_the_rest_of_the_assignment() {
        let message = grpc(response("10.1.2.3", 40091, "ticket-1", "instance-1"));
        let out = rewrite_grpc(&message, "127.0.0.1", 8000);
        let response = &out[5..];
        let assignment = field_value(response, 1).unwrap();
        assert_eq!(
            String::from_utf8(field_value(&assignment, 3).unwrap()).unwrap(),
            "ticket-1"
        );
        assert_eq!(
            String::from_utf8(field_value(&assignment, 4).unwrap()).unwrap(),
            "instance-1"
        );
        assert_eq!(field_value(&assignment, 2).unwrap(), b"credential".to_vec());
    }

    #[test]
    fn keeps_unknown_response_fields() {
        let mut message = response("10.1.2.3", 40091, "ticket", "instance");
        // Field 7, wire type 0, one byte: not in the schema the proxy knows.
        message.extend(varint_field(7, 9));
        let out = rewrite_grpc(&grpc(message), "127.0.0.1", 8000);
        let response = &out[5..];
        assert_eq!(varint_value(response, 7), Some(9));
        let (host, port) = endpoint_of(response);
        assert_eq!((host, port), ("127.0.0.1".to_string(), 8000));
    }

    #[test]
    fn adds_a_missing_endpoint() {
        // An assignment with a ticket but no endpoint at all.
        let assignment = string_field(3, "ticket");
        let response = length_field(1, &assignment);
        let out = rewrite_grpc(&grpc(response), "127.0.0.1", 8000);
        let response = &out[5..];
        let (host, port) = endpoint_of(response);
        assert_eq!((host, port), ("127.0.0.1".to_string(), 8000));
    }

    #[test]
    fn leaves_a_message_that_is_not_an_assignment() {
        // A response whose field 1 is a scalar, not the assignment: nothing to rewrite, passed through.
        let framed = grpc(varint_field(1, 42));
        let out = rewrite_grpc(&framed, "127.0.0.1", 8000);
        assert_eq!(out, framed);
    }
}
