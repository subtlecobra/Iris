//! Keeps the proxy out of what the game reports to the endpoint: the game only knows the proxy's shard address (the hub's
//! join was rewritten to name it), so its gRPC requests (analytics such as the console's connect command) would carry that
//! address. Every request message is read whole, and each mention of the proxy's shard address becomes the real shard's,
//! the one the hub named. A message without it goes on byte for byte.
//!
//! A message is walked as protobuf: a length-delimited field that holds the address is rewritten inside (as a nested
//! message when it reads as one, else as text) and gets its new length, so every enclosing length stays right. A message
//! compressed with gzip (`grpc-encoding: gzip`) is opened, rewritten and compressed again.

use std::{
    io::{Read, Write},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use bytes::Bytes;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use http::HeaderMap;
use hyper::body::{Body, Frame};

use crate::hub::{field_extent, varint, varint_at};

/// An error any body source can become.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A gRPC message's prefix: a compressed flag and the big-endian length of the message.
const GRPC_PREFIX_LEN: usize = 5;
/// The flag of a compressed gRPC message.
const GRPC_FLAG_COMPRESSED: u8 = 1;
/// The request header naming the compression of the call's messages, and the one compression the proxy opens.
pub const GRPC_ENCODING_HEADER: &str = "grpc-encoding";
pub const GRPC_ENCODING_GZIP: &str = "gzip";
/// A protobuf tag: the field number above the 3 low bits of the wire type.
const WIRE_TYPE_BITS: u32 = 3;
const WIRE_TYPE_MASK: u64 = (1 << WIRE_TYPE_BITS) - 1;
const WIRE_LENGTH_DELIMITED: u64 = 2;
/// How deep nested messages are walked before a value is taken as text.
const MAX_DEPTH: usize = 32;
/// What separates host and port in the address forms that are replaced.
const SEPARATOR_COLON: &str = ":";
const SEPARATOR_SPACE: &str = " ";

/// One text replacement: the bytes found, and the bytes that take their place.
pub type Swap = (Vec<u8>, Vec<u8>);

/// The replacements that turn the proxy's shard address (`proxy`, as the game was told it) into the real shard's (`real`,
/// `host:port` as the hub named it): `host:port` and `host port`. None when the two are the same.
pub fn address_swaps(proxy: std::net::SocketAddr, real: &str) -> Vec<Swap> {
    let Some((real_host, real_port)) = real.rsplit_once(SEPARATOR_COLON) else {
        return Vec::new();
    };
    let proxy_host = proxy.ip().to_string();
    let proxy_port = proxy.port().to_string();
    [SEPARATOR_COLON, SEPARATOR_SPACE]
        .iter()
        .map(|separator| {
            (
                format!("{proxy_host}{separator}{proxy_port}").into_bytes(),
                format!("{real_host}{separator}{real_port}").into_bytes(),
            )
        })
        .filter(|(from, to)| from != to)
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn contains_any(bytes: &[u8], swaps: &[Swap]) -> bool {
    swaps.iter().any(|(from, _)| contains(bytes, from))
}

/// `text` with every replacement made, or `None` when there was nothing to replace.
fn swap_text(text: &[u8], swaps: &[Swap]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    let mut changed = false;
    'scan: while at < text.len() {
        for (from, to) in swaps {
            if !from.is_empty() && text[at..].starts_with(from) {
                out.extend_from_slice(to);
                at += from.len();
                changed = true;
                continue 'scan;
            }
        }
        out.push(text[at]);
        at += 1;
    }
    changed.then_some(out)
}

/// `bytes` (a protobuf message, a field's value or text) with the replacements made, or `None` when nothing changed.
fn rewrite_value(bytes: &[u8], swaps: &[Swap], depth: usize) -> Option<Vec<u8>> {
    if !contains_any(bytes, swaps) {
        return None;
    }
    if depth < MAX_DEPTH {
        if let Some(fields) = parse_message(bytes) {
            return rewrite_message(bytes, &fields, swaps, depth);
        }
    }
    swap_text(bytes, swaps)
}

/// One field of a message: where its tag starts, where its value starts (after the length, for a length-delimited one),
/// where it ends, and its wire type.
struct Field {
    start: usize,
    value: usize,
    end: usize,
    wire: u64,
}

/// The fields of `bytes` when the whole of it reads as a protobuf message, else `None` (it is text, or something else).
fn parse_message(bytes: &[u8]) -> Option<Vec<Field>> {
    let mut fields = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let (tag, value_start) = varint_at(bytes, cursor)?;
        let (number, wire) = (tag >> WIRE_TYPE_BITS, tag & WIRE_TYPE_MASK);
        if number == 0 {
            return None;
        }
        let end = field_extent(bytes, wire, value_start)?;
        let value = if wire == WIRE_LENGTH_DELIMITED {
            varint_at(bytes, value_start)?.1
        } else {
            value_start
        };
        fields.push(Field {
            start: cursor,
            value,
            end,
            wire,
        });
        cursor = end;
    }
    (!fields.is_empty()).then_some(fields)
}

/// The message with each length-delimited field that holds an address rewritten and given its new length.
fn rewrite_message(
    bytes: &[u8],
    fields: &[Field],
    swaps: &[Swap],
    depth: usize,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    for field in fields {
        if field.wire == WIRE_LENGTH_DELIMITED {
            if let Some(value) = rewrite_value(&bytes[field.value..field.end], swaps, depth + 1) {
                // The tag as it was, then the new length and value.
                let (_, tag_end) = varint_at(bytes, field.start)?;
                out.extend_from_slice(&bytes[field.start..tag_end]);
                out.extend_from_slice(&varint(value.len() as u64));
                out.extend_from_slice(&value);
                changed = true;
                continue;
            }
        }
        out.extend_from_slice(&bytes[field.start..field.end]);
    }
    changed.then_some(out)
}

/// One gRPC message (its prefix and body) with the replacements made, or `None` when it goes on as it is. A compressed
/// one is only opened when the call is gzip.
fn rewrite_grpc_message(message: &[u8], gzip: bool, swaps: &[Swap]) -> Option<Vec<u8>> {
    let (flag, body) = (*message.first()?, message.get(GRPC_PREFIX_LEN..)?);
    let rewritten = if flag & GRPC_FLAG_COMPRESSED == 0 {
        rewrite_value(body, swaps, 0)?
    } else if gzip {
        let mut plain = Vec::new();
        GzDecoder::new(body).read_to_end(&mut plain).ok()?;
        let rewritten = rewrite_value(&plain, swaps, 0)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&rewritten).ok()?;
        encoder.finish().ok()?
    } else {
        return None;
    };
    let mut out = Vec::with_capacity(GRPC_PREFIX_LEN + rewritten.len());
    out.push(flag);
    out.extend_from_slice(&u32::try_from(rewritten.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&rewritten);
    Some(out)
}

/// Where the replacements come from (read for every message, as the shard changes), and what is told when one is made.
pub struct SwapSource {
    pub swaps: Box<dyn Fn() -> Vec<Swap> + Send + Sync>,
    pub on_swap: Box<dyn Fn() + Send + Sync>,
}

/// A request body passed on one whole gRPC message at a time, each with the replacements made. Bytes after the last whole
/// message, and the trailers, go on as they came.
pub struct SwapBody<B> {
    inner: B,
    buffer: Vec<u8>,
    trailers: Option<HeaderMap>,
    ended: bool,
    gzip: bool,
    source: Arc<SwapSource>,
}

impl<B> SwapBody<B> {
    pub fn new(inner: B, gzip: bool, source: Arc<SwapSource>) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            trailers: None,
            ended: false,
            gzip,
            source,
        }
    }

    /// The next whole message in the buffer, rewritten when it holds an address.
    fn next_message(&mut self) -> Option<Bytes> {
        let prefix = self.buffer.get(..GRPC_PREFIX_LEN)?;
        let length = u32::from_be_bytes(prefix[1..].try_into().ok()?) as usize;
        let total = GRPC_PREFIX_LEN.checked_add(length)?;
        if self.buffer.len() < total {
            return None;
        }
        let message: Vec<u8> = self.buffer.drain(..total).collect();
        let swaps = (self.source.swaps)();
        if swaps.is_empty() {
            return Some(Bytes::from(message));
        }
        match rewrite_grpc_message(&message, self.gzip, &swaps) {
            Some(rewritten) => {
                (self.source.on_swap)();
                Some(Bytes::from(rewritten))
            }
            None => Some(Bytes::from(message)),
        }
    }
}

impl<B> Body for SwapBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            if let Some(message) = this.next_message() {
                return Poll::Ready(Some(Ok(Frame::data(message))));
            }
            if this.ended {
                if !this.buffer.is_empty() {
                    let rest = std::mem::take(&mut this.buffer);
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(rest)))));
                }
                return Poll::Ready(
                    this.trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                );
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(context)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => this.buffer.extend_from_slice(&data),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            this.trailers = Some(trailers);
                            this.ended = true;
                        }
                    }
                },
                Some(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                None => this.ended = true,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended && self.buffer.is_empty() && self.trailers.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const PROXY: &str = "127.0.0.1:40091";
    const REAL: &str = "192.0.2.7:64308";

    fn swaps() -> Vec<Swap> {
        address_swaps(PROXY.parse().unwrap(), REAL)
    }

    fn length_field(number: u64, value: &[u8]) -> Vec<u8> {
        let mut out = varint((number << 3) | 2);
        out.extend_from_slice(&varint(value.len() as u64));
        out.extend_from_slice(value);
        out
    }

    fn varint_field(number: u64, value: u64) -> Vec<u8> {
        let mut out = varint(number << 3);
        out.extend_from_slice(&varint(value));
        out
    }

    fn grpc(flag: u8, message: &[u8]) -> Vec<u8> {
        let mut out = vec![flag];
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    /// An event `{ 1: name, 2: { 1: text, 3: 7 } }` inside a batch `{ 1: id, 2: event }`.
    fn batch(text: &str) -> Vec<u8> {
        let detail = [length_field(1, text.as_bytes()), varint_field(3, 7)].concat();
        let event = [length_field(1, b"ConsoleCommand"), length_field(2, &detail)].concat();
        [varint_field(1, 99), length_field(2, &event)].concat()
    }

    #[test]
    fn rewrites_nested_text_and_fixes_every_length() {
        let out = rewrite_value(&batch("connect 127.0.0.1:40091"), &swaps(), 0).unwrap();
        assert_eq!(out, batch("connect 192.0.2.7:64308"));
    }

    #[test]
    fn rewrites_the_host_and_port_form() {
        let out = rewrite_value(&batch("connect 127.0.0.1 40091"), &swaps(), 0).unwrap();
        assert_eq!(out, batch("connect 192.0.2.7 64308"));
    }

    #[test]
    fn leaves_a_message_without_the_address() {
        assert!(rewrite_value(&batch("connect 203.0.113.5:40091"), &swaps(), 0).is_none());
        assert!(rewrite_grpc_message(&grpc(0, &batch("quit")), false, &swaps()).is_none());
    }

    #[test]
    fn no_swaps_when_the_addresses_are_the_same() {
        assert!(address_swaps(PROXY.parse().unwrap(), PROXY).is_empty());
    }

    #[test]
    fn rewrites_a_gzip_message() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&batch("connect 127.0.0.1:40091"))
            .unwrap();
        let message = grpc(GRPC_FLAG_COMPRESSED, &encoder.finish().unwrap());
        assert!(rewrite_grpc_message(&message, false, &swaps()).is_none());
        let out = rewrite_grpc_message(&message, true, &swaps()).unwrap();
        let mut plain = Vec::new();
        GzDecoder::new(&out[GRPC_PREFIX_LEN..])
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, batch("connect 192.0.2.7:64308"));
    }

    /// A body that gives its frames one by one.
    struct Frames(VecDeque<Frame<Bytes>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }
    }

    #[tokio::test]
    async fn a_body_split_across_frames_is_rewritten_and_keeps_its_trailers() {
        let first = grpc(0, &batch("connect 127.0.0.1:40091"));
        let second = grpc(0, &batch("quit"));
        let whole = [first.clone(), second.clone()].concat();
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        // Cut inside the first message's prefix and inside the second message.
        let frames = VecDeque::from([
            Frame::data(Bytes::copy_from_slice(&whole[..3])),
            Frame::data(Bytes::copy_from_slice(&whole[3..first.len() + 4])),
            Frame::data(Bytes::copy_from_slice(&whole[first.len() + 4..])),
            Frame::trailers(trailers),
        ]);
        let swapped = Arc::new(AtomicUsize::new(0));
        let counter = swapped.clone();
        let source = Arc::new(SwapSource {
            swaps: Box::new(swaps),
            on_swap: Box::new(move || {
                counter.fetch_add(1, Ordering::Relaxed);
            }),
        });
        let collected = SwapBody::new(Frames(frames), false, source)
            .collect()
            .await
            .unwrap();
        assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
        let expected = [grpc(0, &batch("connect 192.0.2.7:64308")), second].concat();
        assert_eq!(collected.to_bytes().to_vec(), expected);
        assert_eq!(swapped.load(Ordering::Relaxed), 1);
    }
}
