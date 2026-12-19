//! Keeps the proxy out of what the game reports to the endpoint: the game only knows the proxy's shard address (the hub's
//! join was rewritten to name it), so its gRPC requests (analytics such as the console's connect command) would carry that
//! address. Every request message is read whole, and each mention of the proxy's shard address becomes the real shard's,
//! the one the hub named. A message without it goes on byte for byte.
//!
//! A message is walked as protobuf: a length-delimited field that holds the address is rewritten inside (as a nested
//! message when it reads as one, else as text) and gets its new length, so every enclosing length stays right.

use crate::hub::{field_extent, varint, varint_at};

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

/// A whole `message` with the replacements made, or `None` when nothing changed.
pub fn swap_message(message: &[u8], swaps: &[Swap]) -> Option<Vec<u8>> {
    rewrite_value(message, swaps, 0)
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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// An event `{ 1: name, 2: { 1: text, 3: 7 } }` inside a batch `{ 1: id, 2: event }`.
    fn batch(text: &str) -> Vec<u8> {
        let detail = [length_field(1, text.as_bytes()), varint_field(3, 7)].concat();
        let event = [length_field(1, b"ConsoleCommand"), length_field(2, &detail)].concat();
        [varint_field(1, 99), length_field(2, &event)].concat()
    }

    #[test]
    fn rewrites_nested_text_and_fixes_every_length() {
        let out = swap_message(&batch("connect 127.0.0.1:40091"), &swaps()).unwrap();
        assert_eq!(out, batch("connect 192.0.2.7:64308"));
    }

    #[test]
    fn rewrites_the_host_and_port_form() {
        let out = swap_message(&batch("connect 127.0.0.1 40091"), &swaps()).unwrap();
        assert_eq!(out, batch("connect 192.0.2.7 64308"));
    }

    #[test]
    fn leaves_a_message_without_the_address() {
        assert!(swap_message(&batch("connect 203.0.113.5:40091"), &swaps()).is_none());
        assert!(swap_message(&batch("quit"), &swaps()).is_none());
    }

    #[test]
    fn no_swaps_when_the_addresses_are_the_same() {
        assert!(address_swaps(PROXY.parse().unwrap(), PROXY).is_empty());
    }
}
