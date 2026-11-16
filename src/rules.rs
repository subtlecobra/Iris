//! The rewrite rules: which messages of the reliable layer are dropped, patched, replaced or accompanied by new ones.

use crate::wire::{frame_message, parse_remote_method, put_varint, Reader};
use serde::Deserialize;

pub const DIRECTION_CLIENT: &str = "client";
pub const DIRECTION_SERVER: &str = "server";
/// `EntityRemoteMethod`.
pub const MSG_ENTITY_REMOTE_METHOD: u32 = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From the game client to the shard.
    ToServer,
    /// From the shard to the game client.
    ToClient,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::ToServer => "C>S",
            Direction::ToClient => "S>C",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// The message is not forwarded.
    Drop,
    /// The payload is replaced.
    Replace { payload: String },
    /// `bytes` overwrite the payload from `offset`.
    Patch { offset: usize, bytes: String },
    /// A new message goes before the matched one.
    InjectBefore { id: u32, payload: String },
    /// A new message goes after the matched one.
    InjectAfter { id: u32, payload: String },
    /// Answers a matched remote method call (`EntityRemoteMethod`) with a call of our own on the other side: on `entity`,
    /// method `method`, with the first `copy_args` bytes of the call's arguments followed by `suffix` (hex). It goes into the
    /// next packet that side receives, since a packet of its own would break the sequence numbers.
    ReplyRemoteMethod {
        entity: u64,
        method: u32,
        #[serde(default)]
        copy_args: usize,
        #[serde(default)]
        suffix: String,
    },
}

#[derive(Debug, Deserialize)]
pub struct Rule {
    /// `client` or `server`: the side the message comes from. Both when absent.
    pub direction: Option<String>,
    /// The message id to match.
    pub id: u32,
    /// For `EntityRemoteMethod` (18): only calls of this method, on this entity.
    pub method: Option<u32>,
    pub entity: Option<u64>,
    /// Hex the payload must start with.
    pub starts_with: Option<String>,
    /// Hex the payload must contain.
    pub contains: Option<String>,
    /// Apply once, then stay out of the way.
    #[serde(default)]
    pub once: bool,
    pub action: Action,
    #[serde(skip)]
    pub applied: u32,
}

#[derive(Debug, Default, Deserialize)]
pub struct Rules {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err(format!("odd number of hex digits in {text:?}"));
    }
    digits
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(text, 16).map_err(|e| format!("{text:?}: {e}"))
        })
        .collect()
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What the rules made of one packet's messages.
pub struct Outcome {
    /// The new message area.
    pub area: Vec<u8>,
    pub notes: Vec<String>,
    /// Framed messages for the other side, to go out with its next packet.
    pub replies: Vec<Vec<u8>>,
}

impl Rules {
    pub fn load(path: &str) -> Result<Rules, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let rules: Rules = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        for rule in &rules.rules {
            rule.check()?;
        }
        Ok(rules)
    }

    /// Applies the rules to the message area of one packet: the whole messages in it, each framed as on the wire. `None`
    /// when no rule matched, or when the area is not made of whole messages (one that continues in another packet cannot
    /// be rewritten here). Otherwise the new area and what happened.
    pub fn apply(&mut self, direction: Direction, area: &[u8]) -> Option<Outcome> {
        let messages = split(area)?;
        let mut out = Vec::new();
        let mut notes = Vec::new();
        let mut replies = Vec::new();
        let mut changed = false;
        for (id, payload) in messages {
            let mut payload = payload.to_vec();
            let mut dropped = false;
            let (mut before, mut after) = (Vec::new(), Vec::new());
            for rule in &mut self.rules {
                if !rule.matches(direction, id, &payload) {
                    continue;
                }
                rule.applied += 1;
                changed = true;
                notes.push(format!(
                    "{} message {id}: {}",
                    direction.label(),
                    rule.describe()
                ));
                match &rule.action {
                    Action::Drop => dropped = true,
                    Action::Replace { payload: hex } => {
                        payload = parse_hex(hex).unwrap_or_default()
                    }
                    Action::Patch { offset, bytes } => {
                        let bytes = parse_hex(bytes).unwrap_or_default();
                        if payload.len() < offset + bytes.len() {
                            payload.resize(offset + bytes.len(), 0);
                        }
                        payload[*offset..offset + bytes.len()].copy_from_slice(&bytes);
                    }
                    Action::InjectBefore { id, payload } => {
                        before.push(frame_message(*id, &parse_hex(payload).unwrap_or_default()))
                    }
                    Action::InjectAfter { id, payload } => {
                        after.push(frame_message(*id, &parse_hex(payload).unwrap_or_default()))
                    }
                    Action::ReplyRemoteMethod {
                        entity,
                        method,
                        copy_args,
                        suffix,
                    } => {
                        let Some((_, _, call)) = parse_remote_method(&payload) else {
                            continue;
                        };
                        let mut args = call.get(..*copy_args).unwrap_or(&call).to_vec();
                        args.extend(parse_hex(suffix).unwrap_or_default());
                        let mut body = entity.to_le_bytes().to_vec();
                        put_varint(&mut body, u64::from(*method));
                        put_varint(&mut body, args.len() as u64);
                        body.extend_from_slice(&args);
                        replies.push(frame_message(MSG_ENTITY_REMOTE_METHOD, &body));
                    }
                }
            }
            before.iter().for_each(|bytes| out.extend_from_slice(bytes));
            if !dropped {
                out.extend_from_slice(&frame_message(id, &payload));
            }
            after.iter().for_each(|bytes| out.extend_from_slice(bytes));
        }
        changed.then_some(Outcome {
            area: out,
            notes,
            replies,
        })
    }
}

impl Rule {
    fn check(&self) -> Result<(), String> {
        if let Some(direction) = &self.direction {
            if direction != DIRECTION_CLIENT && direction != DIRECTION_SERVER {
                return Err(format!("direction {direction:?} is neither {DIRECTION_CLIENT:?} nor {DIRECTION_SERVER:?}"));
            }
        }
        for hex in [&self.starts_with, &self.contains].into_iter().flatten() {
            parse_hex(hex)?;
        }
        match &self.action {
            Action::Replace { payload }
            | Action::InjectBefore { payload, .. }
            | Action::InjectAfter { payload, .. } => parse_hex(payload).map(drop),
            Action::Patch { bytes, .. } => parse_hex(bytes).map(drop),
            Action::ReplyRemoteMethod { suffix, .. } => parse_hex(suffix).map(drop),
            Action::Drop => Ok(()),
        }
    }

    fn matches(&self, direction: Direction, id: u32, payload: &[u8]) -> bool {
        if id != self.id || (self.once && self.applied > 0) {
            return false;
        }
        if self.method.is_some() || self.entity.is_some() {
            let Some((entity, method, _)) = parse_remote_method(payload) else {
                return false;
            };
            if self.method.is_some_and(|wanted| wanted != method)
                || self.entity.is_some_and(|wanted| wanted != entity)
            {
                return false;
            }
        }
        let from = match direction {
            Direction::ToServer => DIRECTION_CLIENT,
            Direction::ToClient => DIRECTION_SERVER,
        };
        if self
            .direction
            .as_deref()
            .is_some_and(|wanted| wanted != from)
        {
            return false;
        }
        if let Some(prefix) = self
            .starts_with
            .as_deref()
            .map(|hex| parse_hex(hex).unwrap_or_default())
        {
            if !payload.starts_with(&prefix) {
                return false;
            }
        }
        if let Some(needle) = self
            .contains
            .as_deref()
            .map(|hex| parse_hex(hex).unwrap_or_default())
        {
            if !needle.is_empty() && !payload.windows(needle.len()).any(|window| window == needle) {
                return false;
            }
        }
        true
    }

    fn describe(&self) -> String {
        match &self.action {
            Action::Drop => "dropped".into(),
            Action::Replace { .. } => "replaced".into(),
            Action::Patch { offset, .. } => format!("patched at {offset}"),
            Action::InjectBefore { id, .. } => format!("message {id} injected before"),
            Action::InjectAfter { id, .. } => format!("message {id} injected after"),
            Action::ReplyRemoteMethod { entity, method, .. } => {
                format!("answered with method {method} on entity {entity}")
            }
        }
    }
}

/// The messages of an area that is exactly whole messages; `None` for anything else.
pub fn split(area: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let mut reader = Reader::new(area);
    let mut messages = Vec::new();
    while reader.left() > 0 {
        let id = u32::try_from(reader.varint()?).ok()?;
        let low = reader.u8()?;
        let high = reader.varint()?;
        let length = usize::try_from(high << 8).ok()? | usize::from(low);
        messages.push((id, reader.take(length)?));
    }
    Some(messages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ID: u32 = 27;
    const OTHER_ID: u32 = 5;

    fn rules(json: &str) -> Rules {
        serde_json::from_str(json).unwrap()
    }

    fn area() -> Vec<u8> {
        [
            frame_message(OTHER_ID, &[1, 2]),
            frame_message(TEST_ID, &[0xaa, 0xbb, 0xcc]),
        ]
        .concat()
    }

    #[test]
    fn a_patch_changes_only_the_matching_message() {
        let mut rules =
            rules(r#"{"rules":[{"id":27,"action":{"type":"patch","offset":1,"bytes":"ff"}}]}"#);
        let Outcome { area, notes, .. } = rules.apply(Direction::ToClient, &area()).unwrap();
        assert_eq!(
            area,
            [
                frame_message(OTHER_ID, &[1, 2]),
                frame_message(TEST_ID, &[0xaa, 0xff, 0xcc])
            ]
            .concat()
        );
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn drop_inject_and_once() {
        let mut rules = rules(
            r#"{"rules":[{"id":27,"once":true,"action":{"type":"drop"}},{"id":5,"action":{"type":"inject_after","id":9,"payload":"01"}}]}"#,
        );
        let first = rules.apply(Direction::ToClient, &area()).unwrap().area;
        assert_eq!(
            first,
            [frame_message(OTHER_ID, &[1, 2]), frame_message(9, &[1])].concat()
        );
        let second = rules.apply(Direction::ToClient, &area()).unwrap().area;
        assert_eq!(
            second,
            [
                frame_message(OTHER_ID, &[1, 2]),
                frame_message(9, &[1]),
                frame_message(TEST_ID, &[0xaa, 0xbb, 0xcc])
            ]
            .concat()
        );
    }

    #[test]
    fn direction_and_payload_filters() {
        let mut rules = rules(
            r#"{"rules":[{"direction":"client","id":27,"starts_with":"aa","action":{"type":"drop"}}]}"#,
        );
        assert!(rules.apply(Direction::ToClient, &area()).is_none());
        assert!(rules.apply(Direction::ToServer, &area()).is_some());
    }

    #[test]
    fn an_area_that_is_not_whole_messages_is_left_alone() {
        let mut rules = rules(r#"{"rules":[{"id":27,"action":{"type":"drop"}}]}"#);
        let mut cut = area();
        cut.pop();
        assert!(rules.apply(Direction::ToClient, &cut).is_none());
    }

    #[test]
    fn a_remote_method_call_is_answered_with_a_call_of_ours() {
        let mut rules = rules(
            r#"{"rules":[{"direction":"client","id":18,"method":0,"entity":77,"action":{"type":"reply_remote_method","entity":9,"method":230,"copy_args":2,"suffix":"0000"}}]}"#,
        );
        let call = |entity: u64, method: u64| {
            let mut body = entity.to_le_bytes().to_vec();
            put_varint(&mut body, method);
            put_varint(&mut body, 3);
            body.extend_from_slice(&[1, 2, 3]);
            frame_message(MSG_ENTITY_REMOTE_METHOD, &body)
        };
        assert!(rules.apply(Direction::ToServer, &call(77, 1)).is_none());
        assert!(rules.apply(Direction::ToServer, &call(78, 0)).is_none());
        let outcome = rules.apply(Direction::ToServer, &call(77, 0)).unwrap();
        assert_eq!(outcome.area, call(77, 0));
        let mut reply = 9u64.to_le_bytes().to_vec();
        reply.extend_from_slice(&[0x80 | (230 & 0x7f) as u8, 1, 4, 1, 2, 0, 0]);
        assert_eq!(
            outcome.replies,
            vec![frame_message(MSG_ENTITY_REMOTE_METHOD, &reply)]
        );
    }
}
