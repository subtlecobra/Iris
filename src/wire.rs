//! The framing inside a shard channel's packets: varints and the messages of the reliable layer.

/// Appends `value` as an unsigned LEB128 varint.
pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A cursor over a byte slice, reading what the server writes.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let found = self.bytes.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(found)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    /// Unsigned LEB128, at most 10 bytes.
    pub fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
}

/// `[varint id][u8 length low][varint length high][payload]`, the framing of one message of the reliable layer.
pub fn frame_message(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, u64::from(id));
    out.push(payload.len() as u8);
    put_varint(&mut out, (payload.len() >> 8) as u64);
    out.extend_from_slice(payload);
    out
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

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The message id of `EntityRemoteMethod`.
pub const MSG_ENTITY_REMOTE_METHOD: u32 = 18;

/// An `EntityRemoteMethod` in either direction: `[u64 entity][varint method][varint length][args]`.
pub fn parse_remote_method(payload: &[u8]) -> Option<(u64, u32, Vec<u8>)> {
    let mut r = Reader::new(payload);
    let entity = r.u64()?;
    let method = u32::try_from(r.varint()?).ok()?;
    let length = usize::try_from(r.varint()?).ok()?;
    let args = r.take(length)?.to_vec();
    (r.left() == 0).then_some((entity, method, args))
}

/// The payload of an `EntityRemoteMethod`, as `parse_remote_method` reads it.
pub fn remote_method(entity: u64, method: u32, args: &[u8]) -> Vec<u8> {
    let mut out = entity.to_le_bytes().to_vec();
    put_varint(&mut out, u64::from(method));
    put_varint(&mut out, args.len() as u64);
    out.extend_from_slice(args);
    out
}

/// CRC-32C (Castagnoli), as packets and class and port keys use it.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_reads_whole_messages_only() {
        let long = vec![7; 300];
        let area = [frame_message(5, &[1, 2]), frame_message(300, &long)].concat();
        assert_eq!(
            split(&area),
            Some(vec![(5, &[1u8, 2][..]), (300, &long[..])])
        );
        assert_eq!(split(&area[..area.len() - 1]), None);
    }

    #[test]
    fn a_remote_method_call_round_trips() {
        let payload = remote_method(9, 230, &[1, 2]);
        assert_eq!(parse_remote_method(&payload), Some((9, 230, vec![1, 2])));
    }
}
