//! The packets of the shard's UDP channel: the header and its checksum, the plaintext packets and the encrypted ones,
//! as observed on the wire. The proxy holds the session keys of each side (it is one end of both connections).

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm,
};
use blake2::{digest::consts::U16, Blake2s, Digest};

use crate::wire::crc32c;

pub const HEADER_LEN: usize = 8;
pub const MAGIC: u8 = 0x5c;
pub const CONNECT_REQUEST: u8 = 0;
pub const CONNECT_ACK: u8 = 1;
pub const PING: u8 = 3;
pub const PONG: u8 = 4;
pub const DISCONNECT: u8 = 5;
pub const DISCONNECT_ACK: u8 = 6;
pub const REPLICATION_DATA: u8 = 7;
pub const REPLICATION_ACK: u8 = 8;
pub const FLAG_COMPRESSED: u8 = 0x01;
pub const FLAG_ENCRYPTED: u8 = 0x02;
pub const FLAG_PLAINTEXT: u8 = 0x04;
#[cfg(test)]
pub const FLAG_RESEND: u8 = 0x08;
const COUNTER_LEN: usize = 8;
const TAG_LEN: usize = 16;
pub const MAX_BODY: usize = 0x570;

/// The header as the CRC and the GCM tag see it: byte 2 masked to 7, byte 3 kept, bytes 4 to 7 cleared.
fn normalized(header: &[u8]) -> [u8; HEADER_LEN] {
    [
        header[0],
        header[1],
        header[2] & 0x07,
        header[3],
        0,
        0,
        0,
        0,
    ]
}

pub fn packet_crc(header: &[u8], body: &[u8]) -> u32 {
    crc32c(&[&normalized(header)[..], body].concat())
}

/// A plaintext packet with its CRC-32C footer.
#[cfg(test)]
pub fn plaintext_packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let header = [MAGIC, kind, FLAG_PLAINTEXT, 0, 0, 0, 0, 0];
    [&header[..], body, &packet_crc(&header, body).to_le_bytes()].concat()
}

/// The body of a plaintext packet whose CRC holds.
pub fn plaintext_body(packet: &[u8]) -> Option<&[u8]> {
    let end = packet
        .len()
        .checked_sub(4)
        .filter(|end| *end >= HEADER_LEN)?;
    let (rest, footer) = packet.split_at(end);
    let (header, body) = rest.split_at(HEADER_LEN);
    (header[0] == MAGIC
        && header[2] & FLAG_PLAINTEXT != 0
        && packet_crc(header, body).to_le_bytes() == footer)
        .then_some(body)
}

pub fn derive_key(secret: &[u8]) -> [u8; 16] {
    Blake2s::<U16>::digest(secret).into()
}

/// The keys of one channel, client side: key 0 encrypts what we send, key 1 what we receive, key 2 gives the IV.
pub struct Keys {
    send: Aes128Gcm,
    receive: Aes128Gcm,
    iv_prefix: [u8; 4],
    counter: u64,
}

impl Keys {
    #[cfg(test)]
    fn new(keys: &[[u8; 16]; 3]) -> Self {
        Self::with_directions(keys, false)
    }

    /// The same keys as the shard uses them: key 1 encrypts what it sends, key 0 what it receives.
    pub fn server(keys: &[[u8; 16]; 3]) -> Self {
        Self::with_directions(keys, true)
    }

    /// The same keys as the client uses them.
    pub fn client(keys: &[[u8; 16]; 3]) -> Self {
        Self::with_directions(keys, false)
    }

    fn with_directions(keys: &[[u8; 16]; 3], server: bool) -> Self {
        let (send, receive) = if server { (1, 0) } else { (0, 1) };
        Self {
            send: Aes128Gcm::new(&keys[send].into()),
            receive: Aes128Gcm::new(&keys[receive].into()),
            iv_prefix: keys[2][..4].try_into().unwrap(),
            counter: u64::from_le_bytes(keys[2][4..12].try_into().unwrap()),
        }
    }

    fn iv(&self, counter: &[u8]) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&self.iv_prefix);
        iv[4..].copy_from_slice(counter);
        iv
    }

    /// `[header][ciphertext][u64 counter][16-byte tag]`.
    pub fn seal(&mut self, header: [u8; HEADER_LEN], body: &[u8]) -> Vec<u8> {
        let counter = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        let mut packet = header.to_vec();
        packet.extend_from_slice(body);
        let tag = self
            .send
            .encrypt_in_place_detached(
                &self.iv(&counter).into(),
                &normalized(&header),
                &mut packet[HEADER_LEN..],
            )
            .expect("GCM seals");
        packet.extend_from_slice(&counter);
        packet.extend_from_slice(&tag);
        packet
    }

    /// The plaintext of an encrypted packet from the server, decompressed when it was compressed.
    pub fn open(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let end = packet.len().checked_sub(COUNTER_LEN + TAG_LEN)?;
        if end <= HEADER_LEN {
            return None;
        }
        let (counter, tag) = packet[end..].split_at(COUNTER_LEN);
        let mut body = packet[HEADER_LEN..end].to_vec();
        self.receive
            .decrypt_in_place_detached(
                &self.iv(counter).into(),
                &normalized(packet),
                &mut body,
                <&[u8; TAG_LEN]>::try_from(tag).ok()?.into(),
            )
            .ok()?;
        if packet[2] & FLAG_COMPRESSED == 0 {
            return Some(body);
        }
        lz4_flex::block::decompress(&body, MAX_BODY + 0x18).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plaintext_packet_carries_a_crc_over_its_normalized_header() {
        let packet = plaintext_packet(PING, &7u64.to_le_bytes());
        assert_eq!(&packet[..8], &[0x5c, 3, 4, 0, 0, 0, 0, 0]);
        assert_eq!(plaintext_body(&packet), Some(&7u64.to_le_bytes()[..]));
        let mut broken = packet.clone();
        broken[9] ^= 1;
        assert_eq!(plaintext_body(&broken), None);
    }

    /// The header rule: the resend flag is outside what the CRC and the tag cover.
    #[test]
    fn the_resend_flag_is_not_authenticated() {
        let mut keys = Keys::new(&[[1; 16], [2; 16], [3; 16]]);
        let mut packet = keys.seal(
            [MAGIC, REPLICATION_DATA, FLAG_ENCRYPTED, 0, 0, 0, 0, 0],
            b"hello",
        );
        assert_eq!(
            keys.open(&packet),
            None,
            "a client cannot open what it sealed: the server's receive key is its send key"
        );
        packet[2] |= FLAG_RESEND;
        let mirror = Keys {
            send: Aes128Gcm::new(&[2u8; 16].into()),
            receive: Aes128Gcm::new(&[1u8; 16].into()),
            iv_prefix: [3; 4],
            counter: 0,
        };
        assert_eq!(mirror.open(&packet).as_deref(), Some(&b"hello"[..]));
    }
}
