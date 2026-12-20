//! The Hub side of the proxy: a TLS stand-in for the game's hub connection.
//!
//! Every frame passes through, but `smsg_do_join_instance` — the message that names the PU shard — is rewritten to point the
//! client at our UDP listen address. The original address and port are remembered in `Shared::shard`, and the UDP proxy
//! reaches the real shard through them.
//!
//! Towards the game the proxy shows the `--cert`/`--key` certificate (the client trusts it, placed in the folder the game
//! reads); towards the real hub it verifies the hub's certificate against the OS root store and the `--ca` certificates,
//! the hub's self-signed certificate being accepted when one of them names it.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::hub_messages::{Envelope, MatchMakerUpdate};
use prost::Message;
use ring::signature::{UnparsedPublicKey, VerificationAlgorithm};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig, SignatureScheme,
};
use tokio::{
    io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::{Shared, Stats};

const FRAME_HEADER_LEN: usize = 8;
const FRAME_MAGIC: u32 = 0xDEAD_BEEF;
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const JOIN_KEY: &str = "smsg_do_join_instance";

/// The TLS the proxy shows to the game, from `cert` (its chain) and `key`.
pub(crate) fn server_config(
    cert: &Path,
    key: &Path,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, String> {
    let bytes = std::fs::read(cert).map_err(|e| format!("read {}: {e}", cert.display()))?;
    let chain: Vec<CertificateDer> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let private =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("read {}: {e}", key.display()))?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(chain, private)
            .map_err(|e| format!("TLS certificate: {e}"))?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

/// The TLS the proxy uses towards the real hub and endpoint.
///
/// The hub presents a self-signed X.509 v1 certificate that webpki will not parse, so a certificate named by one of the
/// `ca` paths is accepted outright (its handshake signature is still checked against the certificate's own key).
/// Everything else is verified the normal way against the OS roots and the `ca` certificates.
pub(crate) fn client_config(ca: &[PathBuf], alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        roots
            .add(cert)
            .map_err(|e| format!("OS root certificate: {e}"))?;
    }
    let mut pins = Vec::new();
    for path in ca {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        for cert in CertificateDer::pem_slice_iter(&bytes) {
            let cert = cert.map_err(|e| format!("parse {}: {e}", path.display()))?;
            pins.push(cert.as_ref().to_vec());
            roots
                .add(cert.clone())
                .map_err(|e| format!("CA certificate {}: {e}", path.display()))?;
        }
    }
    let webpki = WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| format!("webpki verifier: {e}"))?;
    let verifier = Arc::new(PinnedServerVerifier { pins, webpki });
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Verifies the hub's certificate.
///
/// The hub presents a self-signed X.509 v1 certificate that webpki will not parse, so a certificate named by `--ca` is
/// accepted outright and its handshake signature is checked against its own key with ring; everything else falls back to
/// webpki against the OS and `--ca` roots.
#[derive(Debug)]
struct PinnedServerVerifier {
    pins: Vec<Vec<u8>>,
    webpki: Arc<WebPkiServerVerifier>,
}

impl PinnedServerVerifier {
    /// `true` when the end-entity or an intermediate is one of the `--ca` certificates.
    fn pinned(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> bool {
        self.pins
            .iter()
            .any(|pin| pin.as_slice() == end_entity.as_ref())
            || intermediates.iter().any(|certificate| {
                self.pins
                    .iter()
                    .any(|pin| pin.as_slice() == certificate.as_ref())
            })
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.pinned(end_entity, intermediates) {
            return Ok(ServerCertVerified::assertion());
        }
        self.webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss.scheme, dss.signature())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss.scheme, dss.signature())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// Verifies a TLS handshake signature made by `cert`, using `ring`.
fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    signature: &[u8],
) -> Result<HandshakeSignatureValid, Error> {
    let key = public_key_material(cert.as_ref()).ok_or_else(|| {
        Error::General("the certificate carries no public key we can read".to_string())
    })?;
    match UnparsedPublicKey::new(signature_algorithm(scheme), key).verify(message, signature) {
        Ok(()) => Ok(HandshakeSignatureValid::assertion()),
        Err(_) => Err(Error::General(
            "the handshake signature does not verify".to_string(),
        )),
    }
}

/// The `ring` public-key algorithm for a TLS signature scheme.
fn signature_algorithm(scheme: SignatureScheme) -> &'static dyn VerificationAlgorithm {
    use ring::signature as rsa;
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => &rsa::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &rsa::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &rsa::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::RSA_PSS_SHA256 => &rsa::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &rsa::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &rsa::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &rsa::ECDSA_P256_SHA256_FIXED,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &rsa::ECDSA_P384_SHA384_FIXED,
        SignatureScheme::ED25519 => &rsa::ED25519,
        _ => &rsa::RSA_PKCS1_2048_8192_SHA256,
    }
}

/// The public-key material of an X.509 certificate, for `ring::signature::UnparsedPublicKey`.
///
/// The ASN.1 is walked by hand: webpki will not parse the hub's X.509 v1 certificate, so there is no other way to reach
/// its public key. For every algorithm ring verifies (RSA, ECDSA, Ed25519) the material is the `subjectPublicKeyInfo`'s
/// BIT STRING contents minus the leading "unused bits" octet — an RSA `RSAPublicKey`, an uncompressed EC point, or a
/// 32-byte Ed25519 key.
fn public_key_material(certificate: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (_, tbs_start, _) = read_tlv(certificate, 0)?;
    // tbsCertificate ::= SEQUENCE { ... }
    let (tbs_tag, fields_start, _) = read_tlv(certificate, tbs_start)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut cursor = fields_start;
    // [0] EXPLICIT version DEFAULT v1 — present only when the version is not v1.
    if let Some((tag, _, end)) = read_tlv(certificate, cursor) {
        if tag == 0xa0 {
            cursor = end;
        }
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        cursor = read_tlv(certificate, cursor).map(|(_, _, end)| end)?;
    }
    // subjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey }.
    let (spki_tag, spki_content, _) = read_tlv(certificate, cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    // Skip the AlgorithmIdentifier (the first field of the SPKI).
    let (_, _, algorithm_next) = read_tlv(certificate, spki_content)?;
    // subjectPublicKey ::= BIT STRING — its contents are the key material.
    let (bit_tag, bit_content, bit_end) = read_tlv(certificate, algorithm_next)?;
    if bit_tag != 0x03 {
        return None;
    }
    // Drop the "unused bits" octet; it must be zero for a whole-octet key.
    if *certificate.get(bit_content)? != 0 {
        return None;
    }
    Some(&certificate[bit_content + 1..bit_end])
}

/// Reads one ASN.1 TLV at `offset`, returning `(tag, content_start, next)` as absolute indices into `der`.
fn read_tlv(der: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    let tag = *der.get(offset)?;
    let first = *der.get(offset + 1)?;
    let (length, length_octets) = if first & 0x80 == 0 {
        (first as usize, 1)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 8 {
            return None;
        }
        let body = der.get(offset + 2..offset + 2 + count)?;
        let mut value = 0usize;
        for byte in body {
            value = value
                .checked_shl(8)
                .and_then(|v| v.checked_add(*byte as usize))?;
        }
        (value, 1 + count)
    };
    let content_start = offset + 1 + length_octets;
    let next = content_start.checked_add(length)?;
    if next > der.len() {
        return None;
    }
    Some((tag, content_start, next))
}

/// The addresses of `address` (`host:port`), the IPv6 ones first: a host with an AAAA record is reached over IPv6, and one
/// without keeps its IPv4 addresses. The resolver's order is kept inside each family.
pub(crate) async fn resolve_preferring_ipv6(address: &str) -> std::io::Result<Vec<SocketAddr>> {
    let mut candidates: Vec<SocketAddr> = tokio::net::lookup_host(address).await?.collect();
    candidates.sort_by_key(|candidate| !candidate.ip().to_canonical().is_ipv6());
    Ok(candidates)
}

/// Connects to `address` over IPv6 when the host has an AAAA record, falling back to its IPv4 addresses when there is none
/// or the IPv6 connect fails.
pub(crate) async fn connect_preferring_ipv6(address: &str) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{address}: no address"),
    );
    for candidate in resolve_preferring_ipv6(address).await? {
        match TcpStream::connect(candidate).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// A TLS accept error, with what it most likely means when the client simply went away: a client that does not trust the
/// certificate it was shown closes the connection without a word.
pub(crate) fn tls_failure(error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        format!("{error} (the client closed during the handshake: it most likely does not trust the proxy's certificate)")
    } else {
        error.to_string()
    }
}

/// The host part of a `host:port` address, for the TLS name.
pub(crate) fn host_of(address: &str) -> String {
    address
        .rsplit_once(':')
        .map_or_else(|| address.to_string(), |(host, _)| host.to_string())
}

/// The negotiated version, cipher suite and ALPN of a finished handshake, for the debug log.
pub(crate) fn tls_summary(state: &rustls::CommonState) -> String {
    let version = state
        .protocol_version()
        .and_then(|version| version.as_str())
        .unwrap_or("unknown");
    let cipher = state
        .negotiated_cipher_suite()
        .and_then(|suite: rustls::SupportedCipherSuite| suite.suite().as_str())
        .unwrap_or("unknown");
    let alpn = state
        .alpn_protocol()
        .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
        .unwrap_or_else(|| "none".to_string());
    format!("{version} {cipher} alpn {alpn}")
}

/// The first eight bytes of the SHA-256 of a certificate, for the debug log.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    digest
        .as_ref()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The hub to relay to, and the TLS towards both sides.
#[derive(Clone)]
pub struct Upstream {
    hub: String,
    name: ServerName<'static>,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
}

impl Upstream {
    pub fn new(hub: String, cert: &Path, key: &Path, ca: &[PathBuf]) -> Result<Self, String> {
        Ok(Self {
            name: ServerName::try_from(host_of(&hub))
                .map_err(|e| format!("hub host {}: {e}", host_of(&hub)))?,
            acceptor: TlsAcceptor::from(server_config(cert, key, &[])?),
            connector: TlsConnector::from(client_config(ca, &[])?),
            hub,
        })
    }
}

/// Relays each connection to `listener` to the hub, rewriting the shard address the join names.
pub async fn serve(
    listener: TcpListener,
    upstream: Upstream,
    shared: Arc<Shared>,
) -> Result<(), String> {
    let Upstream {
        hub,
        name,
        acceptor,
        connector,
    } = upstream;
    let listen = listener
        .local_addr()
        .map_err(|e| format!("hub address: {e}"))?;
    shared.note(format!("hub proxy: {listen} -> {hub}")).await;
    loop {
        let (socket, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("hub accept: {e}"))?;
        let (acceptor, connector, name, hub, shared) = (
            acceptor.clone(),
            connector.clone(),
            name.clone(),
            hub.clone(),
            shared.clone(),
        );
        tokio::spawn(async move {
            let _open = shared.open.clone();
            shared.debug(|| format!("hub {peer}: accepted")).await;
            shared.debug_first_bytes("hub", peer, &socket).await;
            let tls = match acceptor.accept(socket).await {
                Ok(tls) => {
                    shared
                        .debug(|| {
                            format!(
                                "hub {peer}: client tls ok: {}",
                                tls_summary(tls.get_ref().1)
                            )
                        })
                        .await;
                    tls
                }
                Err(error) => {
                    shared
                        .note(format!("hub {peer}: tls: {}", tls_failure(&error)))
                        .await;
                    return;
                }
            };
            shared
                .debug(|| format!("hub {peer}: connecting to {hub}"))
                .await;
            let mut hub_addrs = None;
            let tcp = match connect_preferring_ipv6(&hub).await {
                Ok(tcp) => {
                    if let Ok(actual) = tcp.peer_addr() {
                        shared
                            .debug(|| format!("hub {peer}: connected to {actual}"))
                            .await;
                        hub_addrs = tcp.local_addr().ok().map(|local| (local, actual));
                    }
                    tcp
                }
                Err(error) => {
                    shared.note(format!("hub {peer}: connect: {error}")).await;
                    return;
                }
            };
            shared
                .debug(|| format!("hub {peer}: tls handshake to {hub}"))
                .await;
            let upstream = match connector.connect(name, tcp).await {
                Ok(upstream) => {
                    let certificate = upstream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|chain| chain.first())
                        .map(|certificate| fingerprint(certificate.as_ref()))
                        .unwrap_or_else(|| "no certificate".to_string());
                    shared
                        .debug(|| {
                            format!(
                                "hub {peer}: hub tls ok: {}, certificate {certificate}",
                                tls_summary(upstream.get_ref().1)
                            )
                        })
                        .await;
                    upstream
                }
                Err(error) => {
                    shared
                        .note(format!("hub {peer}: tls to hub: {error}"))
                        .await;
                    return;
                }
            };
            let port = match hub_addrs {
                Some((local, real)) => {
                    shared
                        .pcap_connection(local, real, crate::Transport::Tcp)
                        .await
                }
                None => 0,
            };
            let upstream = shared.pcap_tap(upstream, port);
            let outcome = relay(tls, upstream, shared.clone(), peer).await;
            match outcome {
                Ok(()) => shared.debug(|| format!("hub {peer}: relay done")).await,
                Err(error) => shared.note(format!("hub {peer}: {error}")).await,
            }
        });
    }
}

async fn relay<C, U>(
    client: C,
    upstream: U,
    shared: Arc<Shared>,
    peer: SocketAddr,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client_read, client_write) = split(client);
    let (upstream_read, upstream_write) = split(upstream);
    let (client_to_upstream, upstream_to_client) = tokio::join!(
        pump(
            client_read,
            upstream_write,
            shared.clone(),
            peer,
            "C>U",
            false
        ),
        pump(upstream_read, client_write, shared, peer, "U>C", true),
    );
    client_to_upstream?;
    upstream_to_client
}

/// Reads frames from `from` and forwards them to `to`. When `rewrite` is set (the hub-to-client direction), a
/// `smsg_do_join_instance` gets its shard address replaced by the proxy's own. The combined pcap records the bytes under the TLS
/// layer on the upstream side (see `Shared::pcap_tap`).
async fn pump<R, W>(
    from: R,
    to: W,
    shared: Arc<Shared>,
    peer: SocketAddr,
    direction: &'static str,
    rewrite: bool,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut from = from;
    let mut to = to;
    let mut frames = 0u64;
    let mut bytes = 0u64;
    loop {
        let frame = match read_frame(&mut from).await? {
            Next::Frame(frame) => frame,
            Next::End(reason) => {
                shared.debug(|| format!("hub {peer}: {direction} closed, {reason}: {frames} frames, {bytes} bytes")).await;
                // Pass the close on, so the other side does not sit open until its own idle timeout.
                let _ = to.shutdown().await;
                return Ok(());
            }
        };
        Stats::add(&shared.stats.hub_frames, 1);
        Stats::add(&shared.stats.hub_bytes, frame.len());
        if let Some(envelope) = frame.get(8..) {
            match Envelope::decode(envelope) {
                Ok(envelope) => {
                    shared
                        .debug(|| {
                            format!(
                                "hub {peer}: {direction} {len} bytes, {key}",
                                len = frame.len(),
                                key = envelope.key
                            )
                        })
                        .await
                }
                Err(error) => {
                    shared
                        .debug(|| {
                            format!(
                                "hub {peer}: {direction} {len} bytes, {error}",
                                len = frame.len()
                            )
                        })
                        .await
                }
            }
        }
        let out = if rewrite {
            rewrite_frame(&frame, &shared).await.unwrap_or(frame)
        } else {
            frame
        };
        to.write_all(&out)
            .await
            .map_err(|e| format!("write: {e}"))?;
        to.flush().await.map_err(|e| format!("flush: {e}"))?;
        frames += 1;
        bytes += out.len() as u64;
    }
}

/// What `read_frame` found: a frame, or the way the stream ended.
enum Next {
    Frame(Vec<u8>),
    End(&'static str),
}

/// One `[u32 LE length][u32 LE 0xDEADBEEF][envelope]` frame, header and body together, or how the stream ended.
async fn read_frame<R: AsyncRead + Unpin>(from: &mut R) -> Result<Next, String> {
    let mut head = [0u8; FRAME_HEADER_LEN];
    // The first byte on its own tells a close between frames from a cut inside one.
    match from.read(&mut head[..1]).await {
        Ok(0) => return Ok(Next::End("closed cleanly between frames")),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(Next::End(
                "connection dropped without a TLS close_notify, between frames",
            ))
        }
        Err(e) => return Err(format!("read: {e}")),
    }
    match from.read_exact(&mut head[1..]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(Next::End("cut inside a frame header"))
        }
        Err(e) => return Err(format!("read: {e}")),
    }
    let length = u32::from_le_bytes(head[..4].try_into().unwrap()) as usize;
    if u32::from_le_bytes(head[4..].try_into().unwrap()) != FRAME_MAGIC || length > MAX_FRAME_BYTES
    {
        return Err("a hub frame that is not one".into());
    }
    let mut body = vec![0u8; length];
    match from.read_exact(&mut body).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(Next::End("cut inside a frame body"))
        }
        Err(e) => return Err(format!("read: {e}")),
    }
    let mut frame = head.to_vec();
    frame.extend_from_slice(&body);
    Ok(Next::Frame(frame))
}

/// The rewritten frame when it is a join naming a shard, else `None` to pass the frame through as it is.
async fn rewrite_frame(frame: &[u8], shared: &Shared) -> Option<Vec<u8>> {
    let body = frame.get(8..)?;
    let Ok(envelope) = Envelope::decode(body) else {
        shared
            .note("hub: a frame we cannot decode, passed as it is".into())
            .await;
        return None;
    };
    if envelope.key != JOIN_KEY {
        return None;
    }
    let Ok(update) = MatchMakerUpdate::decode(envelope.payload.as_slice()) else {
        shared
            .note("hub: a join we cannot decode, passed as it is".into())
            .await;
        return None;
    };
    let original = format!("{}:{}", update.game_ip, update.game_port);
    let payload = rewrite_join(
        &envelope.payload,
        &shared.listen.ip().to_string(),
        shared.listen.port(),
    );
    shared.set_shard(original).await;
    let envelope = Envelope {
        key: envelope.key,
        payload,
        id: envelope.id,
    };
    let mut out = (envelope.encoded_len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
    out.extend_from_slice(&envelope.encode_to_vec());
    Some(out)
}

/// The big-endian-less varint of `value`.
pub(crate) fn varint(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut value = value;
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// Reads a varint at `at`; the value, and the index just past it.
pub(crate) fn varint_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut index = at;
    loop {
        let byte = *bytes.get(index)?;
        index += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, index));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Where the value of a field with `wire` type, starting at `value_start`, ends.
pub(crate) fn field_extent(payload: &[u8], wire: u64, value_start: usize) -> Option<usize> {
    match wire {
        0 => varint_at(payload, value_start).map(|(_, end)| end),
        1 => (value_start + 8 <= payload.len()).then_some(value_start + 8),
        2 => varint_at(payload, value_start).and_then(|(length, after)| {
            let length = usize::try_from(length).ok()?;
            (after + length <= payload.len()).then_some(after + length)
        }),
        5 => (value_start + 4 <= payload.len()).then_some(value_start + 4),
        _ => None,
    }
}

/// Replaces the values of `game_ip` (field 3) and `game_port` (field 4) in the encoded `MatchMakerUpdate`, keeping every
/// other field byte for byte, and adding the two when they are out.
fn rewrite_join(payload: &[u8], ip: &str, port: u16) -> Vec<u8> {
    let ip = ip.as_bytes();
    let mut out = Vec::with_capacity(payload.len());
    let mut cursor = 0usize;
    let mut saw_ip = false;
    let mut saw_port = false;
    while cursor < payload.len() {
        let Some((tag, value_start)) = varint_at(payload, cursor) else {
            break;
        };
        let (field, wire) = (tag >> 3, tag & 7);
        let Some(value_end) = field_extent(payload, wire, value_start) else {
            break;
        };
        match field {
            3 if wire == 2 => {
                saw_ip = true;
                let mut tag = varint((3u64 << 3) | 2);
                tag.extend_from_slice(&varint(ip.len() as u64));
                out.extend_from_slice(&tag);
                out.extend_from_slice(ip);
            }
            4 if wire == 0 => {
                saw_port = true;
                out.extend_from_slice(&varint(4u64 << 3));
                out.extend_from_slice(&varint(port as u64));
            }
            _ => out.extend_from_slice(&payload[cursor..value_end]),
        }
        cursor = value_end;
    }
    if !saw_ip {
        let mut tag = varint((3u64 << 3) | 2);
        tag.extend_from_slice(&varint(ip.len() as u64));
        out.extend_from_slice(&tag);
        out.extend_from_slice(ip);
    }
    if !saw_port {
        out.extend_from_slice(&varint(4u64 << 3));
        out.extend_from_slice(&varint(port as u64));
    }
    out
}

const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;

/// A cursor over bytes that never panics: every read is checked.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    /// A block prefixed by a one-byte length.
    fn block8(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u8()?);
        self.take(length)
    }
    /// A block prefixed by a two-byte length.
    fn block16(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }
}

/// A one-line summary of a TLS ClientHello at the start of `bytes` (what a client offers: versions, cipher suites,
/// extensions, SNI and ALPN), for the debug log. `None` when the bytes are not a ClientHello.
pub(crate) fn describe_client_hello(bytes: &[u8]) -> Option<String> {
    let mut record = Cursor(bytes);
    if record.u8()? != TLS_HANDSHAKE {
        return None;
    }
    let record_version = record.u16()?;
    let declared = usize::from(record.u16()?);
    let available = record.0.len().min(declared);
    let mut hello = Cursor(&record.0[..available]);
    if hello.u8()? != TLS_CLIENT_HELLO {
        return None;
    }
    hello.take(3)?; // handshake length
    let client_version = hello.u16()?;
    hello.take(32)?; // random
    let session = hello.block8()?.len();
    let suites: Vec<String> = hello
        .block16()?
        .chunks_exact(2)
        .map(|suite| format!("{:02x}{:02x}", suite[0], suite[1]))
        .collect();
    hello.block8()?; // compression
    let mut summary = format!(
        "ClientHello record {record_version:#06x} hello {client_version:#06x} session id {session} B, {} suites [{}]",
        suites.len(),
        suites.join(" ")
    );
    if available < declared {
        summary.push_str(&format!(", truncated ({available} of {declared} B)"));
    }
    let mut extensions = Cursor(hello.block16().unwrap_or(&[]));
    let mut types = Vec::new();
    let (mut sni, mut alpn, mut versions) = (None, Vec::new(), Vec::new());
    while let (Some(kind), Some(data)) = (extensions.u16(), extensions.block16()) {
        types.push(kind.to_string());
        let mut data = Cursor(data);
        match kind {
            EXT_SERVER_NAME => {
                let mut list = Cursor(data.block16().unwrap_or(&[]));
                list.u8();
                sni = list
                    .block16()
                    .map(|name| String::from_utf8_lossy(name).into_owned());
            }
            EXT_ALPN => {
                let mut list = Cursor(data.block16().unwrap_or(&[]));
                while let Some(protocol) = list.block8() {
                    alpn.push(String::from_utf8_lossy(protocol).into_owned());
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let mut list = Cursor(data.block8().unwrap_or(&[]));
                while let Some(version) = list.u16() {
                    versions.push(format!("{version:#06x}"));
                }
            }
            _ => {}
        }
    }
    summary.push_str(&format!(
        ", extensions [{}], SNI {}, ALPN [{}], versions [{}]",
        types.join(" "),
        sni.as_deref().unwrap_or("none"),
        alpn.join(" "),
        versions.join(" ")
    ));
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn varint_round_trips() {
        for value in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let bytes = varint(value);
            let (back, at) = varint_at(&bytes, 0).unwrap();
            assert_eq!(back, value);
            assert_eq!(at, bytes.len());
        }
    }

    #[test]
    fn rewrite_replaces_the_shard() {
        let update = MatchMakerUpdate {
            group_id: "grp".into(),
            status: 1,
            game_ip: "10.1.2.3".into(),
            game_port: 40091,
            game_location: 7,
            target_shard_id: "shard".into(),
            ..Default::default()
        };
        let payload = update.encode_to_vec();
        let out = rewrite_join(&payload, "127.0.0.1", 9999);
        let back = MatchMakerUpdate::decode(out.as_slice()).unwrap();
        assert_eq!(back.game_ip, "127.0.0.1");
        assert_eq!(back.game_port, 9999);
        assert_eq!(back.group_id, "grp");
        assert_eq!(back.status, 1);
        assert_eq!(back.game_location, 7);
        assert_eq!(back.target_shard_id, "shard");
    }

    #[test]
    fn rewrite_keeps_unknown_fields() {
        let update = MatchMakerUpdate {
            game_ip: "10.1.2.3".into(),
            game_port: 40091,
            ..Default::default()
        };
        let mut payload = update.encode_to_vec();
        // Field 8, wire type 2, one byte: not in the schema the proxy knows.
        payload.extend_from_slice(&[0x42, 0x01, 0x2a]);
        let out = rewrite_join(&payload, "127.0.0.1", 9999);
        assert!(out.ends_with(&[0x42, 0x01, 0x2a]));
        let back = MatchMakerUpdate::decode(out.as_slice()).unwrap();
        assert_eq!(back.game_ip, "127.0.0.1");
    }

    #[test]
    fn rewrite_adds_missing_fields() {
        let out = rewrite_join(b"", "127.0.0.1", 40091);
        let back = MatchMakerUpdate::decode(out.as_slice()).unwrap();
        assert_eq!(back.game_ip, "127.0.0.1");
        assert_eq!(back.game_port, 40091);
    }

    /// Throwaway certificates made for these tests (see `tests/fixtures/README.md`).
    const FIXTURE_SERVER_CERT: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/server.crt");
    const FIXTURE_SERVER_KEY: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/server.key");
    const FIXTURE_CLIENT_CERT: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/client.crt");

    #[test]
    fn read_tlv_handles_short_and_long_lengths() {
        // SHORT: an INTEGER of three bytes, then an ENUMERATED of one.
        let der = [0x02, 0x03, 0x01, 0x02, 0x03, 0x05, 0x01, 0x07];
        assert_eq!(read_tlv(&der, 0), Some((0x02, 2, 5)));
        assert_eq!(read_tlv(&der, 5), Some((0x05, 7, 8)));
        // LONG: a BIT STRING whose two-octet length names 256 content bytes.
        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend_from_slice(&[0u8; 256]);
        assert_eq!(read_tlv(&long, 0), Some((0x04, 4, 260)));
        // Truncated: the length runs past the end.
        assert_eq!(read_tlv(&[0x02, 0x05, 0x01], 0), None);
    }

    #[test]
    fn public_key_material_of_a_real_certificate() {
        let bytes = std::fs::read(FIXTURE_SERVER_CERT).expect("test server certificate");
        let cert = CertificateDer::pem_slice_iter(&bytes)
            .next()
            .expect("one certificate")
            .expect("parses");
        let key = public_key_material(cert.as_ref()).expect("key material");
        // An RSA key is an `RSAPublicKey`: SEQUENCE { modulus INTEGER, exponent INTEGER }.
        let (tag, content_start, _) = read_tlv(key, 0).expect("an RSAPublicKey SEQUENCE");
        assert_eq!(tag, 0x30);
        let (modulus_tag, _, modulus_next) = read_tlv(key, content_start).expect("a modulus");
        assert_eq!(modulus_tag, 0x02);
        let (exponent_tag, _, exponent_next) = read_tlv(key, modulus_next).expect("an exponent");
        assert_eq!(exponent_tag, 0x02);
        assert_eq!(exponent_next, key.len(), "nothing follows the exponent");
    }

    #[test]
    fn pinned_verifier_accepts_only_a_named_certificate() {
        let read_cert = |path: &str| {
            let bytes = std::fs::read(path).expect("a certificate");
            CertificateDer::pem_slice_iter(&bytes)
                .next()
                .expect("one certificate")
                .expect("parses")
        };
        let pin = read_cert(FIXTURE_SERVER_CERT);
        let other = read_cert(FIXTURE_CLIENT_CERT);
        let mut roots = RootCertStore::empty();
        roots.add(pin.clone()).expect("a root");
        let verifier = PinnedServerVerifier {
            pins: vec![pin.as_ref().to_vec()],
            webpki: WebPkiServerVerifier::builder(Arc::new(roots))
                .build()
                .expect("a webpki verifier"),
        };
        assert!(verifier.pinned(&pin, &[]));
        assert!(!verifier.pinned(&other, &[]));
        // A named intermediate also counts.
        assert!(verifier.pinned(&other, std::slice::from_ref(&pin)));
    }

    #[test]
    fn ring_verifies_a_signature_against_the_extracted_key() {
        use ring::signature as rsa;
        use ring::signature::RsaKeyPair;
        use rustls::pki_types::{pem::PemObject, PrivateKeyDer};

        let crt = std::fs::read(FIXTURE_SERVER_CERT).expect("test server certificate");
        let key = std::fs::read(FIXTURE_SERVER_KEY).expect("test server key");
        let cert = CertificateDer::pem_slice_iter(&crt)
            .next()
            .expect("one certificate")
            .expect("parses");
        let key_material = public_key_material(cert.as_ref()).expect("key material");

        let key_pair = RsaKeyPair::from_pkcs8(
            PrivateKeyDer::from_pem_slice(&key)
                .expect("a key")
                .secret_der(),
        )
        .expect("a key pair");
        let message = b"the hub signed this handshake";
        let mut signature = vec![0u8; 256];
        key_pair
            .sign(
                &rsa::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                message,
                &mut signature,
            )
            .expect("a signature");

        // Exactly the check `verify_signature` performs against the hand-extracted key material.
        let ok = UnparsedPublicKey::new(&rsa::RSA_PKCS1_2048_8192_SHA256, key_material)
            .verify(message, &signature);
        assert!(ok.is_ok());
        // A different message must not verify.
        let wrong = UnparsedPublicKey::new(&rsa::RSA_PKCS1_2048_8192_SHA256, key_material)
            .verify(b"tampered", &signature)
            .is_ok();
        assert!(!wrong);
    }

    #[tokio::test]
    async fn a_host_is_resolved_with_its_ipv6_addresses_first() {
        // Literal addresses resolve to themselves, so the order is the sort's.
        let addresses = resolve_preferring_ipv6("[::1]:443").await.unwrap();
        assert!(addresses[0].is_ipv6());
        let addresses = resolve_preferring_ipv6("127.0.0.1:443").await.unwrap();
        assert_eq!(addresses.len(), 1);
        assert!(addresses[0].is_ipv4());
        // `localhost` has both on most systems; whatever it has, no IPv4 address comes before an IPv6 one.
        let addresses = resolve_preferring_ipv6("localhost:443").await.unwrap();
        let first_v4 = addresses
            .iter()
            .position(SocketAddr::is_ipv4)
            .unwrap_or(addresses.len());
        assert!(addresses[first_v4..].iter().all(SocketAddr::is_ipv4));
    }

    #[test]
    fn describes_a_client_hello() {
        // The game's own hello as logged (64 bytes): record 0x0301, hello 0x0303, no session id, 15 suites asked for but cut.
        let bytes = to_bytes("16030100820100007e0303122aee11898aebfe22146b69183ee422c5a9c0c852589644cb6707fd433d8b3f00001ecca9cca8c02bc02fc02cc030c009c013c00a");
        let summary = describe_client_hello(&bytes);
        // Cut inside the suites, so it is not a full hello yet.
        assert!(summary.is_none());
        // A whole small hello with SNI and ALPN.
        let mut body = vec![0x03, 0x03];
        body.extend([0u8; 32]);
        body.push(0); // session id
        body.extend([0x00, 0x04, 0xc0, 0x30, 0xcc, 0xa8]); // two suites
        body.extend([0x01, 0x00]); // compression
        let mut extensions = Vec::new();
        let sni = b"hub.example";
        let mut name = vec![0u8];
        name.extend((sni.len() as u16).to_be_bytes());
        name.extend(sni);
        let mut list = (name.len() as u16).to_be_bytes().to_vec();
        list.extend(name);
        extensions.extend([0x00, 0x00]);
        extensions.extend((list.len() as u16).to_be_bytes());
        extensions.extend(list);
        extensions.extend([0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut hello = vec![
            TLS_CLIENT_HELLO,
            0,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        hello.extend(body);
        let mut record = vec![TLS_HANDSHAKE, 0x03, 0x01];
        record.extend((hello.len() as u16).to_be_bytes());
        record.extend(hello);
        let summary = describe_client_hello(&record).unwrap();
        assert!(summary.contains("2 suites [c030 cca8]"), "{summary}");
        assert!(summary.contains("SNI hub.example"), "{summary}");
        assert!(summary.contains("ALPN [h2]"), "{summary}");
        assert_eq!(describe_client_hello(b"GET / HTTP/1.1"), None);
    }

    fn to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }
}
