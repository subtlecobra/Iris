//! A single combined pcap of what the proxy sees: the hub and endpoint connections as TCP, the shard channel as UDP. Each
//! record is a synthetic raw IP packet carrying the bytes, so the file opens in Wireshark.
//!
//! The file is a pcapng when its name says so (`.pcapng`, `.pcapng.zst`), and then names the Iris version that wrote it;
//! else it is a classic pcap, which has no place for that.
//!
//! The hub and the endpoint are recorded under their TLS layer: a [`Tap`] on the proxy's side of the connection to the real
//! server copies every byte read and written, so the TCP payload is the whole decrypted stream (hub frames with their
//! headers, the endpoint's HTTP/2 frames). Each connection gets a three-way handshake, data segments with sequence and
//! acknowledgement numbers that follow the bytes sent, and a FIN close, so Wireshark tracks the stream and "Follow TCP
//! Stream" works.
//!
//! The shard channel is UDP, one datagram per decrypted message body.
//!
//! The server side is the real destination the proxy connected to, and the client side the local address and port the
//! proxy used to reach it (the interface that routes to the internet, not the loopback the game talks to).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::oneshot;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};

const MAGIC: u32 = 0xA1_B2_C3_D4;
const PCAP_VERSION: [u16; 2] = [2, 4];
const SNAP_LEN: u32 = 65_535;
/// The file name extension that makes the file a pcapng, before the one for zstd when there is one.
const PCAPNG_EXTENSION: &str = "pcapng";
const PCAPNG_VERSION: [u16; 2] = [1, 0];
const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1A_2B_3C_4D;
const PCAPNG_SECTION_HEADER: u32 = 0x0A_0D_0D_0A;
const PCAPNG_INTERFACE: u32 = 1;
const PCAPNG_PACKET: u32 = 6;
/// The length of a section that is still being written.
const PCAPNG_LENGTH_UNKNOWN: u64 = u64::MAX;
/// The section header's option for the application that wrote it, and the end of the options.
const PCAPNG_OPTION_APPLICATION: u16 = 4;
const PCAPNG_OPTIONS_END: [u8; 4] = [0; 4];
/// The only interface of the file.
const PCAPNG_INTERFACE_ID: u32 = 0;
/// A block's type and its length, which is there twice.
const PCAPNG_BLOCK_FRAME_LEN: usize = 12;
const PCAPNG_ALIGNMENT: usize = 4;
const MICROS_PER_SECOND: u64 = 1_000_000;
/// What the pcapng names as the application that wrote it.
const APPLICATION: &str = concat!("Iris ", env!("CARGO_PKG_VERSION"));
/// The file name extension that makes the pcap zstd-compressed.
const COMPRESSED_EXTENSION: &str = "zst";
/// The zstd level of each frame: fast enough to run in the writer task, about a third of the original size on the shard's traffic.
const ZSTD_LEVEL: i32 = 3;
const LINKTYPE_RAW: u32 = 101; // Raw IP: the version nibble tells IPv4 from IPv6
/// Identifies one connection in the file (0 is none).
pub type Flow = u32;
const FIRST_FLOW: Flow = 1;
const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const TCP_HEADER_LEN: usize = 20;
const IP_TTL: u8 = 64;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
const IPV4_DONT_FRAGMENT: u8 = 0x40;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_WINDOW: u16 = 65_535;
/// The largest TCP payload of one segment (an Ethernet MTU of 1500 less the IPv4 and TCP headers).
const TCP_MSS: usize = 1_460;
/// The TCP option the handshake carries: kind 2 (MSS), length 4, `TCP_MSS`.
const TCP_OPTION_MSS: [u8; 4] = [2, 4, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xff) as u8];
/// Initial sequence numbers are spread from the flow id by these multipliers, so each connection and side differs.
const CLIENT_ISN_STEP: u32 = 0x9E37_79B1;
const SERVER_ISN_STEP: u32 = 0x85EB_CA77;
const SERVER_ISN_BASE: u32 = 0x1000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Pcap,
    PcapNg,
}

impl Format {
    /// The format the name of the file asks for.
    fn of(path: &Path) -> Self {
        let plain = if is_compressed(path) {
            path.with_extension("")
        } else {
            path.to_path_buf()
        };
        if plain.extension().is_some_and(|e| e == PCAPNG_EXTENSION) {
            Format::PcapNg
        } else {
            Format::Pcap
        }
    }

    /// What the file starts with.
    fn header(self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Format::Pcap => {
                out.extend_from_slice(&MAGIC.to_le_bytes());
                PCAP_VERSION
                    .iter()
                    .for_each(|part| out.extend_from_slice(&part.to_le_bytes()));
                out.extend_from_slice(&0u32.to_le_bytes()); // time zone
                out.extend_from_slice(&0u32.to_le_bytes()); // timestamp accuracy
                out.extend_from_slice(&SNAP_LEN.to_le_bytes());
                out.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
            }
            Format::PcapNg => {
                let mut section = PCAPNG_BYTE_ORDER_MAGIC.to_le_bytes().to_vec();
                PCAPNG_VERSION
                    .iter()
                    .for_each(|part| section.extend_from_slice(&part.to_le_bytes()));
                section.extend_from_slice(&PCAPNG_LENGTH_UNKNOWN.to_le_bytes());
                section.extend_from_slice(&PCAPNG_OPTION_APPLICATION.to_le_bytes());
                section.extend_from_slice(&(APPLICATION.len() as u16).to_le_bytes());
                section.extend_from_slice(APPLICATION.as_bytes());
                pad(&mut section);
                section.extend_from_slice(&PCAPNG_OPTIONS_END);
                put_block(&mut out, PCAPNG_SECTION_HEADER, &[&section]);
                // The link type's upper half is the block's reserved field. Timestamps are microseconds by default.
                let interface = [LINKTYPE_RAW.to_le_bytes(), SNAP_LEN.to_le_bytes()].concat();
                put_block(&mut out, PCAPNG_INTERFACE, &[&interface]);
            }
        }
        out
    }

    /// Appends `packet`, seen at `(seconds, microseconds)`, as one record.
    fn put_record(self, out: &mut Vec<u8>, (sec, usec): (u32, u32), packet: &[u8]) {
        let length = (packet.len() as u32).to_le_bytes();
        match self {
            Format::Pcap => {
                out.extend_from_slice(&sec.to_le_bytes());
                out.extend_from_slice(&usec.to_le_bytes());
                out.extend_from_slice(&length);
                out.extend_from_slice(&length);
                out.extend_from_slice(packet);
            }
            Format::PcapNg => {
                let time = u64::from(sec) * MICROS_PER_SECOND + u64::from(usec);
                let head = [
                    PCAPNG_INTERFACE_ID.to_le_bytes(),
                    ((time >> u32::BITS) as u32).to_le_bytes(),
                    (time as u32).to_le_bytes(),
                    length,
                    length,
                ]
                .concat();
                put_block(out, PCAPNG_PACKET, &[&head, packet]);
            }
        }
    }
}

/// Appends a pcapng block of `kind` whose body is `parts` one after another, padded.
fn put_block(out: &mut Vec<u8>, kind: u32, parts: &[&[u8]]) {
    let body: usize = parts.iter().map(|part| part.len()).sum();
    let length = (PCAPNG_BLOCK_FRAME_LEN + body.next_multiple_of(PCAPNG_ALIGNMENT)) as u32;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    parts.iter().for_each(|part| out.extend_from_slice(part));
    out.resize(
        out.len() + body.next_multiple_of(PCAPNG_ALIGNMENT) - body,
        0,
    );
    out.extend_from_slice(&length.to_le_bytes());
}

/// Fills `bytes` with zeros to the alignment of a pcapng.
fn pad(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(PCAPNG_ALIGNMENT), 0);
}

fn is_compressed(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == COMPRESSED_EXTENSION)
}

/// What a connection carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// One datagram per message.
    Udp,
    /// A byte stream with a handshake and a close.
    Tcp,
}

/// The next sequence number each side of a TCP connection sends.
struct TcpState {
    client: u32,
    server: u32,
}

struct Connection {
    client: SocketAddr,
    server: SocketAddr,
    tcp: Option<TcpState>,
    /// The IPv4 identification of the next packet.
    ip_id: u16,
}

struct Inner {
    file: tokio::fs::File,
    /// Records not yet written to the file, and how many bytes they must reach to be written.
    pending: Vec<u8>,
    threshold: usize,
    format: Format,
    /// Each write is one zstd frame.
    compressed: bool,
    flows: HashMap<Flow, Connection>,
}

/// What the writer task is asked to do, in the order the proxy's tasks sent it.
enum Command {
    Connect {
        flow: Flow,
        client: SocketAddr,
        server: SocketAddr,
        transport: Transport,
    },
    Write {
        flow: Flow,
        to_client: bool,
        payload: Vec<u8>,
    },
    Close(Flow),
    /// Write what is pending now and answer when it is on disk.
    Flush(oneshot::Sender<()>),
}

/// A best-effort pcap writer, shared across the proxy's tasks. The file is written by one task fed through a channel, so
/// a [`Tap`] can record from inside a poll.
pub struct Pcap {
    commands: mpsc::UnboundedSender<Command>,
    next_flow: AtomicU32,
}

impl Pcap {
    /// Opens `path`, writing the file header of the format its name asks for. A path ending in `.zst` is written as a sequence of zstd frames, one per
    /// write of the pending records (so one per `threshold` bytes): the frames follow one another into a single valid
    /// zstd stream that Wireshark and `zstd -d` read as one pcap, and all but the last frame survive a crash.
    pub async fn open(path: &Path, threshold: usize) -> Result<Self, String> {
        let compressed = is_compressed(path);
        let format = Format::of(path);
        let mut file = tokio::fs::File::create(path)
            .await
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut global = format.header();
        if compressed {
            global = compress(&global).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        file.write_all(&global)
            .await
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.flush()
            .await
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let (commands, mut receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut inner = Inner {
                file,
                pending: Vec::new(),
                threshold,
                format,
                compressed,
                flows: HashMap::new(),
            };
            while let Some(command) = receiver.recv().await {
                match command {
                    Command::Connect {
                        flow,
                        client,
                        server,
                        transport,
                    } => inner.connect(flow, client, server, transport).await,
                    Command::Write {
                        flow,
                        to_client,
                        payload,
                    } => inner.write(flow, to_client, &payload).await,
                    Command::Close(flow) => inner.close(flow).await,
                    Command::Flush(done) => {
                        inner.flush().await;
                        let _ = done.send(());
                    }
                }
            }
        });
        Ok(Self {
            commands,
            next_flow: AtomicU32::new(FIRST_FLOW),
        })
    }

    /// A fresh flow for a new connection from the proxy's `client` address to the real `server` (the hub, the endpoint, or
    /// one joined shard). A TCP connection starts with its handshake.
    pub async fn connection(
        &self,
        client: SocketAddr,
        server: SocketAddr,
        transport: Transport,
    ) -> Flow {
        let flow = self
            .next_flow
            .fetch_add(1, Ordering::Relaxed)
            .max(FIRST_FLOW);
        let _ = self.commands.send(Command::Connect {
            flow,
            client,
            server,
            transport,
        });
        flow
    }

    /// One message carrying `payload`, sent by the client when `to_client` is false and by the server when it is true.
    pub async fn write(&self, flow: Flow, to_client: bool, payload: &[u8]) {
        self.record(flow, to_client, payload);
    }

    /// The same as [`Pcap::write`], without waiting: for a tap inside a poll.
    fn record(&self, flow: Flow, to_client: bool, payload: &[u8]) {
        let _ = self.commands.send(Command::Write {
            flow,
            to_client,
            payload: payload.to_vec(),
        });
    }

    /// The end of a connection: a TCP one closes with FINs, and the flow is forgotten.
    pub async fn close(&self, flow: Flow) {
        self.end(flow);
    }

    /// The same as [`Pcap::close`], without waiting: for a tap being dropped.
    fn end(&self, flow: Flow) {
        let _ = self.commands.send(Command::Close(flow));
    }

    /// Waits until everything sent so far is in the file.
    pub async fn flush(&self) {
        let (done, wait) = oneshot::channel();
        if self.commands.send(Command::Flush(done)).is_ok() {
            let _ = wait.await;
        }
    }
}

impl Inner {
    /// Adds `packets` as records with the current time to the pending bytes, and writes them out once they reach the
    /// threshold.
    async fn emit(&mut self, packets: &[Vec<u8>]) {
        let time = now();
        for packet in packets {
            self.format.put_record(&mut self.pending, time, packet);
        }
        if self.pending.len() >= self.threshold {
            self.flush().await;
        }
    }

    /// Writes the pending records to the file.
    async fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        if self.compressed {
            match compress(&self.pending) {
                Ok(frame) => {
                    let _ = self.file.write_all(&frame).await;
                }
                Err(error) => eprintln!("iris: pcap: zstd: {error}"),
            }
        } else {
            let _ = self.file.write_all(&self.pending).await;
        }
        let _ = self.file.flush().await;
        self.pending.clear();
    }

    async fn connect(
        &mut self,
        flow: Flow,
        client: SocketAddr,
        server: SocketAddr,
        transport: Transport,
    ) {
        let server = SocketAddr::new(server.ip().to_canonical(), server.port());
        let client = SocketAddr::new(client.ip().to_canonical(), client.port());
        let tcp = match transport {
            Transport::Udp => None,
            Transport::Tcp => Some(TcpState {
                client: flow.wrapping_mul(CLIENT_ISN_STEP),
                server: flow
                    .wrapping_mul(SERVER_ISN_STEP)
                    .wrapping_add(SERVER_ISN_BASE),
            }),
        };
        self.flows.insert(
            flow,
            Connection {
                client,
                server,
                tcp,
                ip_id: 1,
            },
        );
        if self.flows[&flow].tcp.is_some() {
            let packets = handshake(self, flow);
            self.emit(&packets).await;
        }
    }

    async fn write(&mut self, flow: Flow, to_client: bool, payload: &[u8]) {
        let packets = match self.flows.get(&flow) {
            None => return,
            Some(connection) if connection.tcp.is_some() => {
                segments(self, flow, to_client, payload)
            }
            Some(_) => {
                let Some(connection) = self.flows.get_mut(&flow) else {
                    return;
                };
                let (src, dst) = ends(connection, to_client);
                vec![datagram(src, dst, payload)]
            }
        };
        self.emit(&packets).await;
    }

    async fn close(&mut self, flow: Flow) {
        let Some(connection) = self.flows.get(&flow) else {
            return;
        };
        let packets = if connection.tcp.is_some() {
            finish(self, flow)
        } else {
            Vec::new()
        };
        self.flows.remove(&flow);
        self.emit(&packets).await;
    }
}

/// A stream that records the bytes passing through it into the pcap: what is read is from the server, what is written is
/// from the client. Put on the proxy's side of a TLS connection to the real server, it records everything under the TLS
/// layer exactly as it went over the wire, however the reads and writes were cut.
pub struct Tap<S> {
    inner: S,
    pcap: Option<(Arc<Pcap>, Flow)>,
}

impl<S> Tap<S> {
    /// `stream`, recording into `pcap` on `flow` (nothing is recorded when either is missing).
    pub fn new(stream: S, pcap: Option<Arc<Pcap>>, flow: Flow) -> Self {
        Self {
            inner: stream,
            pcap: pcap.filter(|_| flow != 0).map(|pcap| (pcap, flow)),
        }
    }
}

/// The flow ends with the stream itself, so nothing read from it can come after the close and be lost.
impl<S> Drop for Tap<S> {
    fn drop(&mut self) {
        if let Some((pcap, flow)) = &self.pcap {
            pcap.end(*flow);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some((pcap, flow))) = (&result, &self.pcap) {
            let read = &buf.filled()[before..];
            if !read.is_empty() {
                pcap.record(*flow, true, read);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let (Poll::Ready(Ok(written)), Some((pcap, flow))) = (&result, &self.pcap) {
            if *written > 0 {
                pcap.record(*flow, false, &buf[..*written]);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The `(source, destination)` of a packet on `flow`.
/// One complete zstd frame holding `bytes`.
fn compress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(bytes, ZSTD_LEVEL)
}

fn ends(flow: &Connection, to_client: bool) -> (SocketAddr, SocketAddr) {
    if to_client {
        (flow.server, flow.client)
    } else {
        (flow.client, flow.server)
    }
}

/// One TCP packet of the flow `port`, from the client or the server, advancing nothing: the caller moves the sequence numbers.
fn tcp_packet(
    flow: &mut Connection,
    to_client: bool,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let (src, dst) = ends(flow, to_client);
    let state = flow.tcp.as_ref().expect("a TCP flow");
    let (seq, ack) = if to_client {
        (state.server, state.client)
    } else {
        (state.client, state.server)
    };
    // A SYN from the client acknowledges nothing yet.
    let ack = if flags & TCP_ACK == 0 { 0 } else { ack };
    let id = flow.ip_id;
    flow.ip_id = flow.ip_id.wrapping_add(1);
    let mut segment = Vec::with_capacity(TCP_HEADER_LEN + options.len() + payload.len());
    segment.extend_from_slice(&src.port().to_be_bytes());
    segment.extend_from_slice(&dst.port().to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push((((TCP_HEADER_LEN + options.len()) / 4) as u8) << 4);
    segment.push(flags);
    segment.extend_from_slice(&TCP_WINDOW.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
    segment.extend_from_slice(options);
    segment.extend_from_slice(payload);
    ip_packet(
        src.ip(),
        dst.ip(),
        PROTOCOL_TCP,
        id,
        segment,
        TCP_HEADER_LEN - 4,
    )
}

/// The three-way handshake of the flow `port`; the sequence numbers end one past their SYNs.
fn handshake(inner: &mut Inner, port: Flow) -> Vec<Vec<u8>> {
    let flow = inner.flows.get_mut(&port).expect("the flow was just made");
    let mut packets = vec![tcp_packet(flow, false, TCP_SYN, &TCP_OPTION_MSS, &[])];
    advance(flow, false, 1);
    packets.push(tcp_packet(
        flow,
        true,
        TCP_SYN | TCP_ACK,
        &TCP_OPTION_MSS,
        &[],
    ));
    advance(flow, true, 1);
    packets.push(tcp_packet(flow, false, TCP_ACK, &[], &[]));
    packets
}

/// `payload` as TCP segments of at most `TCP_MSS` bytes, the last one pushing.
fn segments(inner: &mut Inner, port: Flow, to_client: bool, payload: &[u8]) -> Vec<Vec<u8>> {
    let Some(flow) = inner.flows.get_mut(&port) else {
        return Vec::new();
    };
    let mut packets = Vec::new();
    let mut chunks = payload.chunks(TCP_MSS).peekable();
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() {
            TCP_PSH | TCP_ACK
        } else {
            TCP_ACK
        };
        packets.push(tcp_packet(flow, to_client, flags, &[], chunk));
        advance(flow, to_client, chunk.len() as u32);
    }
    packets
}

/// The close: the client's FIN, the server's ACK and FIN, and the client's last ACK.
fn finish(inner: &mut Inner, port: Flow) -> Vec<Vec<u8>> {
    let Some(flow) = inner.flows.get_mut(&port) else {
        return Vec::new();
    };
    let mut packets = vec![tcp_packet(flow, false, TCP_FIN | TCP_ACK, &[], &[])];
    advance(flow, false, 1);
    packets.push(tcp_packet(flow, true, TCP_FIN | TCP_ACK, &[], &[]));
    advance(flow, true, 1);
    packets.push(tcp_packet(flow, false, TCP_ACK, &[], &[]));
    packets
}

/// Moves the sequence number of the sender (the server when `to_client`) forward by `count` bytes.
fn advance(flow: &mut Connection, to_client: bool, count: u32) {
    if let Some(state) = flow.tcp.as_mut() {
        let seq = if to_client {
            &mut state.server
        } else {
            &mut state.client
        };
        *seq = seq.wrapping_add(count);
    }
}

/// The current time as `(seconds, microseconds)` since the Unix epoch.
fn now() -> (u32, u32) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (now.as_secs() as u32, now.subsec_micros())
}

/// A raw IP packet carrying a UDP datagram of `payload`, from `src` to `dst` (both of the same family).
fn datagram(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN.saturating_add(payload.len());
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src.port().to_be_bytes());
    udp.extend_from_slice(&dst.port().to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    ip_packet(src.ip(), dst.ip(), PROTOCOL_UDP, 0, udp, UDP_HEADER_LEN - 2)
}

/// `segment` (a UDP datagram or TCP segment, its checksum field zero at `checksum_at`) inside an IP header, with the
/// checksum filled from the pseudo header. `src` and `dst` are of the same family.
fn ip_packet(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    id: u16,
    mut segment: Vec<u8>,
    checksum_at: usize,
) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(IPV6_HEADER_LEN + segment.len());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, protocol]);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => return Vec::new(),
    }
    pseudo.extend_from_slice(&segment);
    let checksum = match (internet_checksum(&pseudo), protocol) {
        // A zero UDP checksum means none was computed, so a computed zero is sent as all ones.
        (0, PROTOCOL_UDP) => 0xffff,
        (value, _) => value,
    };
    segment[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
    let mut out = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut ip = [0u8; IPV4_HEADER_LEN];
            ip[0] = 0x45; // version 4, header length 5
            ip[2..4].copy_from_slice(&((IPV4_HEADER_LEN + segment.len()) as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&id.to_be_bytes());
            ip[6] = IPV4_DONT_FRAGMENT;
            ip[8] = IP_TTL;
            ip[9] = protocol;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            ipv4_checksum(&mut ip);
            out.extend_from_slice(&ip);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut ip = [0u8; IPV6_HEADER_LEN];
            ip[0] = 0x60; // version 6
            ip[4..6].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            ip[6] = protocol;
            ip[7] = IP_TTL;
            ip[8..24].copy_from_slice(&src.octets());
            ip[24..40].copy_from_slice(&dst.octets());
            out.extend_from_slice(&ip);
        }
        _ => {}
    }
    out.extend_from_slice(&segment);
    out
}

/// The one's complement checksum of `bytes` (an odd last byte is padded with zero).
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for word in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Fills the IPv4 header checksum of `header` (the field is zeroed first).
fn ipv4_checksum(header: &mut [u8; IPV4_HEADER_LEN]) {
    header[10] = 0;
    header[11] = 0;
    let checksum = internet_checksum(header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_a_known_header() {
        // A header with every field zero checksums to 0x0000's complement of the sum of its words.
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[2] = 0;
        header[3] = 20; // total length 20
        ipv4_checksum(&mut header);
        // Re-summing the whole header (checksum included) must give 0xffff, i.e. the one's complement is 0.
        let mut sum: u32 = 0;
        for word in header.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }

    #[test]
    fn an_ipv6_packet_has_a_valid_udp_checksum() {
        let src: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let dst: SocketAddr = "[fd00::1]:10000".parse().unwrap();
        let packet = datagram(src, dst, b"abc");
        assert_eq!(packet[0] >> 4, 6);
        let udp = &packet[IPV6_HEADER_LEN..];
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[8..40]);
        pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, PROTOCOL_UDP]);
        pseudo.extend_from_slice(udp);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    /// The records of a pcap file, each as its raw IP packet.
    fn records(bytes: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut at = 24;
        while at + 16 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
            out.push(&bytes[at + 16..at + 16 + len]);
            at += 16 + len;
        }
        out
    }

    fn be32(bytes: &[u8]) -> u32 {
        u32::from_be_bytes(bytes[..4].try_into().unwrap())
    }

    #[tokio::test]
    async fn a_udp_flow_uses_the_real_server() {
        let path = std::env::temp_dir().join("iris-pcap-udp-test.pcap");
        let pcap = Pcap::open(&path, 0).await.unwrap();
        let server: SocketAddr = "203.0.113.7:64300".parse().unwrap();
        let local: SocketAddr = "192.168.1.2:45678".parse().unwrap();
        let port = pcap.connection(local, server, Transport::Udp).await;
        pcap.write(port, false, b"hello client to server").await;
        pcap.write(port, true, b"hello server to client").await;
        pcap.flush().await;
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(&bytes[0..4], &MAGIC.to_le_bytes());
        assert_eq!(
            u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            LINKTYPE_RAW
        );
        let packets = records(&bytes);
        assert_eq!(packets.len(), 2, "UDP has no handshake");
        assert_eq!(packets[0][9], PROTOCOL_UDP);
        assert_eq!(packets[0].len(), 20 + 8 + b"hello client to server".len());
        assert_eq!(&packets[0][16..20], &[203, 0, 113, 7]);
        assert_eq!(u16::from_be_bytes([packets[0][22], packets[0][23]]), 64300);
        // The client side is the proxy's own address and port.
        assert_eq!(&packets[0][12..16], &[192, 168, 1, 2]);
        assert_eq!(u16::from_be_bytes([packets[0][20], packets[0][21]]), 45678);
        assert_eq!(&packets[1][12..16], &[203, 0, 113, 7]);
        assert_eq!(u16::from_be_bytes([packets[1][20], packets[1][21]]), 64300);
    }

    #[test]
    fn the_name_chooses_the_format() {
        for (name, format) in [
            ("a.pcap", Format::Pcap),
            ("a.pcap.zst", Format::Pcap),
            ("a", Format::Pcap),
            ("a.pcapng", Format::PcapNg),
            ("a.pcapng.zst", Format::PcapNg),
        ] {
            assert_eq!(Format::of(Path::new(name)), format, "{name}");
        }
    }

    #[tokio::test]
    async fn a_pcapng_names_the_version_and_holds_the_packets() {
        let path = std::env::temp_dir().join("iris-pcapng-test.pcapng");
        let pcap = Pcap::open(&path, 0).await.unwrap();
        let server: SocketAddr = "203.0.113.7:64300".parse().unwrap();
        let local: SocketAddr = "192.168.1.2:45678".parse().unwrap();
        let port = pcap.connection(local, server, Transport::Udp).await;
        // Lengths that need padding and that do not.
        let payloads: [&[u8]; 2] = [b"12345", b"1234"];
        for payload in payloads {
            pcap.write(port, true, payload).await;
        }
        pcap.flush().await;
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let le32 = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let mut blocks = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let length = le32(&rest[4..]) as usize;
            assert_eq!(length % PCAPNG_ALIGNMENT, 0);
            assert_eq!(le32(&rest[length - 4..]) as usize, length);
            blocks.push((le32(rest), &rest[8..length - 4]));
            rest = &rest[length..];
        }
        let kinds: Vec<_> = blocks.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(
            kinds,
            [
                PCAPNG_SECTION_HEADER,
                PCAPNG_INTERFACE,
                PCAPNG_PACKET,
                PCAPNG_PACKET
            ]
        );
        let version = format!("Iris {}", env!("CARGO_PKG_VERSION"));
        assert_eq!(&blocks[0].1[20..20 + version.len()], version.as_bytes());
        for ((_, block), payload) in blocks[2..].iter().zip(payloads) {
            let length = le32(&block[12..]) as usize;
            assert_eq!(length, IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len());
            assert!(block[20..20 + length].ends_with(payload));
        }
    }

    /// How many zstd frames `bytes` holds (each starts with the zstd magic number).
    fn zstd_frames(bytes: &[u8]) -> usize {
        const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
        bytes
            .windows(ZSTD_MAGIC.len())
            .filter(|w| *w == ZSTD_MAGIC)
            .count()
    }

    #[tokio::test]
    async fn a_zst_pcap_is_one_stream_of_frames_that_decodes_to_the_same_records() {
        let path = std::env::temp_dir().join("iris-pcap-zst-test.pcap.zst");
        // A threshold of 0 writes each record as its own frame.
        let pcap = Pcap::open(&path, 0).await.unwrap();
        let server: SocketAddr = "203.0.113.7:64300".parse().unwrap();
        let local: SocketAddr = "192.168.1.2:45678".parse().unwrap();
        let port = pcap.connection(local, server, Transport::Udp).await;
        pcap.write(port, false, b"first datagram").await;
        pcap.write(port, true, b"second datagram").await;
        pcap.flush().await;
        let compressed = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        // The global header and each of the two records are a frame.
        assert_eq!(zstd_frames(&compressed), 3);
        let bytes = zstd::stream::decode_all(compressed.as_slice()).unwrap();
        assert_eq!(&bytes[0..4], &MAGIC.to_le_bytes());
        let packets = records(&bytes);
        assert_eq!(packets.len(), 2);
        assert_eq!(&packets[0][28..], b"first datagram");
        assert_eq!(&packets[1][28..], b"second datagram");
    }

    #[tokio::test]
    async fn a_tcp_flow_has_a_handshake_tracked_numbers_and_a_close() {
        let path = std::env::temp_dir().join("iris-pcap-tcp-test.pcap");
        let pcap = Pcap::open(&path, 0).await.unwrap();
        let server: SocketAddr = "203.0.113.9:8000".parse().unwrap();
        let local: SocketAddr = "192.168.1.2:45140".parse().unwrap();
        let port = pcap.connection(local, server, Transport::Tcp).await;
        let big = vec![7u8; TCP_MSS * 2 + 10];
        pcap.write(port, false, &big).await;
        pcap.write(port, true, b"reply").await;
        pcap.close(port).await;
        pcap.write(port, false, b"after close").await;
        pcap.flush().await;
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let packets = records(&bytes);
        // SYN, SYN-ACK, ACK, 3 segments, 1 reply, FIN, ACK+FIN, ACK; nothing after the close.
        assert_eq!(packets.len(), 3 + 3 + 1 + 3);
        let tcp = |packet: &[u8]| packet[IPV4_HEADER_LEN..].to_vec();
        let flags = |packet: &[u8]| tcp(packet)[13];
        assert_eq!(flags(packets[0]), TCP_SYN);
        assert_eq!(flags(packets[1]), TCP_SYN | TCP_ACK);
        assert_eq!(flags(packets[2]), TCP_ACK);
        // The server port is the real one, and the client's is the flow's.
        assert_eq!(
            u16::from_be_bytes([tcp(packets[0])[2], tcp(packets[0])[3]]),
            8000
        );
        assert_eq!(&packets[0][16..20], &[203, 0, 113, 9]);
        assert_eq!(&packets[0][12..16], &[192, 168, 1, 2]);
        assert_eq!(
            u16::from_be_bytes([tcp(packets[0])[0], tcp(packets[0])[1]]),
            45140
        );
        let (c_isn, s_isn) = (be32(&tcp(packets[0])[4..]), be32(&tcp(packets[1])[4..]));
        assert_eq!(be32(&tcp(packets[1])[8..]), c_isn.wrapping_add(1));
        // Data segments: contiguous sequence numbers, the last one pushing, acks on the server's next byte.
        let (a, b, c) = (tcp(packets[3]), tcp(packets[4]), tcp(packets[5]));
        assert_eq!(be32(&a[4..]), c_isn.wrapping_add(1));
        assert_eq!(be32(&b[4..]), c_isn.wrapping_add(1 + TCP_MSS as u32));
        assert_eq!(be32(&c[4..]), c_isn.wrapping_add(1 + 2 * TCP_MSS as u32));
        assert_eq!(a[13], TCP_ACK);
        assert_eq!(c[13], TCP_PSH | TCP_ACK);
        assert_eq!(be32(&a[8..]), s_isn.wrapping_add(1));
        // The reply acknowledges all the client sent.
        let reply = tcp(packets[6]);
        assert_eq!(be32(&reply[4..]), s_isn.wrapping_add(1));
        assert_eq!(be32(&reply[8..]), c_isn.wrapping_add(1 + big.len() as u32));
        assert_eq!(flags(packets[7]) & TCP_FIN, TCP_FIN);
        // Every TCP checksum verifies.
        for packet in &packets {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&packet[12..20]);
            pseudo.extend_from_slice(&[0, PROTOCOL_TCP]);
            pseudo.extend_from_slice(&((packet.len() - IPV4_HEADER_LEN) as u16).to_be_bytes());
            pseudo.extend_from_slice(&packet[IPV4_HEADER_LEN..]);
            assert_eq!(internet_checksum(&pseudo), 0);
        }
    }

    #[tokio::test]
    async fn a_tap_records_what_passes_in_both_directions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let path = std::env::temp_dir().join("iris-pcap-tap-test.pcap");
        let pcap = Arc::new(Pcap::open(&path, 0).await.unwrap());
        let local: SocketAddr = "192.168.1.2:45140".parse().unwrap();
        let server: SocketAddr = "203.0.113.9:8000".parse().unwrap();
        let flow = pcap.connection(local, server, Transport::Tcp).await;
        let (ours, mut theirs) = tokio::io::duplex(64);
        let mut tap = Tap::new(ours, Some(pcap.clone()), flow);
        tap.write_all(b"from the client").await.unwrap();
        let mut seen = [0u8; 15];
        theirs.read_exact(&mut seen).await.unwrap();
        theirs.write_all(b"from the server").await.unwrap();
        tap.read_exact(&mut seen).await.unwrap();
        pcap.flush().await;
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let packets = records(&bytes);
        // The handshake, then one segment each way.
        assert_eq!(packets.len(), 5);
        assert_eq!(
            &packets[3][IPV4_HEADER_LEN + TCP_HEADER_LEN..],
            b"from the client"
        );
        assert_eq!(
            &packets[4][IPV4_HEADER_LEN + TCP_HEADER_LEN..],
            b"from the server"
        );
    }
}
