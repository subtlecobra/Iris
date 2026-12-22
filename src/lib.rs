//! Iris: a man-in-the-middle for the game's hub and shard channels, to try a change of what the shard sends (or the
//! client does) without changing the shard.
//!
//! The shard channel: it stands in the Nub key exchange — the connect request and ack carry the public keys in plaintext, so
//! it swaps in its own and keeps one key set per side. Every encrypted packet is opened, its messages are shown to the
//! plugins (`plugin.rs`), and it is sealed again for the other side. No key log and no memory scan is needed, and it works for
//! the real client. Packets keep their sequence numbers, so acknowledgements and resends pass through
//! untouched; a message split over packets cannot be rewritten (it is passed as it is and noted in the log).
//!
//! The hub channel (`hub.rs`): it relays the game's TLS hub connection to the real hub and rewrites the join
//! (`smsg_do_join_instance`) to name the proxy's own shard-channel address, remembering the shard the hub actually named so
//! the UDP side can reach it.
//!
//! The endpoint channel (`endpoint.rs`, `address_swap.rs`): it relays the game's gRPC, and in what the game sends (its
//! analytics) puts the real shard's address back where the game names the proxy's. Plugins can change the responses.
//!
//! A plugin is usually a file of its own, written with the `iris-plugin` crate (`plugin-api`). The library is there for a program
//! that has plugins compiled in, which it offers to [`run`]. One that does more than run the proxy uses [`start`].
//!
//! ```no_run
//! use iris::plugin::{Actions, Message, Plugin, PluginKind};
//!
//! #[derive(serde::Deserialize)]
//! struct Config {
//!     id: u32,
//! }
//!
//! struct Announce(Config);
//!
//! impl Plugin for Announce {
//!     fn on_message(&mut self, message: &Message, actions: &mut Actions) {
//!         if message.id == self.0.id {
//!             actions.note(format!("{} bytes", message.payload.len()));
//!         }
//!     }
//! }
//!
//! fn main() -> Result<(), String> {
//!     let mut kinds = iris::plugins::bundled();
//!     kinds.push(PluginKind::new("announce", |config: Config| Ok(Announce(config))));
//!     iris::run(kinds)
//! }
//! ```

mod address_swap;
mod config;
mod curve;
mod endpoint;
mod grpc_body;
mod hub;
mod hub_messages;
mod nub;
mod pcap;
pub mod plugin;
mod plugin_file;
pub mod plugins;
mod supervised;
pub mod wire;

use std::{
    collections::HashMap,
    ffi::OsString,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use crate::{
    curve::{KeyPair, Point, KEY_LEN},
    nub::{
        derive_key, packet_crc, plaintext_body, Keys, CONNECT_ACK, CONNECT_REQUEST, DISCONNECT,
        DISCONNECT_ACK, FLAG_COMPRESSED, FLAG_ENCRYPTED, FLAG_PLAINTEXT, HEADER_LEN, MAGIC,
        MAX_BODY, PING, PONG, REPLICATION_ACK, REPLICATION_DATA,
    },
    plugin::{Direction, Outcome, PluginKind, Plugins, PluginsFile},
    wire::{split, to_hex, Reader},
};
use clap::{CommandFactory, FromArgMatches, Parser};
use pcap::{Flow as PcapFlow, Pcap, Transport};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Mutex,
    task::JoinSet,
    time::Instant,
};

const KEYS_PER_SIDE: usize = 3;
/// `[u32 0][u32 sequence][u32 last sequence]` in front of the messages of a ReplicationData packet.
const REPLICATION_HEADER_LEN: usize = 12;
const REQUEST_MAGIC_NORMAL: u32 = 0xdd3a_1ee5;
const REQUEST_MAGIC_EXTENDED: u32 = 0x794f_de53;
/// The extended request carries a 16-byte value after its service id.
const EXTENDED_VALUE_LEN: usize = 16;
const DATAGRAM_MAX: usize = 4096;
/// How often the file that names the plugins is checked for a change.
const PLUGINS_RELOAD: Duration = Duration::from_secs(1);
/// How many of a TCP client's first bytes the debug log shows, and how long it waits for them.
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;
const FIRST_BYTES_LEN: usize = 64;
/// How much of the first bytes is looked at to describe a TLS ClientHello.
const HELLO_PEEK_LEN: usize = 1024;
const FIRST_BYTES_WAIT: Duration = Duration::from_secs(2);
const LOG_PREVIEW_BYTES: usize = 48;
const SESSION_IDLE: Duration = Duration::from_secs(120);
/// How long a session stays after the first disconnect ack, so the resent disconnects and acks of the exchange still pass.
const DISCONNECT_GRACE: Duration = Duration::from_secs(2);
/// The page size the pcap's write threshold counts in.
const PAGE_SIZE: usize = 4096;
/// The default number of pages of records the pcap collects before it writes them.
const PCAP_MIN_PAGES: usize = 2048;
/// How often the traffic totals are printed.
const STATS_EVERY: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(
    version,
    about = "Relays a game client to a hub and a shard and shows the messages to plugins that can change them"
)]
struct Args {
    /// A configuration file (TOML): any of these options by its long name, and `[[plugins]]`. Options given here or in the
    /// environment come before it.
    #[arg(long, env = "IRIS_CONFIG")]
    config: Option<PathBuf>,
    /// The address to listen on for the client's shard channel.
    #[arg(long, default_value = "127.0.0.1:40091", env = "IRIS_LISTEN")]
    listen: SocketAddr,
    /// The shard's UDP address (`host:port`), for when no join has come through the hub yet.
    #[arg(long, env = "IRIS_SHARD")]
    shard: Option<String>,
    /// The hub to relay the game's hub connection to (`host:port`).
    #[arg(long, env = "IRIS_HUB")]
    hub: Option<String>,
    /// An address to listen on for the game's hub connection; repeat it to listen on several (IPv4 and IPv6). The first
    /// is the one the endpoint's assignment names to the game.
    #[arg(
        long,
        default_value = "127.0.0.1:8000",
        env = "IRIS_HUB_LISTEN",
        value_delimiter = ','
    )]
    hub_listen: Vec<SocketAddr>,
    /// The endpoint (gRPC) to relay the game's endpoint connection to (`host:port`).
    #[arg(long, env = "IRIS_ENDPOINT")]
    endpoint: Option<String>,
    /// An address to listen on for the game's endpoint (gRPC) connection; repeat it to listen on several.
    #[arg(
        long,
        default_value = "127.0.0.1:8443",
        env = "IRIS_ENDPOINT_LISTEN",
        value_delimiter = ','
    )]
    endpoint_listen: Vec<SocketAddr>,
    /// The certificate (and its chain) the hub connection towards the game uses.
    #[arg(long, env = "IRIS_CERT")]
    cert: Option<PathBuf>,
    /// The private key for `--cert`.
    #[arg(long, env = "IRIS_KEY")]
    key: Option<PathBuf>,
    /// A certificate the proxy trusts when it connects out — the hub's self-signed certificate and any CA — repeatable.
    #[arg(long, env = "IRIS_CA")]
    ca: Vec<PathBuf>,
    /// The plugins file (JSON): which plugins to use and their settings, reloaded when it changes. Used instead of the
    /// configuration file's `[[plugins]]`.
    #[arg(long, env = "IRIS_PLUGINS")]
    plugins: Option<PathBuf>,
    /// The folder with the plugins that are files of their own (`lib<name>.so`, on Windows `<name>.dll`). Their code runs as part
    /// of Iris. `plugins` beside the program when absent.
    #[arg(long, env = "IRIS_PLUGIN_DIR")]
    plugin_dir: Option<PathBuf>,
    /// Write every message seen to this file, one line each.
    #[arg(long, env = "IRIS_LOG")]
    log: Option<PathBuf>,
    /// Write the whole payload of each message to the log instead of its first bytes.
    #[arg(long)]
    full: bool,
    /// Verbose per-connection and per-packet debug lines, both directions.
    #[arg(long, env = "IRIS_DEBUG")]
    debug: bool,
    /// Write the decrypted protocol messages to this pcap file (one record per hub Envelope and per shard packet: its 8-byte header and plain body).
    /// A name ending in `.pcapng` (or `.pcapng.zst`) makes it a pcapng, which also names the Iris version; any other a classic pcap.
    /// A path ending in `.zst` is written as zstd frames, one per write (see `--pcap-min-pages`), readable while the proxy runs.
    #[arg(long, default_value = "iris.pcapng", env = "IRIS_PCAP")]
    pcap: PathBuf,
    /// Do not write the pcap.
    #[arg(long)]
    no_pcap: bool,
    /// The pcap is written to disk once this many pages (of 4096 bytes) of records are waiting, and when the proxy stops
    /// (Ctrl+C, SIGTERM, or on Windows its window closing). 0 writes every record as it comes, to follow the file live. With a `.zst` pcap each write is one
    /// compressed frame, so a small value costs compression ratio.
    #[arg(long, default_value_t = PCAP_MIN_PAGES, env = "IRIS_PCAP_MIN_PAGES")]
    pcap_min_pages: usize,
}

/// One client's two legs.
struct Session {
    /// The shard (`host:port`) this session relays to.
    shard: String,
    upstream: Arc<UdpSocket>,
    /// The task reading the shard's packets, to stop it when the session is replaced.
    task: Option<tokio::task::AbortHandle>,
    /// Our keys towards the shard (we are its client) and the keys we gave the shard's public ones.
    pairs: Vec<KeyPair>,
    /// Towards the client (we are the shard).
    toward_client: Option<Keys>,
    toward_shard: Option<Keys>,
    /// The connect request we sent the shard, and the ack we gave the client.
    request: Vec<u8>,
    ack: Option<Vec<u8>>,
    client_keys: Vec<Point>,
    /// This session's flow in the combined pcap (0 when there is none).
    pcap_port: PcapFlow,
    /// When the session ends, once a disconnect ack has passed (see `DISCONNECT_GRACE`).
    closing: Option<Instant>,
    queued: Queued,
}

/// Messages plugins made for each side of a session, framed, waiting for that side's next packet.
#[derive(Default)]
struct Queued {
    to_client: Vec<Vec<u8>>,
    to_server: Vec<Vec<u8>>,
}

impl Session {
    /// Starts the session's end when `packet` is a disconnect ack (see `closing_after`).
    fn note_disconnect(&mut self, packet: &[u8], now: Instant) {
        self.closing = closing_after(self.closing, packet[1], now);
    }
}

/// When a session ends after a packet of type `packet_type` passed at `now`: `DISCONNECT_GRACE` after the first disconnect
/// ack, an end already set staying as it is.
fn closing_after(closing: Option<Instant>, packet_type: u8, now: Instant) -> Option<Instant> {
    closing.or((packet_type == DISCONNECT_ACK).then(|| now + DISCONNECT_GRACE))
}

/// How long the shard reader waits for the next packet: until the session's end once a disconnect ack has passed, else
/// `SESSION_IDLE`.
fn session_wait(closing: Option<Instant>, now: Instant) -> Duration {
    closing.map_or(SESSION_IDLE, |end| end.saturating_duration_since(now))
}

/// Totals of what went through the proxy since the last stats line.
#[derive(Default)]
pub(crate) struct Stats {
    pub hub_frames: AtomicU64,
    pub hub_bytes: AtomicU64,
    pub endpoint_calls: AtomicU64,
    pub shard_packets: AtomicU64,
    pub shard_bytes: AtomicU64,
    pub messages: AtomicU64,
}

impl Stats {
    pub fn add(counter: &AtomicU64, amount: usize) {
        counter.fetch_add(amount as u64, Ordering::Relaxed);
    }

    /// The totals since the last call, as one line, and back to zero.
    fn take(&self) -> String {
        let read = |counter: &AtomicU64| counter.swap(0, Ordering::Relaxed);
        format!(
            "stats {}s: hub {} frames {} bytes, endpoint {} calls, shard {} packets {} bytes, {} messages",
            STATS_EVERY.as_secs(),
            read(&self.hub_frames),
            read(&self.hub_bytes),
            read(&self.endpoint_calls),
            read(&self.shard_packets),
            read(&self.shard_bytes),
            read(&self.messages)
        )
    }
}

struct Shared {
    stats: Stats,
    listener: Arc<UdpSocket>,
    listen: SocketAddr,
    /// Each hub and endpoint connection of the game holds one more of it while it is open.
    open: Arc<()>,
    /// The shard the hub last named, as `host:port`; the UDP proxy's upstream while there is one. A plain mutex, never held
    /// across an await, so the endpoint's request bodies can read it while they are polled.
    shard: std::sync::Mutex<Option<String>>,
    /// The `--shard` fallback, for when no join has come through the hub yet.
    fallback: Option<String>,
    sessions: Mutex<HashMap<SocketAddr, Arc<Mutex<Session>>>>,
    /// A plain mutex, never held across an await, so response bodies can use it while they are polled.
    plugins: std::sync::Mutex<Plugins>,
    log: Mutex<Option<tokio::fs::File>>,
    /// Takes the lines for the console.
    console: Box<dyn Fn(&str) + Send + Sync>,
    full: bool,
    /// Set with `--debug`: the verbose per-connection and per-packet lines.
    debug: bool,
    /// The combined pcap of decrypted protocol messages, when one is being written.
    pcap: Option<Arc<Pcap>>,
}

/// The body of a connect request cut at its three public keys: what is before them, and the keys.
fn request_parts(body: &[u8]) -> Option<(usize, Vec<Point>)> {
    let mut reader = Reader::new(body);
    let magic = reader.u32()?;
    let session = usize::try_from(reader.varint()?).ok()?;
    reader.take(session)?;
    match magic {
        REQUEST_MAGIC_NORMAL => {}
        REQUEST_MAGIC_EXTENDED => {
            let service = usize::try_from(reader.varint()?).ok()?;
            reader.take(service)?;
            reader.take(EXTENDED_VALUE_LEN)?;
        }
        _ => return None,
    }
    let start = reader.at;
    let keys = (0..KEYS_PER_SIDE)
        .map(|_| Point::parse(reader.take(KEY_LEN)?))
        .collect::<Option<Vec<_>>>()?;
    Some((start, keys))
}

/// Whether a session made for `session_shard` with the client's keys `session_keys` (empty before its first connect
/// request) is no longer the one a connect request with `request_keys` belongs to, now that the shard address is
/// `current_shard`: the client reuses its UDP port when it moves to another shard, so a new handshake on the same address
/// needs a new session (a new upstream and new keys), while a resent connect request (the same keys) keeps the old one.
fn session_is_stale(
    session_shard: &str,
    session_keys: &[Point],
    current_shard: &str,
    request_keys: &[Point],
) -> bool {
    session_shard != current_shard || (!session_keys.is_empty() && session_keys != request_keys)
}

/// The name of a protocol packet type, for the debug log.
fn packet_type(byte: u8) -> &'static str {
    match byte {
        CONNECT_REQUEST => "connect-request",
        CONNECT_ACK => "connect-ack",
        PING => "ping",
        PONG => "pong",
        DISCONNECT => "disconnect",
        DISCONNECT_ACK => "disconnect-ack",
        REPLICATION_DATA => "replication-data",
        REPLICATION_ACK => "replication-ack",
        _ => "unknown",
    }
}

/// The time of day (UTC) with milliseconds, to start every log line.
fn clock() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() % SECONDS_PER_DAY;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z",
        seconds / SECONDS_PER_HOUR,
        seconds % SECONDS_PER_HOUR / SECONDS_PER_MINUTE,
        seconds % SECONDS_PER_MINUTE,
        now.subsec_millis()
    )
}

fn plaintext_with_header(header: &[u8], body: &[u8]) -> Vec<u8> {
    [header, body, &packet_crc(header, body).to_le_bytes()].concat()
}

impl Shared {
    fn plugins(&self) -> std::sync::MutexGuard<'_, Plugins> {
        self.plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn note(&self, line: String) {
        self.emit(line).await;
    }

    /// A verbose line, shown only when `--debug` is set.
    async fn debug(&self, line: impl FnOnce() -> String) {
        if self.debug {
            self.emit(line()).await;
        }
    }

    /// The first bytes a new TCP client sent, for the debug log: only with `--debug`, and giving up after
    /// `FIRST_BYTES_WAIT` so a client that says nothing does not hold the connection back.
    pub async fn debug_first_bytes(
        &self,
        label: &str,
        peer: SocketAddr,
        socket: &tokio::net::TcpStream,
    ) {
        if !self.debug {
            return;
        }
        let mut first = [0u8; HELLO_PEEK_LEN];
        match tokio::time::timeout(FIRST_BYTES_WAIT, socket.peek(&mut first)).await {
            Ok(Ok(0)) => {
                self.debug(|| format!("{label} {peer}: the client closed before sending anything"))
                    .await
            }
            Ok(Ok(count)) => {
                let shown = count.min(FIRST_BYTES_LEN);
                self.debug(|| {
                    format!(
                        "{label} {peer}: first {count} bytes: {}",
                        to_hex(&first[..shown])
                    )
                })
                .await;
                if let Some(hello) = hub::describe_client_hello(&first[..count]) {
                    self.debug(|| format!("{label} {peer}: {hello}")).await;
                }
            }
            Ok(Err(error)) => {
                self.debug(|| format!("{label} {peer}: peek: {error}"))
                    .await
            }
            Err(_) => {
                self.debug(|| format!("{label} {peer}: nothing received in {FIRST_BYTES_WAIT:?}"))
                    .await
            }
        }
    }

    /// A line for every message seen: always in the `--log` file, on the console only with `--debug`.
    async fn message(&self, line: String) {
        self.write(line, self.debug).await;
    }

    async fn emit(&self, line: String) {
        self.write(line, true).await;
    }

    async fn write(&self, line: String, console: bool) {
        let line = format!("{} {line}", clock());
        if console {
            (self.console)(&line);
        }
        if let Some(file) = self.log.lock().await.as_mut() {
            use tokio::io::AsyncWriteExt;
            let _ = file.write_all(format!("{line}\n").as_bytes()).await;
        }
    }

    /// A fresh flow in the combined pcap for a new connection from the proxy's `local` address to the real `server`, or 0
    /// when there is none.
    pub async fn pcap_connection(
        &self,
        local: SocketAddr,
        server: SocketAddr,
        transport: Transport,
    ) -> PcapFlow {
        match &self.pcap {
            Some(pcap) => pcap.connection(local, server, transport).await,
            None => 0,
        }
    }

    /// `stream` (the proxy's side of a connection to the real server) recording everything under its TLS layer into the
    /// pcap on `flow`, which ends when the stream is dropped.
    pub fn pcap_tap<S>(&self, stream: S, flow: PcapFlow) -> pcap::Tap<S> {
        pcap::Tap::new(stream, self.pcap.clone(), flow)
    }

    /// The end of a pcap connection (a TCP one closes with its FINs); nothing when there is none.
    pub async fn pcap_close(&self, port: PcapFlow) {
        if port == 0 {
            return;
        }
        if let Some(pcap) = &self.pcap {
            pcap.close(port).await;
        }
    }

    /// One record in the combined pcap for a shard packet: its 8-byte header (the flags without compressed and
    /// encrypted, as the body is plain now) and then the plain `body`, when `port` names a connection and there is a pcap.
    async fn pcap_write(&self, port: PcapFlow, to_client: bool, packet: &[u8], body: &[u8]) {
        if port == 0 {
            return;
        }
        if let Some(pcap) = &self.pcap {
            let mut header: [u8; HEADER_LEN] = packet[..HEADER_LEN].try_into().unwrap_or_default();
            header[2] &= !(FLAG_COMPRESSED | FLAG_ENCRYPTED);
            pcap.write(port, to_client, &[&header[..], body].concat())
                .await;
        }
    }

    /// The shard the hub proxy last saw a join name, or the `--shard` fallback while there is none.
    async fn shard_address(&self) -> Result<String, String> {
        self.current_shard().or_else(|| self.fallback.clone()).ok_or_else(|| {
            "no shard address yet: waiting for the hub's smsg_do_join_instance (or pass --shard)".into()
        })
    }

    /// The shard the hub last named, if any.
    fn current_shard(&self) -> Option<String> {
        self.shard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Remembers the shard a join named, for the UDP proxy's upstream.
    async fn set_shard(&self, address: String) {
        *self
            .shard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(address.clone());
        self.note(format!("shard address {address}")).await;
    }

    async fn session_for(
        self: &Arc<Self>,
        client: SocketAddr,
    ) -> Result<Arc<Mutex<Session>>, String> {
        let shard = self.shard_address().await?;
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(&client) {
            return Ok(session.clone());
        }
        let upstream = connect_udp_preferring_ipv6(&shard).await?;
        // The pcap's server side is the shard's real address, as resolved by the connect, from the local address the system chose for it.
        let pcap_port = match (upstream.local_addr(), upstream.peer_addr()) {
            (Ok(local), Ok(real)) => self.pcap_connection(local, real, Transport::Udp).await,
            _ => 0,
        };
        let session = Arc::new(Mutex::new(Session {
            shard,
            upstream: Arc::new(upstream),
            task: None,
            pairs: (0..KEYS_PER_SIDE).map(|_| KeyPair::generate()).collect(),
            toward_client: None,
            toward_shard: None,
            request: Vec::new(),
            ack: None,
            client_keys: Vec::new(),
            pcap_port,
            closing: None,
            queued: Queued::default(),
        }));
        sessions.insert(client, session.clone());
        let (shared, task_session) = (self.clone(), session.clone());
        let task = tokio::spawn(async move { shared.from_shard(client, task_session).await });
        let shard = {
            let mut new = session.lock().await;
            new.task = Some(task.abort_handle());
            new.shard.clone()
        };
        self.note(format!("session for {client} -> {shard}")).await;
        Ok(session)
    }

    /// Ends `client`'s session when a connect request with `request_keys` starts a new handshake on it (see
    /// `session_is_stale`), so the next `session_for` makes a fresh one towards the current shard.
    async fn end_stale_session(
        &self,
        client: SocketAddr,
        request_keys: &[Point],
    ) -> Result<(), String> {
        let current = self.shard_address().await?;
        let Some(session) = self.sessions.lock().await.get(&client).cloned() else {
            return Ok(());
        };
        let (shard, task, pcap_port) = {
            let old = session.lock().await;
            if !session_is_stale(&old.shard, &old.client_keys, &current, request_keys) {
                return Ok(());
            }
            (old.shard.clone(), old.task.clone(), old.pcap_port)
        };
        if let Some(task) = task {
            task.abort();
        }
        self.remove_session(client, &session).await;
        self.pcap_close(pcap_port).await;
        self.note(format!(
            "session for {client} -> {shard} replaced: a new connect request (shard {current})"
        ))
        .await;
        Ok(())
    }

    /// Takes `session` out of the table and tells the plugins, unless another session has already taken its place for
    /// `client`.
    async fn remove_session(&self, client: SocketAddr, session: &Arc<Mutex<Session>>) {
        let mut sessions = self.sessions.lock().await;
        if sessions
            .get(&client)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(&client);
            let notes = self.plugins().session_ended(client);
            for line in notes {
                self.note(format!("plugin {line}")).await;
            }
        }
    }

    /// One datagram from the client.
    async fn from_client(
        self: &Arc<Self>,
        client: SocketAddr,
        packet: &[u8],
    ) -> Result<(), String> {
        if packet.len() < HEADER_LEN || packet[0] != MAGIC {
            self.debug(|| {
                format!(
                    "shard {client}: {len} bytes, not a protocol packet, dropped",
                    len = packet.len()
                )
            })
            .await;
            return Ok(());
        }
        Stats::add(&self.stats.shard_packets, 1);
        Stats::add(&self.stats.shard_bytes, packet.len());
        self.debug(|| {
            format!(
                "shard {client}: C>S {len} bytes, {ty} flags {flags:#04x}",
                len = packet.len(),
                ty = packet_type(packet[1]),
                flags = packet[2]
            )
        })
        .await;
        if packet[1] == CONNECT_REQUEST && packet[2] & FLAG_PLAINTEXT != 0 {
            let Some(body) = plaintext_body(packet) else {
                return Ok(());
            };
            let Some((start, keys)) = request_parts(body) else {
                return Err("a connect request we cannot read".into());
            };
            self.end_stale_session(client, &keys).await?;
            let session = self.session_for(client).await?;
            let mut session = session.lock().await;
            let upstream = session.upstream.clone();
            if session.request.is_empty() {
                let mut ours = body[..start].to_vec();
                for pair in &session.pairs {
                    ours.extend_from_slice(&pair.public.encode());
                }
                ours.extend_from_slice(&body[start + KEY_LEN * KEYS_PER_SIDE..]);
                session.request = plaintext_with_header(&packet[..HEADER_LEN], &ours);
                session.client_keys = keys;
                self.debug(|| format!("shard {client}: connect request, the proxy's {KEYS_PER_SIDE} keys swapped in")).await;
            }
            upstream
                .send(&session.request)
                .await
                .map_err(|e| format!("send: {e}"))?;
            return Ok(());
        }
        // A resent disconnect or ack after its session ended must not open a new one towards the shard.
        if matches!(packet[1], DISCONNECT | DISCONNECT_ACK)
            && !self.sessions.lock().await.contains_key(&client)
        {
            self.debug(|| {
                format!(
                    "shard {client}: {} without a session, dropped",
                    packet_type(packet[1])
                )
            })
            .await;
            return Ok(());
        }
        let session = self.session_for(client).await?;
        let mut session = session.lock().await;
        session.note_disconnect(packet, Instant::now());
        let upstream = session.upstream.clone();
        if packet[2] & FLAG_ENCRYPTED == 0 {
            if let Some(body) = plaintext_body(packet) {
                self.pcap_write(session.pcap_port, false, packet, body)
                    .await;
            }
            upstream
                .send(packet)
                .await
                .map_err(|e| format!("send: {e}"))?;
            return Ok(());
        }
        let Some(plain) = session
            .toward_client
            .as_ref()
            .and_then(|keys| keys.open(packet))
        else {
            self.note(format!("C>S packet {} bytes did not open", packet.len()))
                .await;
            return Ok(());
        };
        self.pcap_write(session.pcap_port, false, packet, &plain)
            .await;
        let rewritten = self
            .rewrite(
                client,
                Direction::ToServer,
                packet,
                plain,
                &mut session.queued,
            )
            .await;
        if let Some(keys) = session.toward_shard.as_mut() {
            upstream
                .send(&keys.seal(rewritten.0, &rewritten.1))
                .await
                .map_err(|e| format!("send: {e}"))?;
        }
        Ok(())
    }

    /// Everything the shard sends to one client.
    async fn from_shard(self: Arc<Self>, client: SocketAddr, session: Arc<Mutex<Session>>) {
        let upstream = session.lock().await.upstream.clone();
        let mut buffer = [0u8; DATAGRAM_MAX];
        loop {
            let wait = session_wait(session.lock().await.closing, Instant::now());
            let length = match tokio::time::timeout(wait, upstream.recv(&mut buffer)).await {
                Ok(Ok(length)) => length,
                _ => break,
            };
            let packet = &buffer[..length];
            if let Err(error) = self.shard_packet(client, &session, packet).await {
                self.note(format!("S>C {error}")).await;
            }
        }
        self.remove_session(client, &session).await;
        let (pcap_port, disconnected) = {
            let session = session.lock().await;
            (session.pcap_port, session.closing.is_some())
        };
        self.pcap_close(pcap_port).await;
        let reason = if disconnected { "disconnected" } else { "idle" };
        self.note(format!("session for {client} ended ({reason})"))
            .await;
    }

    async fn shard_packet(
        &self,
        client: SocketAddr,
        session: &Arc<Mutex<Session>>,
        packet: &[u8],
    ) -> Result<(), String> {
        if packet.len() < HEADER_LEN || packet[0] != MAGIC {
            self.debug(|| {
                format!(
                    "shard {client}: {len} bytes, not a protocol packet, dropped",
                    len = packet.len()
                )
            })
            .await;
            return Ok(());
        }
        Stats::add(&self.stats.shard_packets, 1);
        Stats::add(&self.stats.shard_bytes, packet.len());
        self.debug(|| {
            format!(
                "shard {client}: S>C {len} bytes, {ty} flags {flags:#04x}",
                len = packet.len(),
                ty = packet_type(packet[1]),
                flags = packet[2]
            )
        })
        .await;
        let mut session = session.lock().await;
        session.note_disconnect(packet, Instant::now());
        let send = |bytes: Vec<u8>| async move {
            self.listener
                .send_to(&bytes, client)
                .await
                .map_err(|e| format!("send: {e}"))
        };
        if packet[1] == CONNECT_ACK && packet[2] & FLAG_PLAINTEXT != 0 {
            if session.ack.is_none() {
                let body = plaintext_body(packet)
                    .filter(|body| body.len() > KEY_LEN * KEYS_PER_SIDE)
                    .ok_or("a connect ack we cannot read")?;
                let mut up = [[0u8; 16]; KEYS_PER_SIDE];
                let mut down = [[0u8; 16]; KEYS_PER_SIDE];
                let mut ours = Vec::new();
                for index in 0..KEYS_PER_SIDE {
                    let shard = Point::parse(&body[index * KEY_LEN..(index + 1) * KEY_LEN])
                        .ok_or("the shard's key is not on the curve")?;
                    up[index] = derive_key(
                        &session.pairs[index]
                            .shared_secret(&shard)
                            .ok_or("no shared secret with the shard")?,
                    );
                    let pair = KeyPair::generate();
                    down[index] = derive_key(
                        &pair
                            .shared_secret(&session.client_keys[index])
                            .ok_or("no shared secret with the client")?,
                    );
                    ours.extend_from_slice(&pair.public.encode());
                }
                ours.extend_from_slice(&body[KEY_LEN * KEYS_PER_SIDE..]);
                session.toward_shard = Some(Keys::client(&up));
                session.toward_client = Some(Keys::server(&down));
                session.ack = Some(plaintext_with_header(&packet[..HEADER_LEN], &ours));
                self.note(format!("keys exchanged for {client}")).await;
            }
            return send(session.ack.clone().unwrap_or_default())
                .await
                .map(drop);
        }
        if packet[2] & FLAG_ENCRYPTED == 0 {
            if let Some(body) = plaintext_body(packet) {
                self.pcap_write(session.pcap_port, true, packet, body).await;
            }
            return send(packet.to_vec()).await.map(drop);
        }
        let Some(plain) = session
            .toward_shard
            .as_ref()
            .and_then(|keys| keys.open(packet))
        else {
            return Err(format!("packet of {} bytes did not open", packet.len()));
        };
        self.pcap_write(session.pcap_port, true, packet, &plain)
            .await;
        let rewritten = self
            .rewrite(
                client,
                Direction::ToClient,
                packet,
                plain,
                &mut session.queued,
            )
            .await;
        let Some(keys) = session.toward_client.as_mut() else {
            return Ok(());
        };
        send(keys.seal(rewritten.0, &rewritten.1)).await.map(drop)
    }

    /// The header and body to seal: the packet's own, with the compression flag cleared as the body is plain now, and the
    /// messages as the plugins left them, with those waiting in `queued` for this side added.
    async fn rewrite(
        &self,
        client: SocketAddr,
        direction: Direction,
        packet: &[u8],
        plain: Vec<u8>,
        queued: &mut Queued,
    ) -> ([u8; HEADER_LEN], Vec<u8>) {
        let mut header: [u8; HEADER_LEN] = packet[..HEADER_LEN].try_into().unwrap_or_default();
        header[2] &= !FLAG_COMPRESSED;
        if packet[1] != REPLICATION_DATA || plain.len() < REPLICATION_HEADER_LEN {
            return (header, plain);
        }
        let (front, area) = plain.split_at(REPLICATION_HEADER_LEN);
        let sequence = u32::from_le_bytes(front[4..8].try_into().unwrap_or_default());
        let mut outcome = Outcome::default();
        let messages = split(area);
        let whole = messages.is_some();
        match messages {
            Some(messages) => {
                for (id, payload) in &messages {
                    let shown = if self.full {
                        payload.len()
                    } else {
                        payload.len().min(LOG_PREVIEW_BYTES)
                    };
                    Stats::add(&self.stats.messages, 1);
                    self.message(format!(
                        "{} seq {sequence} message {id} len {} {}",
                        direction.label(),
                        payload.len(),
                        to_hex(&payload[..shown])
                    ))
                    .await;
                }
                outcome = self.plugins().apply(client, direction, &messages);
            }
            None => {
                self.message(format!(
                    "{} seq {sequence}: {} message bytes, not whole messages, passed as they are",
                    direction.label(),
                    area.len()
                ))
                .await
            }
        }
        for line in outcome.notes {
            self.note(format!("plugin {line}")).await;
        }
        let (own, other) = match direction {
            Direction::ToServer => (&mut queued.to_server, &mut queued.to_client),
            Direction::ToClient => (&mut queued.to_client, &mut queued.to_server),
        };
        for reply in outcome.replies {
            if REPLICATION_HEADER_LEN + reply.len() > MAX_BODY {
                self.note(format!(
                    "{} seq {sequence}: an answer of {} bytes does not fit one packet, not sent",
                    direction.label(),
                    reply.len()
                ))
                .await;
            } else {
                other.push(reply);
            }
        }
        let mut changed = outcome.area.is_some();
        let mut new_area = outcome.area.unwrap_or_else(|| area.to_vec());
        // Behind a message that goes on in the next packet, a queued one would be read as part of it.
        while own.first().is_some_and(|message| {
            whole && REPLICATION_HEADER_LEN + new_area.len() + message.len() <= MAX_BODY
        }) {
            let message = own.remove(0);
            new_area.extend_from_slice(&message);
            changed = true;
            self.note(format!(
                "{} queued message of {} bytes added",
                direction.label(),
                message.len()
            ))
            .await;
        }
        if !changed {
            return (header, plain);
        }
        if REPLICATION_HEADER_LEN + new_area.len() > MAX_BODY {
            self.note(format!("{} seq {sequence}: the rewritten messages do not fit one packet, passed as they were", direction.label())).await;
            return (header, plain);
        }
        (header, [front, &new_area].concat())
    }
}

/// A UDP socket connected to `shard` (`host:port`): over IPv6 when the host has an AAAA record, else over IPv4.
async fn connect_udp_preferring_ipv6(shard: &str) -> Result<UdpSocket, String> {
    let mut last = format!("connect {shard}: no address");
    for candidate in hub::resolve_preferring_ipv6(shard)
        .await
        .map_err(|e| format!("resolve {shard}: {e}"))?
    {
        let any = if candidate.is_ipv6() {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(any)
            .await
            .map_err(|e| format!("bind: {e}"))?;
        match socket.connect(candidate).await {
            Ok(()) => return Ok(socket),
            Err(error) => last = format!("connect {candidate}: {error}"),
        }
    }
    Err(last)
}

/// The listen addresses as one line for the startup note.
fn join_addresses(addresses: &[SocketAddr]) -> String {
    addresses
        .iter()
        .map(SocketAddr::to_string)
        .collect::<Vec<_>>()
        .join(" + ")
}

/// Ends when the system asks the program to stop: SIGINT, SIGTERM or SIGHUP (its terminal closed).
#[cfg(unix)]
pub fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hang_up = signal(SignalKind::hangup())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hang_up.recv() => {}
        }
    })
}

/// Ends when the system asks the program to stop: Ctrl+C, Ctrl+Break, the console window closing or a shutdown.
#[cfg(windows)]
pub fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (mut interrupt, mut break_key) = (ctrl_c()?, ctrl_break()?);
    let (mut close, mut shutdown) = (ctrl_close()?, ctrl_shutdown()?);
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = break_key.recv() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}

/// The next datagram of any client. Windows reports a client that is gone (a datagram sent to it was refused) as a reset
/// here, on the socket all clients share: that is no reason to stop.
async fn receive(listener: &UdpSocket, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    loop {
        match listener.recv_from(buffer).await {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            result => return result,
        }
    }
}

/// A program that runs Iris: what it adds to it.
pub struct Program {
    /// The plugins the plugins file can name; of two with the same name the first is used.
    pub kinds: Vec<PluginKind>,
    /// Takes each line for the console (those for the `--log` file go there too).
    pub console: Box<dyn Fn(&str) + Send + Sync>,
}

impl Program {
    /// With the lines going to the standard output.
    pub fn new(kinds: Vec<PluginKind>) -> Self {
        Self {
            kinds,
            console: Box::new(|line| println!("{line}")),
        }
    }
}

/// Why Iris did not start. Nothing it opened stays open.
#[derive(Debug)]
pub enum StartError {
    /// The command line is wrong, or only asked for `--help` or `--version`.
    Usage(clap::Error),
    /// The settings or a file they name are wrong.
    Settings(String),
    /// An address could not be listened on.
    Bind(SocketAddr, std::io::Error),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::Usage(error) => error.fmt(out),
            StartError::Settings(error) => out.write_str(error),
            StartError::Bind(address, error) => write!(out, "cannot listen on {address}: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Iris at work, until it is stopped or dropped.
pub struct Running {
    shared: Arc<Shared>,
    /// Everything but the shard channel.
    _tasks: JoinSet<()>,
    /// The shard channel, which ends only when it fails.
    shard: JoinSet<String>,
    hub: Vec<SocketAddr>,
    endpoint: Vec<SocketAddr>,
}

impl Running {
    /// The addresses it listens on for the hub connection.
    pub fn hub_addresses(&self) -> &[SocketAddr] {
        &self.hub
    }

    /// The addresses it listens on for the endpoint connection.
    pub fn endpoint_addresses(&self) -> &[SocketAddr] {
        &self.endpoint
    }

    /// How many hub and endpoint connections the game has open.
    pub fn connections(&self) -> usize {
        Arc::strong_count(&self.shared.open) - 1
    }

    /// Ends when Iris cannot go on, with the reason.
    pub async fn failed(&mut self) -> String {
        match self.shard.join_next().await {
            Some(Ok(error)) => error,
            Some(Err(error)) => error.to_string(),
            None => std::future::pending().await,
        }
    }

    /// Stops listening and writes what is left of the capture.
    pub async fn stop(self) {
        let shared = self.shared.clone();
        drop(self);
        if let Some(pcap) = &shared.pcap {
            pcap.flush().await;
        }
    }
}

/// What the system says of an IPv6 address when it has no IPv6 at all (Linux, Windows).
const NO_ADDRESS_FAMILY: [i32; 2] = [97, 10_047];

/// Listens on every address. An IPv6 one is left out (and returned apart) when the machine has no IPv6, as long as there
/// is another.
async fn bind_all(
    addresses: &[SocketAddr],
) -> Result<(Vec<TcpListener>, Vec<SocketAddr>), StartError> {
    let (mut listeners, mut left_out) = (Vec::new(), Vec::new());
    let mut missing = None;
    for &address in addresses {
        match TcpListener::bind(address).await {
            Ok(listener) => listeners.push(listener),
            Err(error)
                if address.is_ipv6()
                    && (error.kind() == std::io::ErrorKind::AddrNotAvailable
                        || error
                            .raw_os_error()
                            .is_some_and(|code| NO_ADDRESS_FAMILY.contains(&code))) =>
            {
                left_out.push(address);
                missing = Some(StartError::Bind(address, error));
            }
            Err(error) => return Err(StartError::Bind(address, error)),
        }
    }
    match missing {
        Some(error) if listeners.is_empty() => Err(error),
        _ => Ok((listeners, left_out)),
    }
}

fn addresses_of(listeners: &[TcpListener]) -> Vec<SocketAddr> {
    listeners
        .iter()
        .filter_map(|listener| listener.local_addr().ok())
        .collect()
}

/// Runs the proxy as the command line says, until it is stopped, with `kinds` as the plugins the plugins file can name.
pub fn run(kinds: Vec<PluginKind>) -> Result<(), String> {
    run_program(Program::new(kinds))
}

/// Runs the proxy as the command line says, until the system asks it to stop. As the first option, `--supervised` is for a
/// program that starts this one (see the README).
pub fn run_program(program: Program) -> Result<(), String> {
    run_program_with(program, std::env::args_os().collect())
}

/// [`run_program`] with `argv` (the program's name first) in place of the command line: for a program in which Iris is one
/// command of several, and which takes its own arguments out. Like `run_program` it ends the whole program when Iris is
/// asked to stop, and for `--help`, `--version` or a wrong option.
#[tokio::main]
pub async fn run_program_with(program: Program, mut argv: Vec<OsString>) -> Result<(), String> {
    let stopped = stop_signal().map_err(|e| format!("stop signal handler: {e}"))?;
    if argv.get(1).is_some_and(|first| first == supervised::OPTION) {
        argv.remove(1);
        return supervised::run(program, argv, stopped).await;
    }
    let mut running = match start(program, argv).await {
        Ok(running) => running,
        Err(StartError::Usage(error)) => error.exit(),
        Err(error) => return Err(error.to_string()),
    };
    tokio::select! {
        error = running.failed() => Err(error),
        _ = stopped => {
            running.stop().await;
            std::process::exit(0)
        }
    }
}

/// Starts the proxy as `argv` (the program's name first) says, and returns once it listens on all its addresses. It leaves
/// the signals that stop a program to the caller (see [`stop_signal`]).
pub async fn start(program: Program, argv: Vec<OsString>) -> Result<Running, StartError> {
    let settings = StartError::Settings;
    let Program { kinds, console } = program;
    let matches = config::matches(&Args::command(), argv)?;
    let args = Args::from_arg_matches(&matches).map_err(StartError::Usage)?;
    let own_plugins = args.plugins.clone().map(PluginsFile::Own);
    let plugins_file = own_plugins.or(args.config.clone().map(PluginsFile::Config));
    if args.hub.is_none() && args.shard.is_none() && args.endpoint.is_none() {
        return Err(settings(
            "pass --shard (the shard to relay to), --hub (the hub to relay the game's hub connection through), or --endpoint (the endpoint to relay the game's gRPC through)"
                .into(),
        ));
    }
    let certificate = args.cert.as_deref().zip(args.key.as_deref());
    if (args.hub.is_some() || args.endpoint.is_some()) && certificate.is_none() {
        return Err(settings(
            "the hub and endpoint proxies need --cert and --key, the certificate the game trusts"
                .into(),
        ));
    }
    let plugin_dir = args
        .plugin_dir
        .clone()
        .unwrap_or_else(plugin_file::default_folder);
    let plugins = match &plugins_file {
        Some(file) => Plugins::load(file, &kinds, &plugin_dir).map_err(settings)?,
        None => Plugins::default(),
    };
    let hub = match (&args.hub, certificate) {
        (Some(hub), Some((cert, key))) => {
            let upstream = hub::Upstream::new(hub.clone(), cert, key, &args.ca);
            Some(upstream.map_err(settings)?)
        }
        _ => None,
    };

    // Listening comes before the capture, so that a second Iris does not empty the file of the first.
    let (hub_listeners, mut left_out) = match &hub {
        Some(_) => bind_all(&args.hub_listen).await?,
        None => Default::default(),
    };
    let hub_addresses = addresses_of(&hub_listeners);
    let endpoint = match (&args.endpoint, certificate) {
        (Some(endpoint), Some((cert, key))) => {
            let hub_address = hub_addresses.first().or(args.hub_listen.first());
            let hub_address =
                *hub_address.ok_or_else(|| settings("--hub-listen names no address".into()))?;
            let upstream =
                endpoint::Upstream::new(endpoint.clone(), cert, key, &args.ca, hub_address);
            Some(upstream.map_err(settings)?)
        }
        _ => None,
    };
    let endpoint_listeners = match &endpoint {
        Some(_) => {
            let (listeners, without) = bind_all(&args.endpoint_listen).await?;
            left_out.extend(without);
            listeners
        }
        None => Vec::new(),
    };
    let endpoint_addresses = addresses_of(&endpoint_listeners);
    let listener = UdpSocket::bind(args.listen)
        .await
        .map_err(|e| StartError::Bind(args.listen, e))?;
    // The port the system chose when none was asked for: the game is told this address.
    let listen = listener.local_addr().unwrap_or(args.listen);
    let listener = Arc::new(listener);

    let log = match &args.log {
        Some(path) => Some(
            tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
                .map_err(|e| settings(format!("{}: {e}", path.display())))?,
        ),
        None => None,
    };
    let pcap = if args.no_pcap {
        None
    } else {
        match Pcap::open(&args.pcap, args.pcap_min_pages.saturating_mul(PAGE_SIZE)).await {
            Ok(pcap) => Some(Arc::new(pcap)),
            Err(error) => {
                eprintln!("iris: pcap: {error}");
                None
            }
        }
    };
    let shared = Arc::new(Shared {
        stats: Stats::default(),
        listener: listener.clone(),
        listen,
        open: Arc::default(),
        shard: std::sync::Mutex::new(None),
        fallback: args.shard.clone(),
        sessions: Mutex::new(HashMap::new()),
        plugins: std::sync::Mutex::new(plugins),
        log: Mutex::new(log),
        console,
        full: args.full,
        debug: args.debug,
        pcap,
    });

    let shard_note = args
        .shard
        .as_deref()
        .map(|shard| format!(" -> {shard}"))
        .unwrap_or_else(|| " -> the shard the hub names".into());
    let hub_note = args
        .hub
        .as_deref()
        .map(|hub| format!(", hub {} -> {hub}", join_addresses(&hub_addresses)))
        .unwrap_or_default();
    let endpoint_note = args
        .endpoint
        .as_deref()
        .map(|endpoint| {
            format!(
                ", endpoint {} -> {endpoint}",
                join_addresses(&endpoint_addresses)
            )
        })
        .unwrap_or_default();
    let plugins_note = shared.plugins().describe();
    (shared.console)(&format!(
        "iris: {}{shard_note} ({plugins_note}{hub_note}{endpoint_note})",
        listen,
    ));
    for address in left_out {
        shared
            .note(format!("not listening on {address}: no IPv6 here"))
            .await;
    }

    let mut tasks = JoinSet::new();
    if let Some(upstream) = hub {
        for listener in hub_listeners {
            let (shared, upstream) = (shared.clone(), upstream.clone());
            tasks.spawn(async move {
                if let Err(error) = hub::serve(listener, upstream, shared.clone()).await {
                    shared.note(error).await;
                }
            });
        }
    }
    if let Some(upstream) = endpoint {
        for listener in endpoint_listeners {
            let (shared, upstream) = (shared.clone(), upstream.clone());
            tasks.spawn(async move {
                if let Err(error) = endpoint::serve(listener, upstream, shared.clone()).await {
                    shared.note(error).await;
                }
            });
        }
    }
    {
        let shared = shared.clone();
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(STATS_EVERY);
            tick.tick().await;
            loop {
                tick.tick().await;
                shared.emit(shared.stats.take()).await;
            }
        });
    }
    if let Some(file) = plugins_file {
        let shared = shared.clone();
        tasks.spawn(async move {
            let mut seen = std::fs::metadata(file.path())
                .and_then(|meta| meta.modified())
                .ok();
            loop {
                tokio::time::sleep(PLUGINS_RELOAD).await;
                let modified = std::fs::metadata(file.path())
                    .and_then(|meta| meta.modified())
                    .ok();
                if modified != seen {
                    seen = modified;
                    match Plugins::load(&file, &kinds, &plugin_dir) {
                        Ok(plugins) => {
                            shared
                                .note(format!("plugins reloaded, {}", plugins.describe()))
                                .await;
                            *shared.plugins() = plugins;
                        }
                        Err(error) => shared.note(format!("plugins not reloaded: {error}")).await,
                    }
                }
            }
        });
    }
    let mut shard = JoinSet::new();
    {
        let shared = shared.clone();
        shard.spawn(async move {
            let mut buffer = [0u8; DATAGRAM_MAX];
            loop {
                let (length, client) = match receive(&listener, &mut buffer).await {
                    Ok(received) => received,
                    Err(error) => return format!("recv: {error}"),
                };
                if let Err(error) = shared.from_client(client, &buffer[..length]).await {
                    shared.note(format!("C>S {error}")).await;
                }
            }
        });
    }
    Ok(Running {
        shared,
        _tasks: tasks,
        shard,
        hub: hub_addresses,
        endpoint: endpoint_addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        plugin::{Actions, Message, Plugin},
        wire::frame_message,
    };

    const ASKED_ID: u32 = 27;
    const ANSWER_ID: u32 = 9;
    const OTHER_ID: u32 = 5;

    /// Answers every `ASKED_ID` and drops it.
    struct Answer;

    impl Plugin for Answer {
        fn on_message(&mut self, message: &Message, actions: &mut Actions) {
            if message.id == ASKED_ID {
                actions.reply(ANSWER_ID, message.payload.to_vec());
                actions.drop_message();
            }
        }
    }

    #[tokio::test]
    async fn an_answer_goes_out_with_the_next_packet_of_whole_messages_to_that_side() {
        let kinds = [PluginKind::new("answer", |_: serde_json::Value| Ok(Answer))];
        let plugins =
            Plugins::parse(r#"{"plugins":[{"name":"answer"}]}"#, &kinds, "".as_ref()).unwrap();
        let shared = Shared {
            stats: Stats::default(),
            listener: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            listen: "127.0.0.1:40091".parse().unwrap(),
            shard: Default::default(),
            fallback: None,
            open: Arc::default(),
            sessions: Default::default(),
            plugins: std::sync::Mutex::new(plugins),
            log: Default::default(),
            console: Box::new(|_| {}),
            full: false,
            debug: false,
            pcap: None,
        };
        let client = "127.0.0.1:1".parse().unwrap();
        let mut packet = [0u8; HEADER_LEN];
        (packet[0], packet[1]) = (MAGIC, REPLICATION_DATA);
        let body = |area: &[u8]| [&[0u8; REPLICATION_HEADER_LEN][..], area].concat();
        let (asked, other) = (
            frame_message(ASKED_ID, &[1]),
            frame_message(OTHER_ID, &[2, 3]),
        );
        let cut = &other[..other.len() - 1];
        let (mut queued, mut other_session) = (Queued::default(), Queued::default());

        let (_, out) = shared
            .rewrite(
                client,
                Direction::ToServer,
                &packet,
                body(&asked),
                &mut queued,
            )
            .await;
        assert_eq!(out, body(&[]));
        // Not to another session, and not behind a message that is cut.
        let (_, out) = shared
            .rewrite(
                client,
                Direction::ToClient,
                &packet,
                body(&other),
                &mut other_session,
            )
            .await;
        assert_eq!(out, body(&other));
        let (_, out) = shared
            .rewrite(client, Direction::ToClient, &packet, body(cut), &mut queued)
            .await;
        assert_eq!(out, body(cut));
        let (_, out) = shared
            .rewrite(
                client,
                Direction::ToClient,
                &packet,
                body(&other),
                &mut queued,
            )
            .await;
        assert_eq!(out, body(&[other, frame_message(ANSWER_ID, &[1])].concat()));
    }

    const OLD_SHARD: &str = "192.0.2.1:64300";
    const NEW_SHARD: &str = "192.0.2.1:64308";

    fn keys() -> Vec<Point> {
        (0..KEYS_PER_SIDE)
            .map(|_| KeyPair::generate().public)
            .collect()
    }

    /// Starts Iris with the test certificate, towards nothing, on free ports but for `options`.
    async fn started(options: &[&str]) -> Result<Running, StartError> {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let mut argv: Vec<OsString> = [
            "iris",
            "--no-pcap",
            "--hub=localhost:1",
            "--endpoint=localhost:1",
        ]
        .map(OsString::from)
        .to_vec();
        argv.push(format!("--cert={fixtures}/server.crt").into());
        argv.push(format!("--key={fixtures}/server.key").into());
        for option in ["--listen", "--hub-listen", "--endpoint-listen"] {
            if !options.iter().any(|given| given.starts_with(option)) {
                argv.push(format!("{option}=127.0.0.1:0").into());
            }
        }
        argv.extend(options.iter().map(OsString::from));
        let program = Program {
            console: Box::new(|_| {}),
            ..Program::new(Vec::new())
        };
        start(program, argv).await
    }

    async fn count_becomes(running: &Running, count: usize) {
        let counted = async {
            while running.connections() != count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), counted)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn it_listens_once_started_and_no_more_once_stopped() {
        let running = started(&[]).await.unwrap();
        let addresses = [running.hub_addresses(), running.endpoint_addresses()].concat();
        assert_eq!(addresses.len(), 2);
        for address in &addresses {
            tokio::net::TcpStream::connect(address).await.unwrap();
        }
        // Each was closed at once.
        let open = tokio::net::TcpStream::connect(addresses[0]).await.unwrap();
        count_becomes(&running, 1).await;
        drop(open);
        count_becomes(&running, 0).await;
        assert_ne!(running.shared.listen.port(), 0);
        running.stop().await;
        // The tasks end as soon as the runtime gets to them.
        tokio::time::timeout(Duration::from_secs(5), async {
            for address in &addresses {
                while tokio::net::TcpStream::connect(address).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_taken_address_is_named() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (option, address) in [
            ("--hub-listen", taken.local_addr().unwrap()),
            ("--endpoint-listen", taken.local_addr().unwrap()),
            ("--listen", taken_udp.local_addr().unwrap()),
        ] {
            match started(&[&format!("{option}={address}")]).await {
                Err(StartError::Bind(named, error)) => {
                    assert_eq!(named, address);
                    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
                }
                other => panic!("{option}: {:?}", other.err()),
            }
        }
    }

    #[tokio::test]
    async fn wrong_settings_are_told_apart() {
        let usage = started(&["--nonsense"]).await.err();
        assert!(matches!(usage, Some(StartError::Usage(_))));
        let settings = started(&["--ca=/does/not/exist"]).await.err();
        assert!(matches!(settings, Some(StartError::Settings(_))));
    }

    #[tokio::test]
    async fn a_client_that_is_gone_does_not_stop_the_listener() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gone_address = gone.local_addr().unwrap();
        drop(gone);
        listener.send_to(&[1], gone_address).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&[2], listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0u8; DATAGRAM_MAX];
        let (length, from) = receive(&listener, &mut buffer).await.unwrap();
        assert_eq!(
            (&buffer[..length], from),
            (&[2u8][..], client.local_addr().unwrap())
        );
    }

    #[test]
    fn the_first_disconnect_ack_starts_the_end() {
        let now = Instant::now();
        assert_eq!(closing_after(None, DISCONNECT, now), None);
        assert_eq!(closing_after(None, REPLICATION_DATA, now), None);
        assert_eq!(
            closing_after(None, DISCONNECT_ACK, now),
            Some(now + DISCONNECT_GRACE)
        );
        // A later ack does not push the end back.
        let later = now + DISCONNECT_GRACE;
        assert_eq!(
            closing_after(Some(later), DISCONNECT_ACK, later),
            Some(later)
        );
    }

    #[test]
    fn an_open_session_waits_the_idle_time() {
        assert_eq!(session_wait(None, Instant::now()), SESSION_IDLE);
    }

    #[test]
    fn a_disconnected_session_waits_only_for_its_end() {
        let now = Instant::now();
        assert_eq!(
            session_wait(Some(now + DISCONNECT_GRACE), now),
            DISCONNECT_GRACE
        );
        assert_eq!(
            session_wait(Some(now), now + DISCONNECT_GRACE),
            Duration::ZERO
        );
    }

    #[test]
    fn a_resent_connect_request_keeps_the_session() {
        let client = keys();
        assert!(!session_is_stale(OLD_SHARD, &client, OLD_SHARD, &client));
    }

    #[test]
    fn the_first_connect_request_keeps_a_new_session() {
        assert!(!session_is_stale(OLD_SHARD, &[], OLD_SHARD, &keys()));
    }

    #[test]
    fn new_keys_on_the_same_address_replace_the_session() {
        assert!(session_is_stale(OLD_SHARD, &keys(), OLD_SHARD, &keys()));
    }

    #[test]
    fn a_new_shard_replaces_the_session() {
        let client = keys();
        assert!(session_is_stale(OLD_SHARD, &client, NEW_SHARD, &client));
        assert!(session_is_stale(OLD_SHARD, &[], NEW_SHARD, &client));
    }
}
