# Iris

Iris is a network proxy for research on a game's hub and shard channels. Your own game client connects to Iris, Iris
relays it to the servers you name, lets plugins change the messages and writes a capture that Wireshark reads.

> **Unofficial.** Iris is an independent community project. It is not affiliated with, endorsed or sponsored by Cloud
> Imperium Games or Roberts Space Industries, and it contains nothing taken from the game. Read [LEGAL.md](LEGAL.md)
> before you use it: using it against a live service may break that service's terms.

## What it does

- **Hub channel (TLS over TCP):** terminates the client's TLS with a certificate you generate, relays to the real hub over
  a new TLS connection (optionally pinning its certificate), and rewrites the join notice so the client is sent to Iris's
  shard address.
- **Endpoint channel (HTTP/2, gRPC):** the same relay for the services endpoint, recorded as plain HTTP/2. In what the
  game sends (its analytics), the proxy's shard address is put back to the real shard's, so the reports match a direct
  connection.
- **Shard channel (UDP):** takes part in the key exchange as one end of each side, opens each encrypted packet, shows
  its messages to your plugins and seals it again for the other side.
- **Plugins:** Rust code that can drop, replace, insert and answer shard messages (see [Plugins](#plugins)).
- **Capture:** a pcapng of the decrypted traffic (`--pcap`; a `.zst` name writes zstd frames, readable while Iris runs). It
  names the Iris version that wrote it, which Wireshark shows in Statistics > Capture File Properties. A name ending in
  `.pcap` or `.pcap.zst` writes the older pcap format, which has no place for the version.

## Build and run

```sh
cargo build --release
scripts/make-certs.sh                       # writes certs/: a local CA (client.crt) and a server certificate for Iris
target/release/iris --cert certs/server.crt --key certs/server.key \
  --hub <real hub host:port> --endpoint <real endpoint host:port> --pcap iris.pcapng.zst
```

Run `iris --help` for every option; each also has an `IRIS_*` environment variable. You must make your own client
trust `certs/client.crt` and connect to Iris's addresses instead of the real ones: how depends on your setup and is
yours to do. Never share `certs/` or a capture.

Iris runs on Linux and on Windows. On Windows the same commands work in Git Bash (which has the `openssl` that
`make-certs.sh` needs), and the program is `target/release/iris.exe`. To build it on Linux, with Podman and nothing else
installed:

```sh
scripts/build-windows.sh                    # writes target/windows/x86_64-pc-windows-gnu/release/iris.exe
```

## Plugins

A plugin is a Rust type that implements `Plugin` (`src/plugin.rs`). It is shown each shard message, in both directions, and
says what to do through `Actions`: drop it, replace its payload, insert messages before or after it, answer the side it
came from, or write a line to the log. [`src/plugins/limiter.rs`](src/plugins/limiter.rs) is a complete example.

Plugins are compiled in, and a JSON file chooses the ones to use, in order, with their settings
(see [`plugins.example.json`](plugins.example.json)):

```sh
target/release/iris --plugins plugins.example.json ...
```

Iris reads the file again when it changes, so settings and `enabled` apply while it runs; the plugins then start afresh.
New plugin code needs a rebuild and a restart.

To keep plugins out of this repository, make a crate that depends on this one and offers them to `iris::run`; it takes the
same options as `iris`. The documentation at the top of `src/lib.rs` has a whole `main.rs`.

Good to know:

- A message split over packets is not shown to plugins and passes as it is. When the changed messages do not fit one packet,
  the packet passes as it was.
- An answer waits for the next data packet to that side.
- Plugins run on every shard packet, so a slow one delays the traffic. One that panics is turned off until the file changes.
- The capture holds the messages as they arrived, before the plugins; the changes are in the log.

## Reading the capture

The capture holds the decrypted traffic as plain TCP and UDP flows. Wireshark's own HTTP/2 and gRPC dissectors read the endpoint
flow once told to decode it as HTTP/2; the hub and shard messages are the game's own protocols, so they show as raw bytes
unless you write a dissector for them.

## Tests

```sh
cargo test
```

The tests use throwaway certificates from `tests/fixtures` and need no game and no network.

## License

`MIT OR Apache-2.0`, at your option: see [LICENSES](LICENSES/README.md). The legal notice is in [LEGAL.md](LEGAL.md).
