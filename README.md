# Iris

Iris is a network proxy for research on a game's hub and shard channels. Your own game client connects to Iris, Iris
relays it to the servers you name, can rewrite chosen messages and writes a capture that Wireshark reads.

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
- **Shard channel (UDP):** takes part in the key exchange as one end of each side, opens each encrypted packet, applies
  your rules and seals it again for the other side.
- **Rules:** a JSON file, reloaded when it changes, that drops, replaces, patches or injects messages
  (see [`rules.example.json`](rules.example.json) and `src/rules.rs`).
- **Capture:** a pcap of the decrypted traffic (`--pcap`; a `.zst` name writes zstd frames, readable while Iris runs).

## Build and run

```sh
cargo build --release
scripts/make-certs.sh                       # writes certs/: a local CA (client.crt) and a server certificate for Iris
target/release/iris --cert certs/server.crt --key certs/server.key \
  --hub <real hub host:port> --endpoint <real endpoint host:port> --pcap iris.pcap.zst
```

Run `iris --help` for every option; each also has an `IRIS_*` environment variable. You must make your own client
trust `certs/client.crt` and connect to Iris's addresses instead of the real ones: how depends on your setup and is
yours to do. Never share `certs/` or a capture.

## Reading the capture

The pcap holds the decrypted traffic as plain TCP and UDP flows. Wireshark's own HTTP/2 and gRPC dissectors read the endpoint
flow once told to decode it as HTTP/2; the hub and shard messages are the game's own protocols, so they show as raw bytes
unless you write a dissector for them.

## Tests

```sh
cargo test
```

The tests use throwaway certificates from `tests/fixtures` and need no game and no network.

## License

`MIT OR Apache-2.0`, at your option: see [LICENSES](LICENSES/README.md). The legal notice is in [LEGAL.md](LEGAL.md).
