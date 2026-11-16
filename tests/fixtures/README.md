# Test fixtures

`server.crt`, `server.key` and `client.crt` are throwaway self-signed certificates with fresh keys, generated only for
the unit tests in `src/hub.rs` (`openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj /CN=iris-test-<name>`).
They protect nothing and match no real service. Never put a real certificate or key in this folder.
