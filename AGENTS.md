# Agent rules

These rules apply to all work in this repository. Machine-specific rules are in `CLAUDE.local.md` (git-ignored, so it may
be missing on a fresh clone): follow them too when the file exists.

## What this is

Iris is a public, independent research tool: a network proxy for a game's hub and shard channels that writes a capture. Everything committed here is public. Read [LEGAL.md](LEGAL.md) before adding
anything that comes from the game.

## Publishing rules (public repository)

- Never commit game code, assets, data, extracted or decompiled material (protos, class/variable/method name tables,
  database dumps, function addresses or decompiler output), captures (`.pcap`, `.pcapng`, `.zst`), logs, tokens, account data,
  real certificates or keys. The only keys in the tree are the throwaway test fixtures in `tests/fixtures`.
- Message layouts go in as short, observed descriptions (field numbers, sizes, what was seen), with no text copied from
  the game. Keep the "observed" and "inferred" labels honest.
- No personal or machine data in tracked files: names, e-mail addresses, user names, home paths, host names, internal
  addresses, other private repositories or tools. Use documentation addresses in tests (`203.0.113.0/24`,
  `192.0.2.0/24`, `127.0.0.1`).
- Do not use the game's marks as a product name or logo. Keep the unofficial-project notice in the README and LEGAL.md.
- Before a commit: `git status` and `git diff --cached`, and search the staged files for paths, addresses, tokens and
  anything extracted from the game. New dependencies must have a license compatible with `MIT OR Apache-2.0`.
- Commit messages and pull request descriptions carry no AI attribution trailer.

## Code

- Rust is the preferred language. The proxy has no dependency on any other repository: it builds from this one alone.
- Every literal (number, string, byte value) is a constant with an UPPER_CAMEL_CASING name (words in capitals, joined by
  underscores), and the code uses the constant. Tests may keep literals that are the test data.
- `cargo test` passes and `cargo build` has no warnings before a change is done. New behavior has a test.

## Versions

Every release follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html), in `Cargo.toml`: patch for a
backwards compatible fix, minor for backwards compatible functionality, major for an incompatible change (flags,
environment variables, configuration and plugins file formats, plugin API). While the version is 0.y.z, an incompatible change increases
the minor version. Work that is not committed yet carries a release candidate version (`X.Y.Z-rc.N`).
