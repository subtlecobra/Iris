# Legal notice

**Iris is an independent, unofficial, community research tool. It is not made, endorsed, sponsored or approved by
Cloud Imperium Games, Roberts Space Industries or any of their affiliates.**

*Star Citizen*, *Roberts Space Industries*, *RSI* and related names, logos and marks are trademarks or registered
trademarks of their respective owners. They appear in this repository only to say which software Iris is meant to be
used with (nominative use). Iris is not a game, does not use the game's branding and is not a substitute for it.

## What this repository contains

- Original source code written for this project, under `MIT OR Apache-2.0` (see [LICENSES](LICENSES/README.md)).
- Descriptions of network message layouts as observed in the traffic of the user's own client, written for
  interoperability and research.
- Throwaway test certificates (`tests/fixtures`) generated for the unit tests. They match no real service.

## What this repository does not contain, and must never contain

- Game code, binaries, libraries, assets, data files or archives, or anything extracted or decompiled from them
  (including `.proto` files, class, variable or method name tables and database dumps taken from the game).
  They are not part of Iris and are not to be committed.
- Network captures (`.pcap`, `.pcap.zst`), logs, session or login tokens, account data, keys or certificates of a real
  service or user.
- Credentials, anti-cheat code, or anything that bypasses, disables or interferes with the game's anti-cheat or
  copy protection.

## What Iris does

Iris is a network proxy. You point your own game client at it; it relays the traffic to the servers you configure,
can record it, and can rewrite chosen messages. It does not patch, inject into or read the memory of the game process,
and it does not modify the game's binaries. To relay the game's encrypted connections it acts as one end of each of them
(it presents its own certificate and takes part in the key exchange), so the client has to be configured to trust it.

## Your responsibility

- Use Iris only with software and accounts you are entitled to use, and only in ways that the game's Terms of Service,
  End User License Agreement and applicable law allow. Those terms may restrict or forbid intercepting or altering the
  game's traffic, particularly towards the live service. Read them. Breaking them can get an account suspended.
- Do not use Iris to cheat, to harm other players, to disrupt or overload any service, to gain access to data that is not
  yours, or to bypass any access control. Do not point it at servers you do not have permission to test.
- Do not publish captures or data from the game or its services. They can contain other people's personal data and the
  operator's proprietary data.

## No warranty, no advice

Iris is provided "as is", without warranty of any kind (see the license texts). This notice is not legal advice. The
authors accept no liability for how the software is used.

## Takedown and contact

If you are a rights holder and believe something in this repository should not be here, open an issue or contact the
maintainers through the repository's contact channel. It will be reviewed promptly and removed or changed where it
should be.
