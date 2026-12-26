# Implemented features
No DNS service is released or deployed. No native application or MIPS qualification verified. There is a development version of a forwarding resolver, see [forwarding](docs/forwarding.md). Do not infer implementation from historical notifications, mockups, dependencies or roadmap. Record future features against exact commit, tests, artifact and live acceptance separately.

## Development increment: strict classic question decoder
A pure Codi decoder and eight test groups; see [qualification notes](docs/codi-foundation.md). No executable DNS service is claimed.

## Development increment: whole DNS messages
A Codi reader and writer for all sections, compressed names and EDNS, compared with an independent implementation; see [message codec](docs/message-codec.md).

## Stacked development: synthetic TCP exchange
Native Codi response encoding, binary-safe name matching and bounded TCP framing tested with ephemeral loopback sockets; see [qualification notes](docs/codi-foundation.md). The fixture is not a deployable DNS service.
