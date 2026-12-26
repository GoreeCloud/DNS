# Codi DNS foundation

Development increment, not a server or full DNS parser. The pure Codi question decoder in `src/dns/question.codi` accepts a strict classic single IN-class question with an uncompressed name, a bounded 512-byte packet and no other sections. It preserves binary labels as separate values and rejects unsupported flags, compression, EDNS, extra records, invalid lengths and trailing bytes. This intentionally narrow decoder must not be used as a general DNS receiver. No network listeners, resolver, response encoder, caching, or DNSSEC validation implemented by this increment.

Compiler: GoreeCloud/codi revision `1f050263a2e5f610f72a16bbd9b139dda830c873`, version 0.0.32; Rust 1.99.1, release build with locked dependencies. Rust 1.85 failed on unstable-at-that-version Vec::pop_if; selecting the installed newer toolchain fixed the build without changing Codi sources.

Run `codi test src/dns/question.codi` with that compiler. Eight groups cover normal/root and binary labels, truncation at every prefix, invalid flags/counts/types/classes, reserved/compression label values, extra data, 255-octet name boundary and oversized packets. No I/O permissions required. EDNS, full record parsing, compression handling, transport, fuzz/property tests, independent conformance fixtures and integration remain outstanding.

Codi's networking documentation at the pinned revision explicitly lacks UDP. Track [Codi issue 43](https://github.com/GoreeCloud/codi/issues/43) for bounded datagram primitives. TCP and TLS are available in the library but have not yet been qualified for DNS in this product. No cryptography is implemented here. Interim Go code is permissible only for qualified gaps and remains subject to migration and disclosure review.

[DNS-001](https://github.com/GoreeCloud/DNS/issues/1) remains open. No live DNS changes.
