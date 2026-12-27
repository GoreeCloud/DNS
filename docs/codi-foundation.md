# Codi DNS foundation

Development increment, not a server or full DNS parser. The pure Codi question decoder in `src/dns/question.codi` accepts a strict classic single IN-class question with an uncompressed name, a bounded 512-byte packet and no other sections. It preserves binary labels as separate values and rejects unsupported flags, compression, EDNS, extra records, invalid lengths and trailing bytes. This intentionally narrow decoder must not be used as a general DNS receiver. No network listeners, resolver, response encoder, caching, or DNSSEC validation implemented by this increment.

Compiler: GoreeCloud/codi revision `1f050263a2e5f610f72a16bbd9b139dda830c873`, version 0.0.32; Rust 1.99.1, release build with locked dependencies. Rust 1.85 failed on unstable-at-that-version Vec::pop_if; selecting the installed newer toolchain fixed the build without changing Codi sources.

Run `codi test src/dns/question.codi` with that compiler. Eight groups cover normal/root and binary labels, truncation at every prefix, invalid flags/counts/types/classes, reserved/compression label values, extra data, 255-octet name boundary and oversized packets. No I/O permissions required. EDNS, full record parsing, compression handling, transport, fuzz/property tests, independent conformance fixtures and integration remain outstanding.

Codi's networking documentation at the pinned revision explicitly lacks UDP. Track [Codi issue 43](https://github.com/GoreeCloud/codi/issues/43) for bounded datagram primitives. TCP and TLS are available in the library but have not yet been qualified for DNS in this product. No cryptography is implemented here. Interim Go code is permissible only for qualified gaps and remains subject to migration and disclosure review.

Whole messages are read by the newer [message codec](message-codec.md).

[DNS-001](https://github.com/GoreeCloud/DNS/issues/1) remains open. No live DNS changes.

## Native TCP fixture (stacked development increment)

The Codi fixture answers only IN A queries for the synthetic name fixture.example, returning TEST-NET-1 192.0.2.1 with TTL zero. Unknown names and other types receive REFUSED, not fabricated NXDOMAIN. It preserves transaction ID, question bytes, RD and CD, folds only ASCII case while preserving label boundaries, and never sets AD, AA or RA. The response uses a compression pointer to the already verified question name, not an arbitrary pointer. Binary framing uses an explicit two-byte length and a strict 17–512-byte fixture range.

Tests establish a real temporary IPv4 loopback TCP listener on an OS-assigned port, with a three-second task budget, no external dependency, and automatic socket cleanup. They deliberately split the request write, exercise a half-close, and check exact rejection errors for oversized, undersized, malformed and truncated messages. Eight new test groups plus the eight original decoder groups pass locally. This is a single-exchange test harness, not a deployable DNS daemon or general TCP DNS implementation; full query/response parsing, EDNS, persistent sessions, IPv6, UDP, DNSSEC, encrypted transport, policy integration and independent conformance remain open.

### Linux compiler portability incident
Hosted run 51958512875 failed to compile generated C: the accept4 declaration is hidden without the GNU feature-test macro. Clang 18 reproduced the error locally under strict implicit-declaration diagnostics. Both GCC 13 and Clang 18 passed all eight fixture tests after setting CODI_CFLAGS to -D_GNU_SOURCE -Werror=implicit-function-declaration. This scoped CI workaround does not suppress diagnostics or change the pinned compiler. Permanent correction and full regression qualification are tracked in [Codi issue #44](https://github.com/GoreeCloud/codi/issues/44). Hosted success must be independently verified at the corrected head.

Update, December 26, 2026: the correction and packets over UDP are on the main branch of Codi, revision `fec00bfb3277ccc6d022160ef021b90c03f03a27`. This repository uses that revision, and the workaround is gone.

Update, December 27, 2026: this repository uses revision `0f03a911c69045cd4f27bd482b629e548ef9cbe9` (0.0.34 and later work), in which those who serve take turns.
