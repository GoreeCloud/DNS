# Upstream audit and dependencies
Candidate sources (verify exact license texts, commits, transitive dependencies, maintenance, CVEs, reproducibility and SBOM before import):
- https://github.com/NLnetLabs/unbound — BSD-3-Clause. Chosen by the founder on December 26, 2026 as the validating engine, as a program of its own. Release 1.26.3, checksum and signature checked, see [DNSSEC](docs/dnssec.md).
- https://github.com/AdguardTeam/AdGuardHome — GPL-3.0; study behavior/import compatibility, no code copied.
- https://github.com/pi-hole/FTL — EUPL-1.2; study lightweight design, no code copied.
- https://github.com/TechnitiumSoftware/DnsServer — GPL-3.0; study zone administration, no code copied.
- https://github.com/nextdns/nextdns — MIT; examine platform client techniques.
- https://github.com/miekg/dns — BSD-3-Clause; Go fallback candidate; quic-go, Cobra, Bubble Tea are candidates only.
- Codi, GC UI, SQLite, PostgreSQL, native frameworks: qualify pinned revisions and licenses; evaluate Qt licensing and distribution obligations.
Original first-party code proposed Apache-2.0; review integration/redistribution compatibility before incorporating third-party source. Preserve authorship, notices and provenance. No upstream imported; audit is preliminary. Do not copy GPL/EUPL code into Apache-only work without compliant licensing decision. No claim of full code review.
