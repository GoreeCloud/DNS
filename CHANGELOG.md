# Changelog
## 2026-12-26 — planning edition 0.1.0
Established first-party product plan, architecture, scope, privacy, security, competitive objectives, roadmap, qualification gates and open tasks. Documentation only; no executable or deployment.

## Development increment
Added a bounded classic DNS question decoder in Codi and tests. Network service and general protocol conformance remain unimplemented.

## Stacked development increment
Added a bounded synthetic DNS answer/refusal encoder and real loopback TCP fixture, with eight additional tests. No production DNS service or general wire parser.

## Development increment: whole DNS messages
Added a message reader and writer in Codi, a comparison with an independent implementation, and the threat model. See [changelogs](docs/CHANGELOGS.md).

## Development increment: forwarding
Added a development version of a forwarding resolver with a cache. See [forwarding](docs/forwarding.md). Not released or deployed.

## Development increment: limits and cookies
Each asker gets a share, and cookies show that an address is real. See [forwarding](docs/forwarding.md).

## Development increment: DNSSEC
Unbound checks DNSSEC behind the resolver. See [DNSSEC](docs/dnssec.md). Not released or deployed.

## Development increment: services
Both programs can run as services with systemd. See [service](docs/service.md). Not released or deployed.

## Development increment: filters
Names from lists are blocked, and every answer says which rule it was. See [filters](docs/filters.md). Not released or deployed.

## Development increment: lists from websites
Lists are fetched, checked and taken on without a restart. See [filters](docs/filters.md). Not released or deployed.
