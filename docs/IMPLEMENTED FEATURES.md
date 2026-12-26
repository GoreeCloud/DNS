# Implemented features

There is a development version of a forwarding resolver. There is no app, release or deployment yet. Everything here is tested on Linux x86-64 only.

| Part | What works | Evidence | Limits |
| --- | --- | --- | --- |
| Forwarding resolver | Questions over UDP and TCP from listed networks, several servers, a cache in memory, limits for each asker, cookies | Unit tests and an end-to-end test in CI, see [forwarding](forwarding.md) | No DNSSEC validation, encryption or filters |
| Message reader and writer | Whole messages, compressed names, EDNS, cut-off responses, limits on work | 21 test groups and a comparison with dnspython in CI, see [message codec](message-codec.md) | No meaning of single record types beyond names and sizes |
| Question reader | One classic question of up to 512 bytes | 8 test groups, see [foundation](codi-foundation.md) | No EDNS |
| TCP fixture | One made-up answer over local TCP | 8 test groups, see [foundation](codi-foundation.md) | A test, not a server |
