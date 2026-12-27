# Implemented features

There is a development version of a forwarding resolver. There is no app, release or deployment yet. Everything here is tested on Linux x86-64 only.

| Part | What works | Evidence | Limits |
| --- | --- | --- | --- |
| Forwarding resolver | Questions over UDP and TCP from listed networks, several servers, a cache in memory, limits for each asker, cookies | Unit tests and an end-to-end test in CI, see [forwarding](forwarding.md) | No encryption or filters |
| DNSSEC | Unbound checks signatures behind the resolver. Wrong answers are refused with a reason | 44 checks with made-up zones in CI, see [DNSSEC](dnssec.md) | Trials of 20 to 25 minutes with the real internet |
| Filters | Names from lists are blocked, with the rule in the answer | Compared with a second reading of random lists in CI, see [filters](filters.md) | The same lists for everybody |
| Lists from websites | Fetched once a day, checked, and taken on without a restart | A made-up website with good and bad lists in CI | No signatures of lists |
| Services | Both programs run closed off under systemd, and come back after a crash | Installed, broken, updated and removed in CI, see [service](service.md) | Not installed anywhere |
| Message reader and writer | Whole messages, compressed names, EDNS, cut-off responses, limits on work | 21 test groups and a comparison with dnspython in CI, see [message codec](message-codec.md) | No meaning of single record types beyond names and sizes |
| Question reader | One classic question of up to 512 bytes | 8 test groups, see [foundation](codi-foundation.md) | No EDNS |
| TCP fixture | One made-up answer over local TCP | 8 test groups, see [foundation](codi-foundation.md) | A test, not a server |
