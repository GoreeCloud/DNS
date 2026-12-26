# Implemented features

There is no DNS server, app, release or deployment yet. These are tested building blocks on Linux x86-64, with Codi 0.0.32.

| Part | What works | Evidence | Limits |
| --- | --- | --- | --- |
| Message reader and writer | Whole messages, compressed names, EDNS, cut-off responses, limits on work | 21 test groups and a comparison with dnspython in CI, see [message codec](message-codec.md) | No meaning of single record types beyond names and sizes |
| Question reader | One classic question of up to 512 bytes | 8 test groups, see [foundation](codi-foundation.md) | No EDNS |
| TCP fixture | One made-up answer over local TCP | 8 test groups, see [foundation](codi-foundation.md) | A test, not a server |
