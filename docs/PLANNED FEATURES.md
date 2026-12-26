# Planned features

None of this works yet. The [full list](../PLANNED%20FEATURES.md) is in the product plan. In order:

| Next | Needs | Done when |
| --- | --- | --- |
| UDP in Codi | [Codi issue 43](https://github.com/GoreeCloud/codi/issues/43) | Bounded sending and receiving, tested on Linux |
| Forwarding service over UDP and TCP | UDP, message codec | Address rules, matching of answers, time limits, cut-off answers retried over TCP |
| Cache | Forwarding | Times to live, negative answers, size limit, no mixing of views |
| DNSSEC validation | A proven engine | Signed and tampered zones give the right result |
| Filters and encrypted DNS | Forwarding, cache | See the [roadmap](ROADMAP.md) |
