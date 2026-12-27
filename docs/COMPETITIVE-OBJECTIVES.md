# Competitive objectives

The [competitive analysis](../COMPETITIVE%20ANALYSIS.md) describes Unbound, AdGuard Home, Pi-hole, Technitium DNS and NextDNS. GoreeCloud DNS does not match any of them today: it has no encryption and no management, and does not fetch lists.

| Goal | Measure | State |
| --- | --- | --- |
| Correct messages | No unexplained difference from an independent implementation | Tested for messages in CI |
| Fast | Cached answers within 2 ms for 95 of 100, 10000 a second on reference hardware | Measured on a busy laptop: about 17000 a second, 95 of 100 within 7.3 ms with 64 questions at once. Not on reference hardware |
| Small | Under 128 MiB for a set workload | Under 5 MB in the same measurement, with almost nothing in memory |
| Clear | Every block shows the exact rule | Built, tested in CI. The answer itself says it |
| Steady | Names keep working when management, sign-in or storage is down | Not built |
