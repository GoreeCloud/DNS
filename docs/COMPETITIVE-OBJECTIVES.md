# Competitive objectives

The [competitive analysis](../COMPETITIVE%20ANALYSIS.md) describes Unbound, AdGuard Home, Pi-hole, Technitium DNS and NextDNS. GoreeCloud DNS does not match any of them today: it has no server.

| Goal | Measure | State |
| --- | --- | --- |
| Correct messages | No unexplained difference from an independent implementation | Tested for messages in CI |
| Fast | Cached answers within 2 ms for 95 of 100, 10000 a second on reference hardware | Not measured |
| Small | Under 128 MiB for a set workload | Not measured |
| Clear | Every block shows the exact rule | Not built |
| Steady | Names keep working when management, sign-in or storage is down | Not built |
