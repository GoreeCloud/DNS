# Integrations

No integration works yet. The [integration plan](../MIPS%20INTEGRATION.md) lists all of them.

| System | Purpose | State |
| --- | --- | --- |
| GoreeCloud UI | Design of all screens | Planned |
| GoreeCloud Mesh | Discovery, health and scoped control | Planned |
| GoreeCloud Identity | Sign-in for people and devices, roles | Planned |
| Open Sync | Allowed settings only, never history or secrets | Planned |
| Wardveil | Threat evidence and policies | Planned |
| GoreeShield | Privacy rules and trackers | Planned |
| Codi | Language and standard library | In use, pinned to one revision |
| Unbound 1.26.3 (BSD) | Checks DNSSEC, as a program of its own | Built from source with a pinned checksum. Tested in CI, not deployed |
| systemd | Starts both programs, and closes them off | Files here, tested in CI, not deployed |
| dnspython (ISC) | Comparison in tests only | In use in CI, pinned with a checksum |

DNS has to keep answering when any of them is down. No secrets belong in this repository.
