# Security
Private recursion and admin by default, explicit ACL and device enrollment, no open sign-up; independently hosted operators create first admin and invite accounts. Temporary password only permits replacement; account changes audited via Identity according to policy; ordinary users cannot invite. RBAC, separate management listener, scoped API/IPC/MCP, TLS validation, short-lived credentials, rate limits, least privilege and input validation. DNSSEC validation, trust anchor rollover, no forged AD bit on rewritten answers; cache poisoning/rebinding/amplification/malformed packet/resource exhaustion defenses, bounded queues, filter fetch SSRF protection, signed revision validation, isolated authoritative service and TSIG/zone transfer ACLs. Safe rollback and configuration validation; no silent downgrade or open resolver. Redact credentials and family details; operator endpoint defaults absent. SBOM, pinned deps, secret scan, artifact signatures, vulnerability and conformance gates. See the [threat model](docs/threat-model.md); negative authorization tests required. No security guarantee until evidence.

## Report a problem

Security problems in DNS go to **GoreeCloud Support**, like those of every GoreeCloud product. Please don't open a public issue.

1. Open the [private form](https://github.com/GoreeCloud/support/security/advisories/new). Only GoreeCloud can read what you write there. You need a GitHub account.
2. Write "DNS", and the version or the commit.
3. Say what happens and how to make it happen again. Leave out passwords, keys and personal data, yours and those of other people.

Support has no server of its own yet. Until it has, this form on GitHub takes its place.
