# Threat model

First edition, 2026-12-26, for the planned service and the code that exists. It is a self-review, not an independent assessment. "Built" means that code and tests are in this repository. Everything else is a requirement for the named task, not a protection that exists.

## What has to be protected

1. **Right answers.** People and devices act on them without looking.
2. **The history of who asked for what.** It shows how a family lives.
3. **Names keep working.** Without DNS, everything seems broken.
4. **Control** over rules, zones, accounts and keys.

## Who might attack

- Someone on the internet who sends packets or runs a domain that is asked for.
- Someone on the path between the resolver and other servers.
- A device or person inside the network, on purpose or because it is infected.
- The maker of a filter list, dependency or update.
- Someone with an account who wants more than it allows.

## Boundaries

| From | To | Trust |
| --- | --- | --- |
| Any packet, from clients and from upstream servers | Message reader | None |
| Clients | Resolver | Only after an address rule or a verified identity |
| Resolver | Upstream and authoritative servers | None without DNSSEC or a verified TLS connection |
| Filter lists and imports | Policy | None until checked. Never code. A [list](filters.md) can only block names, or let through what another list blocks. It is fetched encrypted by a program of its own, and checked before it is used. Its maker still has to be trusted |
| Management | Data plane | Signed-in people only, on a separate listener |

## Threats and answers

| Threat | Answer | State |
| --- | --- | --- |
| Malformed packets that stop the program or read outside it | Every read is checked, bad packets become errors, Codi checks positions, comparison and damaged packets in CI | Built for messages |
| Small packets that cause much work, such as pointer chains (CVE-2026-114605 in another library) | One work limit for each message | Built for messages |
| Names that mean one thing here and another elsewhere | Binary labels, strict pointers, comparison with an independent implementation | Built for messages |
| Half an answer used as a whole one | Too long answers keep no records and are marked as cut off | Built for messages |
| A stranger who uses the address of a device in the network | Cookies and TCP show that an address is real, and such questions are counted apart | Built. A device without cookies loses its UDP share and has to use TCP |
| Forged answers and cache poisoning | Random ports and IDs, matching of question and address, 0x20, one question at a time for the same name, only records that belong to the question, TCP after many wrong answers, DNSSEC | Built. Domains without signatures have only the other protections |
| Attacks on DNSSEC itself: downgrade, KeyTrap, NSEC3 rounds | Unbound with its own limits, no way around the check, no trust in the AD bit of others, never AD on a changed answer | Built and tested with made-up zones. The limits of Unbound were not tested here |
| Use as an amplifier or open resolver | Only listed networks, large public ones refused at the start, short refusals, packets of at most 1232 bytes, limits for each asker, cookies | Built |
| Too many connections or slow clients | Limits on time, connections and memory, and a share for each asker | Built. Several listed devices together can still use up all places |
| Rebinding of public names to private addresses | Private addresses in public answers blocked, with exceptions for own zones | DNS-003 |
| Aliases that hide blocked names | Rules apply to every name in the chain | DNS-003 |
| Lists that attack the fetcher or block everything | Fixed fetch rules without private addresses, size limits, a check before use, the last good policy kept | DNS-003 |
| Someone on the path reads or changes questions | DoT, DoH and later DoQ with verified certificates and no silent return to plain DNS | DNS-003 |
| Family history leaks | No history, no names or askers in what the program prints, no asker data to other servers. Later, choices about keeping | Built for forwarding. DNS-004 for the rest |
| Takeover of management | Separate listener, Identity, roles, audit, no sign-up | DNS-004, DNS-006 |
| Zone data or updates by strangers | TSIG and address rules for transfers and updates | DNS-005 |
| Other servers see every question | With Unbound behind it, no provider is asked, and every server learns only its part of a name. Encryption later | Built. Everybody on the way can still read the questions |
| Loss of a node, storage or sign-in | Two independent nodes, last good policy, tested restore | DNS-009 |
| A changed dependency or build | Exact pins with checksums, few dependencies, secret scan, signed builds | Pins built for CI. The rest in DNS-010 |

## Left over

- DNS sees names, not pages. It cannot tell an advertisement from content on the same name.
- Whoever runs the resolver can see its questions. Family members trust the operator.
- A device can use another resolver. Blocking that is a network rule, not a DNS one.
- Codi's compiler and runtime are young. A mistake there affects everything above. Damaged packets in CI lower the risk and do not remove it.

Look at this page again when a listener, parser, transport or trust decision is added.
