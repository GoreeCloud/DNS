# DNSSEC

DNSSEC lets the owner of a domain sign its records, so that a changed answer is noticed. GoreeCloud DNS does not check signatures itself, because we do not write our own cryptography. [Unbound](https://nlnetlabs.nl/projects/unbound/about/) of NLnet Labs does it, running privately on the same computer:

askers → `gcdns` → Unbound → the servers of the domains

- **`gcdns`** decides who may ask, shares the work fairly, remembers answers and talks to the askers.
- **Unbound** asks the servers of the domains itself, starting at the root, and checks every signature. Only this computer can reach it. So no other provider has to be asked, and none sees all questions.

This is a development version. It is tested with made-up zones, and is not deployed anywhere.

## Set it up

```sh
packaging/unbound/build.sh /opt/gcdns        # builds exactly the release that was checked
```

[Running it as a service](service.md) has the rest.

In the file of `gcdns`, the only server is Unbound:

```json
"upstreams": [{ "address": "127.0.0.1", "port": 5335, "checks_dnssec": true }]
```

`checks_dnssec` is refused for a server on another computer, because what it says could be changed on the way. It is also refused next to a server that does not check. Otherwise, an answer that the check refuses would simply come from the other one.

## What askers get

| Case | Answer |
| --- | --- |
| Signed and right | The answer, with the mark AD for those who ask for it or for the records of DNSSEC |
| Not signed at all | The answer, without the mark. Many domains are not signed |
| Changed, expired, not valid yet, or without the signature that has to be there | No answer (SERVFAIL), and the reason as an extended error (RFC 8914) |
| The asker wants to check it itself (CD) | The answer as it came, without the mark |
| Unbound does not run | No answer. Never an unchecked one. What was checked before is still given until its time is over |

An answer from which `gcdns` had to leave something out is never marked.

## Which Unbound

Release 1.26.3 of December 9, 2026, BSD license, built from the source of its makers. Its signature was checked with their key for releases, and the build script accepts only that file. DNS over QUIC and HTTPS, DNSCrypt, Python and outside caches are left out. Several of the faults that 1.26.3 repairs were in such parts. The packages of many Linux systems are older, so look at the [advisories](https://nlnetlabs.nl/projects/unbound/security-advisories/) before you use one.

## How it is tested

`tests/service/dnssec.py` signs zones, some of them wrongly, and asks for them through `gcdns` and Unbound: changed, stripped, old, early and hidden records, a delegation to the wrong key, an unsigned zone, aliases, and names that are not there. It uses the settings of `packaging/unbound/unbound.conf`, but a made-up server instead of the root.

On December 26, 2026, both programs also ran for less than a minute on private ports of one computer, with the real root. `example.com` and `nlnetlabs.nl` came back proven, domains without signatures without the mark, and `dnssec-failed.org`, which is broken on purpose, was refused. That trial and a slower test after it showed two faults, which are repaired: the resolver gave up on the validator too early, and Unbound by itself throws away every answer that took longer than 1.9 seconds.

### A longer trial with the real internet

`tests/service/trial.py` runs both programs on private ports, asks for 134 well-known names, and compares the answers with a public resolver that checks DNSSEC as well. On December 26, 2026, for 25 minutes on a home connection:

- **1,340 questions compared with 1.1.1.1:** 1,326 were the same. In 10, all about `cdc.gov`, ours were proven and theirs were not. Two other public resolvers agreed with ours. Four failed twice in a row.
- **Then 14,512 questions like in a home:** all got an answer, 95 of 100 within 146 ms, but 477 of them were a failure.
- **The cause of most failures** was IPv6 that does not reach the internet. With `prefer-ip4`, 1 of 220 new questions failed, instead of 21 of 220. The one that is left came from comparing random capital letters, and works when it is asked again.
- **Broken on purpose:** both domains were refused, one of them without a reason, because it took too long.
- **Memory:** about 51 MB for both at the end.

The whole trial was not repeated after this repair. When many questions were asked at once several times in a row, the connection stopped passing them on for a short while. So the program asks slowly now.

## Not there yet

A trial in a home over days, automatic updates, and a warning when a new release repairs something. Unbound was not reviewed here. We rely on its makers, on the pinned release and on keeping it closed off.
