# DNSSEC

DNSSEC lets the owner of a domain sign its records, so that a changed answer is noticed. GoreeCloud DNS does not check signatures itself, because we do not write our own cryptography. [Unbound](https://nlnetlabs.nl/projects/unbound/about/) of NLnet Labs does it, running privately on the same computer:

askers → `gcdns` → Unbound → the servers of the domains

- **`gcdns`** decides who may ask, shares the work fairly, remembers answers and talks to the askers.
- **Unbound** asks the servers of the domains itself, starting at the root, and checks every signature. Only this computer can reach it. So no other provider has to be asked, and none sees all questions.

This is a development version. It is tested with made-up zones, and is not deployed anywhere.

## Set it up

```sh
packaging/unbound/build.sh /opt/gcdns-unbound        # builds exactly the release that was checked
/opt/gcdns-unbound/sbin/unbound-checkconf packaging/unbound/unbound.conf
```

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

## Not there yet

A longer trial with the real internet, a service file, automatic updates, and a warning when a new release repairs something. Unbound was not reviewed here. We rely on its makers, on the pinned release and on keeping it closed off.
