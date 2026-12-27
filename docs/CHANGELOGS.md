# Changelogs

Nothing has been released. The [product changelog](../CHANGELOG.md) covers the plan, this page covers the code.

## 2026-12-27: lists from websites

- Added `gcdns-lists`, which [fetches lists](filters.md) over HTTPS and checks them before they replace the old ones, with a timer for once a day.
- The resolver takes changed lists on while it runs.
- Changed: `install.sh` needs both programs. The resolver now runs as a user of its own that can't sign in, so that it can read the lists.

## 2026-12-27: filters

- Added [filters](filters.md): lists of names to block, from files in the usual formats, with exceptions, with the reason in every answer, and also for names that hide behind an alias.

## 2026-12-27: container and a trial for days

- Added an [image](service.md) with both programs, built from source with fixed revisions, and settings for a trial that nobody can reach.
- Added `tests/service/watch.py`, which asks slowly for days and counts.

## 2026-12-26: services

- Added [services for systemd](service.md) for the resolver and Unbound, a program that installs and removes them, and a test on a throwaway computer.
- Fixed: after an interruption of the connection, new names could fail for up to 15 minutes.
- Fixed: with IPv6 addresses that do not reach the internet, every tenth new question failed. Found in a [trial with the real internet](dnssec.md), which `tests/service/trial.py` can repeat.
- Added `tests/service/speed.py`, which measures how many remembered answers there are in a second.

## 2026-12-26: DNSSEC

- Added [DNSSEC](dnssec.md) with Unbound 1.26.3 behind the resolver, built from a pinned file, with settings and a test with made-up zones.
- Security: there is no way around the check. A validator has to be on the same computer, and can't be mixed with servers that don't check.
- Fixed: the random capital letters of a question could show up in the target of an alias.

## 2026-12-26: limits and cookies

- Added a share for each asker: questions in a second, waiting questions and connections.
- Added DNS cookies for askers, so that a made-up sender can't take the share of a real device.

## 2026-12-26: forwarding

- Added a first [forwarding resolver](forwarding.md) over UDP and TCP, with a cache in memory. It is a development version.
- Moved to a revision of Codi with packets and with a repair for new C compilers, and removed the workaround.
- Added an end-to-end test with made-up servers, and a comparison of the rule for who may ask.

## 2026-12-26: whole DNS messages

- Added a reader and writer for whole DNS messages in Codi: all sections, compressed names and EDNS. See [message codec](message-codec.md).
- Added a comparison with an independent implementation, with damaged packets, to every test run.
- Added the [threat model](threat-model.md).
- Security: names may only point to earlier names, and pointer chains count as work.

## 2026-12-26: TCP fixture

- Added a synthetic answer and one bounded exchange over local TCP ([pull request 3](https://github.com/GoreeCloud/DNS/pull/3)).

## 2026-12-26: first question reader

- Added a strict reader for one classic question ([pull request 2](https://github.com/GoreeCloud/DNS/pull/2)).
