# Filters

GoreeCloud DNS can block names from lists: advertisements, trackers, or whatever a home does not want. The lists are files on the same computer. This is a development version, and nothing is deployed.

```json
"filters": [
  { "name": "Ads", "file": "/etc/gcdns/ads.txt" },
  { "name": "Mine", "file": "/etc/gcdns/mine.txt" }
],
"blocked": "nowhere"
```

| Setting | Meaning |
| --- | --- |
| `filters` | Up to 100 lists of at most 64 MB each. The name of a list has up to 40 letters, and appears in answers |
| `blocked` | `nowhere`: an address that leads nowhere, `0.0.0.0` or `::`. This is used if the setting is left out. `no such name`: the answer that the name does not exist |

A list is read when the program starts. After a change, restart it. `gcdns check <file>` says how many lines of each list are used.

## What can be in a list

| Line | Blocks |
| --- | --- |
| `\|\|ads.example^` | `ads.example` and everything below it |
| `\|ads.example^` or `ads.example` | Only `ads.example` |
| `*.ads.example` | `ads.example` and everything below it |
| `0.0.0.0 ads.example`, also with `127.0.0.1`, `::` or `::1` | Only `ads.example`, as in a hosts file |
| `@@` before any of the rules above, except a line of a hosts file | Nothing. It is an exception and lets the name through |
| `$important` after `^` | The rule wins over all that are not important |
| `#` or `!` at the beginning | Nothing. It is a remark |

Everything else is counted as not used: rules for web pages, patterns with `*` or `/…/` in them, other options after `$`, and hosts lines with an address that leads somewhere. One of those options, `$badfilter`, switches off a rule of the same list, so that rule keeps blocking here.

A few lists give plain names and mean everything below them as well. Use their version with `||` or `*.`.

**Which rule wins:** an important exception, then an important block, then an exception, then a block. It does not matter in which list they are, so an exception in one list also counts for the others.

## What it does

- **Every block says why.** The answer has the list and the rule as an extended error (RFC 8914), for example `Ads: ||ads.example^`. `dig` shows it. Only those who may ask can see it.
- **Hidden behind an alias.** If a harmless name leads to a blocked one, with an alias or an HTTPS record, the answer is blocked too. An exception for the name that was asked for lets it through.
- **Nobody else learns about it.** Other servers are not asked for a blocked name.
- **A mistake is noticed.** If a file is missing, or has no rule at all, as with a web page instead of a list, the program does not start.
- **No list is written down or sent anywhere,** and neither is what was blocked.

A block can be checked with DNSSEC as little as any other changed answer. It never has the mark AD, and a program that checks signatures itself sees that something was changed.

## Tested and measured

`tests/service/filtering.py` compares thousands of random names and lists with a second, slow reading of the same rules in Python. It also covers aliases, broken lists and all kinds of answers.

On December 27, 2026, on a busy four-core laptop: a list with 1,000,000 rules was ready after 3.6 seconds, and the program used 51 MB of memory with it. Four well-known public lists with 773,538 rules together were read in less than 2 seconds. Only 697 of their lines were not used, most of them patterns with `*`. Remembered answers came 20,000 to 26,000 times a second with the large list or without any, so the difference is smaller than the noise of that computer.

## Not there yet

Fetching lists and keeping them current, changes without a restart, different lists for different people, patterns, and blocking by address.
