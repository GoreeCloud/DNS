# Filters

GoreeCloud DNS can block names from lists: advertisements, trackers, or whatever a home does not want. The lists are files on the same computer. Somebody writes them by hand, or a program fetches them from a website once a day. This is a development version, and nothing is deployed.

```json
"filters": [
  { "name": "Ads", "file": "/var/lib/gcdns-lists/ads.txt", "from": "https://lists.example/ads.txt" },
  { "name": "Mine", "file": "/etc/gcdns/lists/mine.txt" }
],
"blocked": "nowhere"
```

| Setting | Meaning |
| --- | --- |
| `filters` | Up to 100 lists of at most 64 MB each. The name of a list has up to 40 letters, and appears in answers |
| `blocked` | `nowhere`: an address that leads nowhere, `0.0.0.0` or `::`. This is used if the setting is left out. `no such name`: the answer that the name does not exist |
| `from` | The place that a list is fetched from. It has to begin with `https://` |
| `private` | `true` if that place is in a network at home. Otherwise, such places are never asked |

The resolver notices within about 10 seconds that a list has changed, and takes it on without a break. `gcdns check <file>` says how many lines of each list are used.

## Fetching lists

`gcdns-lists <file>` reads the same settings, and fetches every list that has a `from`. With [systemd](service.md), a timer starts it once a day. It is a program of its own. So the resolver never calls websites and never writes files, and what calls websites answers no questions.

A new list only takes the place of the old one if it passes these checks. Otherwise the old one stays, and the program says why:

- It arrived in full, over an encrypted connection, from a website that could prove its name. This also holds for every page that the website sends it on to.
- It is a list. A web page or an empty file has no rules for names.
- It has not lost more than half of its rules. If that is right, `gcdns-lists <file> smaller` takes it.
- It does not block a website that lists come from. Such a list could never be repaired by itself.

These checks find accidents. Whoever makes a list can still block a good name with it, or let a bad one through, so choose lists whose makers you trust. An exception in a list of your own always helps, unless the rule is `$important`.

If a website says that nothing has changed, nothing is sent again. The website learns the address of your home and that GoreeCloud DNS fetches its list, and nothing about questions.

A list that was not fetched yet does not hold up the resolver, because its website could perhaps not be found without it. Until then it blocks nothing, and the resolver says so. If a list breaks later, all rules from before stay.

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
- **A mistake is noticed.** If a list written by hand is missing, or any list has no rule at all, the program does not start.
- **What was blocked is not written down** and not sent anywhere.

A block can be checked with DNSSEC as little as any other changed answer. It never has the mark AD, and a program that checks signatures itself sees that something was changed.

## Tested and measured

`tests/service/filtering.py` compares thousands of random names and lists with a second, slow reading of the same rules in Python. It also covers aliases, broken lists and all kinds of answers. `tests/service/fetching.py` fetches good and bad lists from a made-up website, and changes them while a resolver answers questions.

On December 27, 2026, on a busy four-core laptop: a list with 1,000,000 rules was ready after 3.6 seconds, and the program used 51 MB of memory with it. Four well-known public lists with 773,538 rules together were read in less than 2 seconds. Only 697 of their lines were not used, most of them patterns with `*`. Remembered answers came 20,000 to 26,000 times a second with the large list or without any, so the difference is smaller than the noise of that computer.

## Not there yet

Different lists for different people, patterns, and blocking by address.
