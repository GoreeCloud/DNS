# DNS message reader and writer

`src/dns/message.codi` reads and writes whole DNS messages in Codi. It is a library, not a server: it opens no sockets, uses no cryptography and decides nothing about trust. Everything above it (transports, cache, resolver, policy) can share one place where hostile bytes are checked.

## What it does

- **Reads** the header, questions, answers, authority and additional sections, compressed names, and EDNS with its options. A packet has to be 12 to 65535 bytes, with nothing left over.
- **Keeps names exactly.** A name is a list of labels. Labels may hold any bytes, and capital letters are preserved.
- **Writes out names inside record data** for the types that may compress them: NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO, MX, RP, AFSDB, RT, PX, SRV and NAPTR. The sizes of A, AAAA and TXT are checked. DNAME and KX hold a name too, but never a compressed one. Every other type, DNSSEC records included, stays as the bytes that came (RFC 3597).
- **Writes** messages with compressed owner names, with at most 8 pointers after each other because other software gives up on long chains. A response that is over its limit keeps its question and EDNS only and is marked as cut off, so that the asker tries again over TCP. A signed message is never cut.

## What it refuses on purpose

| Case | Reason |
| --- | --- |
| A pointer that does not lead further back than the last one | It could loop |
| A pointer to a name that does not end before the place pointing to it | RFC 1035 allows only an earlier name. Anything else reads bytes under two meanings |
| A compressed name in DNAME or KX | RFC 6672 and RFC 2230 forbid it |
| A pointer into the header | A name cannot be there |
| More than 524288 labels and pointers followed in one message | A small packet must not cause much work. A full 65535-byte message of long reverse names needs about 290000. The worst 65535-byte packets were refused within 20 ms on a four-core laptop |
| A second EDNS record, one with a name, or one outside the additional section | RFC 6891 |
| A TSIG record that is not the last one | RFC 8945 |
| A TXT record without any text | RFC 1035 requires one string or more |

The reserved header bit is ignored when reading and never written. A time to live with its highest bit set counts as zero (RFC 2181). SIG and NXT are obsolete and are not looked into.

## How it is tested

- `codi test src/dns/message.codi` runs 21 groups: every shorter packet, eleven values in every byte of a sample, loops, limits, sizes and writing back.
- `tests/conformance/compare.py` holds it against [dnspython](https://www.dnspython.org/), an independent implementation. It makes messages and damaged copies, compares every field, and checks that what Codi writes means the same to dnspython. If only one of the two accepts a packet, the test fails, except for the refusals that the script lists and the table above explains.

```sh
codi build src/dns/compare.codi -o compare
python3 -m pip install --require-hashes -r tests/conformance/requirements.txt
python3 tests/conformance/compare.py ./compare --messages 5000 --damaged 40000 --seed 1
```

dnspython is a test tool only. It is not part of the product.

The comparison leaves out dynamic updates (RFC 2136), TSIG, and the obsolete types MD, MF, MB, MG, MR and MINFO, which dnspython treats differently. The unit tests cover updates and TSIG placement.

### Two weaknesses found while building it

1. After a pointer, a crafted name could read on past its own field. The comparison found it. The reader now accepts only names that end before the pointing place.
2. The first work limit counted labels but not pointers, so a long chain of pointers was free. dnspython had the same kind of weakness before 2.9.0 (CVE-2026-114605), and reading about it led to the check here. Pointers count now, and a test sends such a chain.

## Not there yet

UDP ([Codi issue 43](https://github.com/GoreeCloud/codi/issues/43)), a resolver, a cache, DNSSEC validation, checking TSIG signatures, and types with fields of their own for each record. The older `question.codi` stays the reader of the TCP fixture until that is moved over.
