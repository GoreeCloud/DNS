# Forwarding resolver

`src/dns/server.codi` is the first part of GoreeCloud DNS that answers questions. It takes them over UDP and TCP, asks other servers, and remembers answers in memory. **It is a development version.** Nothing is released or deployed, and nobody but its owner decides what it [blocks](filters.md). [DNSSEC](dnssec.md) is checked if Unbound runs behind it.

## Try it

```sh
codi build src/dns/server.codi -o gcdns
./gcdns check examples/home.json
./gcdns serve examples/home.json
dig @127.0.0.1 -p 5300 example.com
```

The addresses of the servers in the example belong to nobody. Put in your own.

| Setting | Meaning |
| --- | --- |
| `listen` | 1 to 8 addresses of this computer |
| `port` | The same one for UDP and TCP. 53 if it is left out |
| `allow` | Networks that may ask. Required. Networks at home, or public ones of at most /24 or /48 |
| `upstreams` | 1 to 8 servers, as addresses, in the order in which they are asked. `checks_dnssec` is for [our own validator](dnssec.md) |
| `cache` | How many answers are remembered, 0 to 1000000. 8192 if it is left out |
| `rate` | How many questions one asker may send in a second, 10 to 100000. 200 if it is left out |
| `filters`, `blocked` | Lists of names to block, see [filters](filters.md). Nothing is blocked if they are left out |

A setting that is unknown, missing or doubled is an error. If one of the places to listen is taken, nothing starts.

## What it does

- **Strangers** outside `allow` get a short refusal over UDP and nothing over TCP. It is never larger than their question. Nothing is asked for them.
- **Other servers learn only the question.** The address and all EDNS options of the asker stay here.
- **An answer has to fit its question:** the same number, name, type and capital letters, from the address and port that was asked. The letters are mixed at random and every question gets a new port, so a stranger has to guess more. After 20 packets that don't fit, or if the letters come back changed, it asks over TCP.
- **Only what belongs to the question is passed on:** records of the name itself and of its aliases.
- **Nothing is claimed that was not checked.** The mark AA is never set. AD is only set if [our own validator](dnssec.md) has proven the answer, whatever another server says.
- **Never half an answer.** What is too long for UDP comes back empty and marked, and the asker tries again over TCP. More than 1232 bytes are never sent in one packet.
- **Many who ask the same at once** are one question to a server.
- **A server that does not answer** is asked last for ten seconds. An asker waits for about five seconds at most.
- **Memory:** an answer stays as long as the shortest time in it, at most a day. That something is not there stays as long as the zone says, at most an hour. That every server failed stays for two seconds.
- **One asker can't use up the resolver.** It gets `rate` questions a second, three eighths of the places for questions that wait for another server, and a quarter of the connections. An IPv6 network of the size /64 counts as one asker. Over UDP, a few short answers a second then ask it to come over TCP, and the rest is dropped.
- **Cookies** (RFC 7873) show that an address is not made up. Askers with a good cookie, or on TCP, are counted apart from the others at the same address. So a stranger who pretends to be a device in your network can't take its share. `dig` and many resolvers use cookies by themselves.
- **It writes down no names and no askers**, neither in files nor in what it prints.

### How the cookies are made

The part of the server is 4 bytes with the time, and 28 bytes from `std.sealing` in Codi: nothing at all, sealed "about" the asker's part, the time and the address. So the AES-256-GCM of the system's OpenSSL vouches for them, and there is no cryptography of our own. A cookie is good for an hour and is renewed after half an hour. The key is new at every start and every day, and the one before stays good until a cookie made with it is too old. RFC 9018 describes another form, made with SipHash, for several servers behind one address. It is not used here, so two resolvers do not accept each other's cookies. An asker then simply gets a new one.

## How it is tested

`tests/service/forwarding.py` runs it between made-up askers and made-up servers on one computer: honest ones, liars, silent ones, servers that cut answers off or change the letters, strangers, crowds, damaged packets and rude connections. `tests/conformance/addresses.py` compares the rule for who may ask with Python's `ipaddress`. The rules on bytes are in `src/dns/forward.codi`, without network and clock, and have their own tests.

### Speed

Measured with `tests/service/speed.py` on December 26, 2026, on a four-core laptop that was very busy with other work. So this is not a comparison with other products. All answers were remembered and marked as proven, and none was lost or wrong.

| Asked | Answers in a second | Half within | 95 of 100 within |
| --- | --- | --- | --- |
| 64 questions at once | 17,152 | 3.4 ms | 7.3 ms |
| 16 questions at once | 17,897 | 0.6 ms | 2.6 ms |
| One after another | 5,699 to 8,155 | 0.1 ms | 0.2 to 0.5 ms |

This needs a Codi in which [those who serve take turns](https://github.com/GoreeCloud/codi/pull/52). Before that, it was 5,663 a second with 64 questions at once. The goal in the plan is 10,000 a second on reference hardware, where it was not measured yet.

## Not there yet

Encryption to askers and servers, cookies towards other servers, and own zones. Dynamic updates, zone transfers and signed questions are refused.
