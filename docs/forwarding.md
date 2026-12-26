# Forwarding resolver

`src/dns/server.codi` is the first part of GoreeCloud DNS that answers questions. It takes them over UDP and TCP, asks other servers, and remembers answers in memory. **It is a development version.** Nothing is released or deployed, it does not check DNSSEC itself, and it does not filter anything.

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
| `upstreams` | 1 to 8 servers, as addresses, in the order in which they are asked |
| `cache` | How many answers are remembered, 0 to 1000000. 8192 if it is left out |

A setting that is unknown, missing or doubled is an error. If one of the places to listen is taken, nothing starts.

## What it does

- **Strangers** outside `allow` get a short refusal over UDP and nothing over TCP. It is never larger than their question. Nothing is asked for them.
- **Other servers learn only the question.** The address and all EDNS options of the asker stay here.
- **An answer has to fit its question:** the same number, name, type and capital letters, from the address and port that was asked. The letters are mixed at random and every question gets a new port, so a stranger has to guess more. After 20 packets that don't fit, or if the letters come back changed, it asks over TCP.
- **Only what belongs to the question is passed on:** records of the name itself and of its aliases.
- **Nothing is claimed that was not checked.** The marks AD and AA are never set, whatever the other server says.
- **Never half an answer.** What is too long for UDP comes back empty and marked, and the asker tries again over TCP. More than 1232 bytes are never sent in one packet.
- **Many who ask the same at once** are one question to a server.
- **A server that does not answer** is asked last for ten seconds. An asker waits for about five seconds at most.
- **Memory:** an answer stays as long as the shortest time in it, at most a day. That something is not there stays as long as the zone says, at most an hour. That every server failed stays for two seconds.
- **It writes down no names and no askers**, neither in files nor in what it prints.

## How it is tested

`tests/service/forwarding.py` runs it between made-up askers and made-up servers on one computer: honest ones, liars, silent ones, servers that cut answers off or change the letters, strangers, crowds, damaged packets and rude connections. `tests/conformance/addresses.py` compares the rule for who may ask with Python's `ipaddress`. The rules on bytes are in `src/dns/forward.codi`, without network and clock, and have their own tests.

### Speed

Measured once on December 26, 2026, on a four-core laptop that was very busy with other work, so this is not a comparison with other products: 6,993 remembered answers a second, half of them within 0.2 ms when asked one after another, and less than 5 MB of memory. The goal in the plan is 10,000 a second.

## Not there yet

DNSSEC validation, encryption to askers and servers, DNS cookies, a limit on questions per asker, filters, own zones, and asking the root servers without a forwarder. Dynamic updates, zone transfers and signed questions are refused.
