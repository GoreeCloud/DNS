#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Asks a running `gcdns` for well-known names for some days, slowly and at random, and prints one line for every hour.

Usage: watch.py [--port 5300] [--hours 72] [--every 2]     seconds between two questions, on average
"""
import argparse, collections, json, random, time
import dns.exception, dns.flags, dns.message, dns.query, dns.rcode
from trial import BROKEN, NAMES, RIGHT

def main():
    a = argparse.ArgumentParser(); a.add_argument("--port", type=int, default=5300); a.add_argument("--hours", type=float, default=72); a.add_argument("--every", type=float, default=2); a.add_argument("--report", type=float, default=3600); a = a.parse_args()
    names = [n for n in NAMES if not n.startswith("no-such")]
    def ask(name, kind):
        q = dns.message.make_query(name, kind, want_dnssec=True, payload=1232); start = time.monotonic()
        try:
            m = (dns.query.tcp if random.random() < .05 else dns.query.udp)(q, "127.0.0.1", port=a.port, timeout=8)
            if m.flags & dns.flags.TC: m = dns.query.tcp(q, "127.0.0.1", port=a.port, timeout=8)
        except (dns.exception.DNSException, OSError) as e: return type(e).__name__, None, (time.monotonic() - start) * 1000
        return dns.rcode.to_text(m.rcode()), m, (time.monotonic() - start) * 1000
    begin = time.monotonic(); end = begin + a.hours * 3600; whole = collections.Counter(); print(json.dumps({"start": time.strftime("%F %T"), "hours": a.hours}), flush=True)
    while time.monotonic() < end:
        found = collections.Counter(); took = []; stop = min(end, time.monotonic() + a.report)
        while time.monotonic() < stop:
            n, k = random.choice(names), random.choice(["A", "A", "AAAA", "HTTPS", "MX", "TXT"]); r, m, t = ask(n, k); took.append(t); found["asked"] += 1
            if m is not None and m.flags & dns.flags.AD: found["proven"] += 1
            if r != "NOERROR":
                found["failed"] += 1; time.sleep(6); again = ask(n, k)[0]; found["still failed after 6 seconds"] += again != "NOERROR"
                print(json.dumps({"at": time.strftime("%F %T"), "name": n, "kind": k, "said": r, "ms": round(t), "again": again}), flush=True)
            time.sleep(random.expovariate(1 / a.every))
        # What is broken has to be refused, and what is signed has to be proven.
        for n in BROKEN: found["broken but answered"] += ask(n, "A")[0] == "NOERROR"
        m = ask(RIGHT[0], "A")[1]; found["signed but not proven"] += m is None or not m.flags & dns.flags.AD
        whole.update(found); took.sort(); print(json.dumps({"until": time.strftime("%F %T"), **found, "half within ms": round(took[len(took) // 2], 1), "95 of 100 within ms": round(took[int(len(took) * .95)], 1), "slowest ms": round(took[-1])}), flush=True)
    print(json.dumps({"all": True, **whole}), flush=True)

if __name__ == "__main__": main()
