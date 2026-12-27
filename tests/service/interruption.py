#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""How soon does Unbound answer new names again after an interruption? With our settings and made-up servers on this computer.

Usage: interruption.py <unbound> [--seconds 150]
"""
import argparse, re, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
import dns.exception, dns.flags, dns.message, dns.query, dns.rrset

class Server:
    """Knows every address in `plain.`, unless it is cut off."""
    def __init__(self): self.away = False; self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]; threading.Thread(target=self.work, daemon=True).start()
    def work(self):
        while True:
            data, who = self.s.recvfrom(65535)
            if self.away: continue
            q = dns.message.from_wire(data); r = dns.message.make_response(q); r.flags |= dns.flags.AA
            if q.question[0].rdtype == 1: r.answer.append(dns.rrset.from_text(q.question[0].name, 300, "IN", "A", "192.0.2.1"))
            else: r.authority.append(dns.rrset.from_text("plain.", 300, "IN", "SOA", "ns.plain. admin.plain. 1 3600 600 86400 300"))
            self.s.sendto(r.to_wire(), who)

def main():
    a = argparse.ArgumentParser(); a.add_argument("unbound"); a.add_argument("--seconds", type=float, default=150); a = a.parse_args(); servers = [Server(), Server()]; count = 0
    with tempfile.TemporaryDirectory() as t:
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        c = (Path(__file__).resolve().parents[2] / "packaging/unbound/unbound.conf").read_text().replace("/var/lib/gcdns-unbound", t).replace("@5335", f"@{port}")
        c = re.sub(r"\n    auto-trust-anchor-file:.*", '\n    do-not-query-localhost: no\n    domain-insecure: "plain."', c) + '\nstub-zone:\n    name: "plain."\n' + "".join(f"    stub-addr: 127.0.0.1@{x.port}\n" for x in servers); (Path(t) / "unbound.conf").write_text(c)
        u = subprocess.Popen([a.unbound, "-d", "-c", f"{t}/unbound.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def ask():
            nonlocal count
            count += 1
            try: return dns.query.udp(dns.message.make_query(f"n{count}.plain.", "A"), "127.0.0.1", port=port, timeout=5).rcode() == 0
            except (dns.exception.DNSException, OSError): return False
        try:
            until = time.monotonic() + 15
            while not ask():
                if time.monotonic() > until: raise SystemExit("Unbound does not answer")
                time.sleep(.2)
            for x in servers: x.away = True
            end = time.monotonic() + a.seconds
            while time.monotonic() < end: threading.Thread(target=ask).start(); time.sleep(.5)
            for x in servers: x.away = False
            start = time.monotonic()
            while time.monotonic() - start < 60 and not ask(): time.sleep(.5)
            took = time.monotonic() - start; good = sum(ask() for _ in range(20))
        finally: u.terminate(); u.wait(20)
    print(f"after {a.seconds:g} seconds without servers, new names were answered again within {took:.1f} seconds, and then {good} of 20"); sys.exit(took > 15 or good < 20)

if __name__ == "__main__": main()
