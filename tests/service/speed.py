#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""How many remembered answers `gcdns` gives in a second, on this computer and with made-up names. This is a measurement, not a test.

Usage: speed.py <gcdns> [more programs to compare] [--seconds 5] [--turns 3] [--callers 4] [--at-once 16] [--list file]
"""
import argparse, json, os, socket, statistics, subprocess, tempfile, threading
from pathlib import Path
import dns.flags, dns.message, dns.query, dns.rrset

NAMES = 500
class Validator:
    """Stands in for Unbound: every name has an address, and is proven."""
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]; threading.Thread(target=self.work, daemon=True).start()
    def work(self):
        while True:
            data, who = self.s.recvfrom(4096); q = dns.message.from_wire(data); r = dns.message.make_response(q, recursion_available=True); r.flags |= dns.flags.AD
            r.answer.append(dns.rrset.from_text(q.question[0].name, 86400, "IN", "A", "192.0.2.1")); self.s.sendto(r.to_wire(), who)

def free():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def once(program, caller, a):
    lists = {"filters": [{"name": "List", "file": a.list}]} if a.list else {}
    v = Validator(); port = free()
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump({"listen": ["127.0.0.1"], "port": port, "allow": ["127.0.0.0/8"], "upstreams": [{"address": "127.0.0.1", "port": v.port, "checks_dnssec": True}], "cache": 8192, "rate": 100000, **lists}, f); f.flush()
        p = subprocess.Popen([program, "serve", f.name], stdout=subprocess.PIPE, text=True)
        try:
            if not p.stdout.readline().startswith("ready"): raise SystemExit(f"{program} did not start")
            for i in range(NAMES): dns.query.udp(dns.message.make_query(f"n{i}.speed.test.", "A"), "127.0.0.1", port=port, timeout=5)
            out = subprocess.run([caller, *map(str, (port, a.seconds, a.callers, a.at_once, NAMES))], capture_output=True, text=True, check=True).stdout
        finally: p.terminate(); p.wait(20)
    return [float(x) for x in out.split()]

def main():
    a = argparse.ArgumentParser(); a.add_argument("programs", nargs="+"); a.add_argument("--seconds", type=float, default=5); a.add_argument("--turns", type=int, default=3)
    a.add_argument("--callers", type=int, default=4); a.add_argument("--at-once", type=int, default=16); a.add_argument("--list", help="a file with names to block"); a = a.parse_args(); all = {p: [] for p in a.programs}
    with tempfile.TemporaryDirectory() as t:
        caller = f"{t}/speed"; subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-pthread", str(Path(__file__).with_name("speed.c")), "-o", caller], check=True)
        # In turns, so that other work on the computer slows all of them.
        for _ in range(a.turns):
            for p in a.programs: all[p].append(once(p, caller, a))
    print(f"{os.cpu_count()} cores, load {os.getloadavg()[0]:.1f}, {a.callers} callers with {a.at_once} questions at once, {a.turns} turns of {a.seconds:g} seconds")
    for p, runs in all.items():
        rate, half, most, slow = (statistics.median(r[i] for r in runs) for i in range(4))
        print(f"{p}: {rate:.0f} a second ({min(r[0] for r in runs):.0f} to {max(r[0] for r in runs):.0f}), half within {half:.2f} ms, 95 of 100 within {most:.2f} ms, 99 within {slow:.2f} ms, lost {sum(r[4] for r in runs):.0f}, wrong {sum(r[5] for r in runs):.0f}")

if __name__ == "__main__": main()
