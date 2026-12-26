#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Holds the rule for who may ask, whether an address belongs to a network, against Python's `ipaddress`.

addresses.py <built compare program> [--count N] [--seed N]
"""
import argparse, ipaddress as ip, random, subprocess, sys

a = argparse.ArgumentParser(); a.add_argument("program"); a.add_argument("--count", type=int, default=20000); a.add_argument("--seed", type=int, default=1); a = a.parse_args(); R = random.Random(a.seed)

def written(x):
    """One of the ways to write an address."""
    if x.version == 4: return str(x)
    k = R.randrange(4)
    if k == 0: return str(x)
    if k == 1: return x.exploded.upper()
    if k == 2: return ":".join(f"{int.from_bytes(x.packed[i:i + 2], 'big'):x}" for i in range(0, 12, 2)) + ":" + str(ip.IPv4Address(x.packed[12:]))
    return str(x).upper()
def address(bits):
    n = R.getrandbits(bits)
    # Long rows of zeros make the short ways of writing.
    if R.random() < .5: n &= R.getrandbits(bits) & R.getrandbits(bits) & R.getrandbits(bits)
    if R.random() < .3: n &= ~((1 << R.randrange(bits)) - 1)
    return (ip.IPv4Address if bits == 32 else ip.IPv6Address)(n)
def theirs(net, x):
    try:
        if "%" in net or net != net.strip() or "." in net and "/" in net and "." in net.split("/")[1]: return None
        n, y = ip.ip_network(net), ip.ip_address(x.split("%")[0] if ":" in x else x)
    except ValueError: return None
    # IPv4 inside IPv6 is the same address here, so both sides are put in one form.
    full = lambda v: v if v.version == 6 else ip.IPv6Address(b"\0" * 10 + b"\xff\xff" + v.packed)
    wide = n if n.version == 6 else ip.IPv6Network((full(n.network_address), n.prefixlen + 96))
    return "yes" if full(y) in wide else "no"

lines = []
for _ in range(a.count):
    bits = R.choice((32, 128)); x = address(bits); length = R.randint(0, bits); near = ip.ip_network((x, length), strict=False)
    y = (near.network_address + R.randrange(near.num_addresses)) if R.random() < .5 else address(bits) if R.random() < .5 else type(x)(int(x) ^ 1 << R.randrange(bits))
    net, y = f"{written(near.network_address)}/{length}", written(y)
    if R.random() < .3:
        # A slip of the pen.
        t = list(R.choice((net, y))); t[R.randrange(len(t))] = R.choice("0123456789abcdef:./gG%-"); t = "".join(t); net, y = (t, y) if "/" in t else (net, t)
    if " " not in net + y: lines.append((net, y))
r = subprocess.run([a.program], input="".join(f"in {n} {y}\n" for n, y in lines), capture_output=True, text=True, timeout=300); got = r.stdout.splitlines()
if r.returncode or len(got) != len(lines): sys.exit(f"the program stopped: {r.returncode} {r.stderr[-300:]}")
count = {"yes": 0, "no": 0, "refused": 0}; wrong = []; stricter = 0
for (n, y), g in zip(lines, got):
    want = theirs(n, y); g = g.split()[0]; count[g] += 1
    if g == "refused":
        # Python also takes a length such as /08.
        if want is not None:
            if "/" in n and len(n.split("/")[1]) > 1 and n.split("/")[1][0] == "0": stricter += 1
            else: wrong.append((n, y, g, want))
    elif g != want: wrong.append((n, y, g, want))
print(f"seed {a.seed}, {len(lines)} questions: {count}, {stricter} stricter on purpose, {len(wrong)} different"); [print(" ", w) for w in wrong[:10]]
sys.exit(bool(wrong) or min(count.values()) < a.count / 50)
