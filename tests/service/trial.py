#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs `gcdns` and Unbound for a while with the real internet, on private ports of this computer, and compares them with a public
resolver that checks DNSSEC as well. A trial, not a test: it needs the internet, and answers of large sites differ by place and time.

Usage: trial.py <gcdns> <folder with unbound> [--minutes 20] [--compare 1.1.1.1]

Only the well-known names below are asked for, also from the public resolver. Nothing about this computer or its owner is.
"""
import argparse, collections, json, random, socket, statistics, subprocess, tempfile, threading, time
from pathlib import Path
import dns.exception, dns.flags, dns.message, dns.query, dns.rcode

ROOT = Path(__file__).resolve().parents[2]
NAMES = """example.com example.org example.net iana.org icann.org ietf.org isc.org nlnetlabs.nl ripe.net arin.net apnic.net lacnic.net afrinic.net internetsociety.org rfc-editor.org
cloudflare.com quad9.net dns.google google.com youtube.com gmail.com android.com apple.com icloud.com microsoft.com office.com live.com bing.com github.com gitlab.com codeberg.org
amazon.com netflix.com spotify.com reddit.com wikipedia.org wikimedia.org archive.org mozilla.org firefox.com debian.org ubuntu.com kernel.org gnu.org python.org rust-lang.org golang.org
nodejs.org npmjs.com docker.com postgresql.org sqlite.org nginx.org apache.org letsencrypt.org eff.org torproject.org signal.org whatsapp.com telegram.org zoom.us slack.com discord.com
nasa.gov noaa.gov weather.gov nih.gov cdc.gov usps.com irs.gov loc.gov nist.gov europa.eu bund.de gov.uk bbc.co.uk nytimes.com cnn.com reuters.com npr.org nos.nl svt.se nic.cz nic.br
denic.de sidn.nl internetstiftelsen.se norid.no switch.ch afnic.fr dnssec-deployment.org paypal.com visa.com ebay.com walmart.com target.com costco.com homedepot.com ups.com fedex.com
steampowered.com epicgames.com nintendo.com playstation.com xbox.com roblox.com minecraft.net twitch.tv vimeo.com pinterest.com linkedin.com x.com facebook.com instagram.com tiktok.com
adobe.com dropbox.com proton.me fastmail.com yahoo.com duckduckgo.com openstreetmap.org weather.com accuweather.com imdb.com stackoverflow.com mit.edu stanford.edu harvard.edu
no-such-name.example.com no-such-name.nlnetlabs.nl no-such-name-here.org no-such-top-level-name""".split()
# Broken on purpose by their owners. The second list is right.
BROKEN = ["dnssec-failed.org", "sigfail.verteiltesysteme.net"]; RIGHT = ["sigok.verteiltesysteme.net"]
KINDS = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "HTTPS", "DS", "DNSKEY", "CAA"]

def free():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
def memory(p): return next(int(l.split()[1]) / 1024 for l in Path(f"/proc/{p.pid}/status").read_text().splitlines() if l.startswith("VmRSS"))
def spread(x): x = sorted(x); return f"half within {statistics.median(x):.0f} ms, 95 of 100 within {x[int(len(x) * .95)]:.0f} ms, slowest {x[-1]:.0f} ms" if x else "none"

def main():
    a = argparse.ArgumentParser(); a.add_argument("program"); a.add_argument("unbound", type=Path); a.add_argument("--minutes", type=float, default=20); a.add_argument("--compare", default="1.1.1.1"); a = a.parse_args()
    with tempfile.TemporaryDirectory() as t:
        t = Path(t); subprocess.run([a.unbound / "unbound-anchor", "-a", t / "root.key"]); inner, port = free(), free()
        (t / "u.conf").write_text((ROOT / "packaging/unbound/unbound.conf").read_text().replace("/var/lib/gcdns-unbound", str(t)).replace("@5335", f"@{inner}"))
        c = json.loads((ROOT / "packaging/systemd/gcdns.json").read_text()); c["listen"] = ["127.0.0.1"]; c["port"] = port; c["upstreams"][0]["port"] = inner; (t / "g.json").write_text(json.dumps(c))
        u = subprocess.Popen([a.unbound / "unbound", "-d", "-c", t / "u.conf"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True); g = subprocess.Popen([a.program, "serve", t / "g.json"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try: trial(a, g, u, port, inner)
        finally:
            print("ended", time.strftime("%H:%M:%S"))
            for name, p in (("gcdns", g), ("unbound", u)): p.terminate(); said = p.communicate(timeout=30)[0]; print(f"{name} ended with {p.returncode}, and printed {len(said.splitlines())} lines: {said[-600:].strip()}")

def trial(a, g, u, port, inner):
    g.stdout.readline(); time.sleep(1); lock = threading.Lock(); first, again, seen, silent = [], [], set(), []; found = collections.Counter(); odd = {}; end = time.monotonic() + a.minutes * 60; sizes = []
    def ask(name, kind, tcp=False):
        q = dns.message.make_query(name, kind, want_dnssec=True, payload=1232); q.flags |= dns.flags.AD; start = time.monotonic()
        try: m = (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=port, timeout=8); cut = m.flags & dns.flags.TC; m = dns.query.tcp(q, "127.0.0.1", port=port, timeout=8) if cut else m
        except (dns.exception.DNSException, OSError) as e: m = None; silent.append((name, kind, repr(e)[:80]))
        return m, (time.monotonic() - start) * 1000
    def other(name, kind):
        q = dns.message.make_query(name, kind, want_dnssec=True); q.flags |= dns.flags.AD
        for _ in range(3):
            try: return dns.query.tcp(q, a.compare, timeout=8)
            except (dns.exception.DNSException, OSError): time.sleep(1)
    said = lambda m: (dns.rcode.to_text(m.rcode()), bool(m.flags & dns.flags.AD))
    why = lambda m: [o.to_text() for o in m.options if o.otype == 15]
    def direct(name, kind):
        """What Unbound says without `gcdns`."""
        start = time.monotonic()
        try: m = dns.query.tcp(dns.message.make_query(name, kind, want_dnssec=True), "127.0.0.1", port=inner, timeout=20); return f"{said(m)} {why(m)} after {(time.monotonic() - start) * 1000:.0f} ms"
        except (dns.exception.DNSException, OSError) as e: return repr(e)[:60]
    begin = time.monotonic()
    def differs(name, kind):
        m, took = ask(name, kind)
        with lock: first.append(took)
        if m is None: return "silent"
        o = other(name, kind)
        if o is None: return "not compared"
        if said(m) != said(o): return f"ours {said(m)} {why(m)}, theirs {said(o)}", f"{took:.0f} ms, Unbound itself: {direct(name, kind)}"
        return "same" if {r.rdtype for r in m.answer} == {r.rdtype for r in o.answer} else "same result, other records"
    work = [(n, k) for n in NAMES + RIGHT for k in KINDS]; random.shuffle(work)
    def compare():
        while True:
            # Slowly: a home connection, or the servers, may stop answering somebody who asks for too much at once.
            time.sleep(.5)
            with lock:
                if not work: return
                w = work.pop()
            r = differs(*w); tries = [r]
            for _ in range(2):
                if isinstance(r, tuple): time.sleep(5); r = differs(*w); tries.append(r)
            if len(tries) > 1: odd[w] = (f"{time.monotonic() - begin:.0f} s after the start", tries); r = "different three times" if isinstance(r, tuple) else r + ", but not at first"
            with lock:
                found[r] += 1
    threads = [threading.Thread(target=compare) for _ in range(2)]; [x.start() for x in threads]; [x.join() for x in threads]
    print(f"compared with {a.compare}: {dict(found)}"); [print(f"  {n} {k}: {r}") for (n, k), r in sorted(odd.items())]
    print("first time: " + spread(first), flush=True)
    for n in BROKEN: m, took = ask(n, "A"); print(f"{n}: {'no answer' if m is None else dns.rcode.to_text(m.rcode())}, reasons {[int(o.code) for o in m.options if o.otype == 15] if m else ''}, {took:.0f} ms")
    # Afterwards like a home: known names again and again, and records run out.
    wrong = 0; before = len(silent)
    while time.monotonic() < end:
        n, k = random.choice(NAMES[:-4]), random.choice(["A", "A", "AAAA", "HTTPS"]); m, took = ask(n, k, random.random() < .05); again.append(took); wrong += m is not None and m.rcode() != 0
        if len(again) % 500 == 1: sizes.append((memory(g), memory(u)))
        time.sleep(random.expovariate(20))
    print(f"then {len(again)} questions like in a home: " + spread(again) + f", {wrong} failed, {len(silent) - before} without an answer")
    print(f"without an answer in all: {len(silent)} {silent[:5]}"); sizes.append((memory(g), memory(u))); print("memory of gcdns and Unbound in MB, over time: " + ", ".join(f"{x:.0f}+{y:.0f}" for x, y in sizes[:: max(1, len(sizes) // 8)]))

if __name__ == "__main__": main()
