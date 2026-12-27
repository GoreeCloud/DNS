#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the resolver with lists of names to block, and compares what it blocks with a second, simple reading of the same lists.

filtering.py <built server program> [--names N] [--seed N] [--large N]     `--large`: also a list with N rules, for memory and speed

Everything stays on this computer, with made-up names.
"""
import argparse, json, random, re, signal, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
import dns.exception, dns.flags, dns.message, dns.query, dns.rcode, dns.rdatatype, dns.rrset

done = bad = 0
def ok(good, what, more=""):
    global done, bad
    done += 1
    if not good: bad += 1; print(f"FAIL  {what}\n      {str(more)[:1500]}", flush=True)
    return good

class Server:
    """Knows an address for every name, and some aliases."""
    aliases = {"shop.site.test.": "tracker.ads.test.", "deep.site.test.": "step.site.test.", "step.site.test.": "tracker.ads.test.", "free.site.test.": "tracker.ads.test.", "clean.site.test.": "cdn.other.test."}
    def __init__(self):
        self.asked = []; self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]; threading.Thread(target=self.work, daemon=True).start()
    def work(self):
        while True:
            data, who = self.s.recvfrom(4096); q = dns.message.from_wire(data); r = dns.message.make_response(q, recursion_available=True); n = q.question[0]; name = n.name; self.asked.append(str(name).lower())
            while str(name).lower() in self.aliases: to = self.aliases[str(name).lower()]; r.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", to)); name = dns.name.from_text(to)
            if n.rdtype == 65: r.answer.append(dns.rrset.from_text(name, 60, "IN", "HTTPS", "1 edge.ads.test. alpn=h2" if str(name).lower() == "web.site.test." else "1 . alpn=h2"))
            else: r.answer.append(dns.rrset.from_text(name, 60, "IN", "AAAA" if n.rdtype == 28 else "A", "2001:db8::1" if n.rdtype == 28 else "192.0.2.1"))
            self.s.sendto(r.to_wire(), who)

class Resolver:
    def __init__(self, program, folder, server, lists, **more):
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]
        filters = []
        for name, text in lists.items(): p = Path(folder) / f"{self.port}-{len(filters)}.txt"; p.write_bytes(text if isinstance(text, bytes) else text.encode()); filters.append({"name": name, "file": str(p)})
        self.file = Path(folder) / f"{self.port}.json"; self.file.write_text(json.dumps({"listen": ["127.0.0.1"], "port": self.port, "allow": ["127.0.0.1"], "upstreams": [{"address": "127.0.0.1", "port": server.port}], "rate": 100000, "filters": filters, **more}))
        self.p = subprocess.Popen([program, "serve", str(self.file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); self.first = self.p.stdout.readline()
    def ask(self, name, kind="A", **more): return dns.query.udp(dns.message.make_query(name, kind, use_edns=0, **more), "127.0.0.1", port=self.port, timeout=8)
    def end(self): self.p.send_signal(signal.SIGTERM); return self.p.communicate(timeout=20)
def why(m): return [(int.from_bytes(o.to_wire()[:2], "big"), o.to_wire()[2:].decode()) for o in m.options if int(o.otype) == 15]
def said(m): return [x.to_text() for r in m.answer for x in r]

def model(lists, name):
    """The rules once more, slowly: goes through every line for every name."""
    best = None
    for list_name, text in lists.items():
        for l in text.split("\n"):
            l = l.strip()
            if not l or l[0] in "#![": continue
            if m := re.fullmatch(r"(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(.*)", l): found = [(n, False, False, False) for n in m[1].split() if "." in n]
            elif m := re.fullmatch(r"(@@)?\|\|([\w.-]+)\^(\$important)?", l): found = [(m[2], True, bool(m[1]), bool(m[3]))]
            elif m := re.fullmatch(r"(@@)?\|([\w.-]+)\^(\$important)?", l): found = [(m[2], False, bool(m[1]), bool(m[3]))]
            elif m := re.fullmatch(r"(@@)?(\*\.)?([\w.-]+)", l): found = [(m[3], bool(m[2]), bool(m[1]), False)] if "." in m[3] else []
            else: continue
            for n, below, allow, important in found:
                n = n.lower()
                if name == n or (below and name.endswith("." + n)):
                    rank = (important, allow, len(n))
                    if best is None or rank > best[0]: best = (rank, n)
    return best

def random_lists(R):
    parts = ["a", "b", "ads", "x-1", "_t", "track"]; make = lambda least=1: ".".join(R.choice(parts) for _ in range(R.randint(least, 4))) + R.choice([".test", ".example", ".zip"])
    def line():
        n = make(); n = n.upper() if R.random() < .1 else n
        return R.choice([lambda: f"||{n}^", lambda: f"||{n}^", lambda: f"|{n}^", lambda: f"@@||{n}^", lambda: f"@@|{n}^", lambda: f"||{n}^$important", lambda: f"@@||{n}^$important", lambda: f"0.0.0.0 {n}", lambda: f"127.0.0.1\t{n}  {make()}", lambda: n, lambda: f"*.{n}",
            lambda: f"@@{n}", lambda: f"# {n}", lambda: f"! {n}", lambda: f"||{n}^$third-party", lambda: f"||{n}/x^", lambda: f"/{n}/", lambda: "", lambda: f"  ||{n}^  ", lambda: f"192.0.2.7 {n}"])()
    return {name: "\n".join(line() for _ in range(R.choice([5, 40, 150]))) + "\n||always.test^\n" for name in ("One", "Two", "My own")}, [make(R.choice([1, 2])) for _ in range(400)]

def main():
    a = argparse.ArgumentParser(); a.add_argument("program"); a.add_argument("--names", type=int, default=3000); a.add_argument("--seed", type=int, default=1); a.add_argument("--large", type=int, default=0); a = a.parse_args(); R = random.Random(a.seed)
    with tempfile.TemporaryDirectory() as t:
        s = Server(); lists = {"Ads": "! a list\n||ads.test^\n0.0.0.0 one.test\n||bad.test^$third-party\n", "Mine": "@@||good.ads.test^\n@@||free.site.test^\n"}
        g = Resolver(a.program, t, s, lists); ok(g.first.startswith("ready"), "it starts", g.first); told = [g.p.stdout.readline() for _ in range(2)]; ok(told == ["filter Ads: 2 rules, 1 lines not used\n", "filter Mine: 2 rules, 0 lines not used\n"], "it says how much of each list is used", told)
        m = g.ask("x.ads.test."); ok(said(m) == ["0.0.0.0"] and m.answer[0].ttl == 10 and why(m) == [(15, "Ads: ||ads.test^")] and not m.flags & dns.flags.AD, "a blocked name leads nowhere, with the reason", m); m = g.ask("X.aDs.tEst.", "AAAA"); ok(said(m) == ["::"] and str(m.answer[0].name) == "X.aDs.tEst.", "for IPv6 as well, whatever the letters", m)
        m = g.ask("ads.test.", "HTTPS"); ok(m.rcode() == 0 and not m.answer, "other types get an empty answer", m); ok(not any("ads.test." in x for x in s.asked), "nobody else is asked about a blocked name", s.asked)
        ok(said(g.ask("good.ads.test.")) == ["192.0.2.1"] and said(g.ask("one.test.")) == ["0.0.0.0"] and said(g.ask("x.one.test.")) == ["192.0.2.1"] and said(g.ask("fine.test.")) == ["192.0.2.1"], "exceptions, exact names and all others")
        for n in ("shop.site.test.", "deep.site.test."):
            for turn in ("asked", "from memory"): m = g.ask(n); ok(said(m) == ["0.0.0.0"] and why(m) == [(15, "Ads: ||ads.test^")] and str(m.answer[0].name) == n, f"{n}: an alias of a blocked name is blocked, {turn}", m)
        ok("192.0.2.1" in said(g.ask("free.site.test.")) and "192.0.2.1" in said(g.ask("clean.site.test.")), "an exception for the name itself, and harmless aliases"); m = g.ask("web.site.test.", "HTTPS"); ok(not m.answer and why(m), "an HTTPS record that leads to a blocked name", m)
        q = dns.message.make_query("ads.test.", "A"); q.use_edns(-1); m = dns.query.udp(q, "127.0.0.1", port=g.port, timeout=5); ok(said(m) == ["0.0.0.0"] and m.edns == -1, "whoever does not know EDNS gets the plain answer", m)
        m = dns.query.tcp(dns.message.make_query("ads.test.", "A"), "127.0.0.1", port=g.port, timeout=5); ok(said(m) == ["0.0.0.0"], "over TCP too", m)
        q = dns.message.make_query("x.test.", "A", use_edns=0).to_wire().replace(b"\x01x\x04test", b"\x08x.ads.te\x04test"); q = q.replace(b"\x08x.ads.te\x04test", b"\x05x.ads\x04test"); m = dns.query.udp(dns.message.from_wire(q), "127.0.0.1", port=g.port, timeout=5); ok(said(m) == ["192.0.2.1"], "a point inside of a label is no border", m)
        out, err = g.end(); ok(g.p.returncode == 0 and "test" not in out + err, "it ends, and wrote down no names", out + err)
        g = Resolver(a.program, t, s, lists, blocked="no such name"); m = g.ask("ads.test."); ok(m.rcode() == 3 and not m.answer and why(m), "or there is no such name", m); g.end()

        wrong = []; hits = 0
        for turn in range(max(1, a.names // 400)):
            lists, names = random_lists(R); g = Resolver(a.program, t, s, lists)
            for n in names:
                m = g.ask(n + "."); want = model(lists, n); got = why(m); blocked = said(m) == ["0.0.0.0"]
                hits += blocked
                if blocked != (want is not None and not want[0][1]) or bool(got) != blocked or (blocked and got[0][1].split(": ")[1].strip("|^").replace("^$important", "").lower() != want[1]): wrong.append((n, want, got, said(m)))
            g.end()
        ok(not wrong and hits > 100, f"{len(wrong)} of {a.names} random names are not as in the slow reading", wrong[:3])

        for name, text, part in (("a web page", "<html>\n<body>404</body>\n", "no rule for names"), ("an empty file", "", "no rule for names"), ("rubbish", bytes(R.getrandbits(8) for _ in range(5000)).replace(b".", b""), "no rule for names")):
            g = Resolver(a.program, t, s, {"Ads": text}); out, err = g.p.communicate(timeout=20); ok(g.p.returncode != 0 and not g.first and part in err and "Ads" in err, f"{name} instead of a list is a mistake", out + err)
        g.file.write_text(g.file.read_text().replace("-0.txt", "-9.txt")); r = subprocess.run([a.program, "check", str(g.file)], capture_output=True, text=True); ok(r.returncode != 0 and "Ads" in r.stderr, "so is a file that is not there", r.stderr)
        if a.large:
            text = "\n".join(f"||{R.getrandbits(40):x}.{R.choice(['ads', 'track', 'cdn'])}{i % 997}.example^" for i in range(a.large)); start = time.monotonic(); g = Resolver(a.program, t, s, {"Large": text}); took = time.monotonic() - start
            kb = next(int(l.split()[1]) for l in Path(f"/proc/{g.p.pid}/status").read_text().splitlines() if l.startswith("VmRSS")); some = [l.strip("|^") for l in R.sample(text.split("\n"), 300)]; ok(all(said(g.ask("x." + n + ".")) == ["0.0.0.0"] for n in some), "names from the large list are blocked"); ok(said(g.ask("fine.example.")) == ["192.0.2.1"], "and others are not")
            print(f"{a.large} rules, {len(text) / 1e6:.0f} MB of text: ready after {took:.1f} seconds, with {kb / 1024:.0f} MB of memory"); g.end()
    print(f"{done} checks, {bad} failed, seed {a.seed}"); sys.exit(bad > 0)

if __name__ == "__main__": main()
