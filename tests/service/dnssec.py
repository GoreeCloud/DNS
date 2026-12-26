#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks DNSSEC through gcdns and Unbound, with made-up zones that are signed here, some of them wrongly.

dnssec.py <built server program> <unbound program> <unbound-checkconf program>

The zone `test.` has a key that Unbound is told to trust. `plain.` has no signatures. Everything stays on this computer: Unbound
gets the settings of packaging/unbound/unbound.conf, except that it asks a made-up server instead of the root.
"""
import datetime, importlib.util, re, signal, socket, subprocess, sys, tempfile, threading, time, warnings
from pathlib import Path
warnings.filterwarnings("ignore", "DSA is deprecated")
import dns.dnssec, dns.flags, dns.message, dns.name, dns.node, dns.query, dns.rcode, dns.rdataclass, dns.rdataset, dns.rdatatype, dns.rrset, dns.zone
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("forwarding", ROOT / "tests/service/forwarding.py"); f = importlib.util.module_from_spec(spec); f.__name__ = "forwarding"
exec(compile((ROOT / "tests/service/forwarding.py").read_text().rsplit("\n\nmain()", 1)[0], "forwarding.py", "exec"), f.__dict__); ok, until, quiet = f.ok, f.until, f.quiet
NOW = datetime.datetime.now(datetime.timezone.utc); DAY = datetime.timedelta(days=1); T = dns.rdatatype

class Signed:
    """A zone with one key, and with NSEC records that prove what is not there."""
    def __init__(self, origin, text, key, algorithm):
        self.origin = dns.name.from_text(origin); self.key = key; self.dnskey = dns.dnssec.make_dnskey(key.public_key(), algorithm, flags=257)
        self.zone = dns.zone.from_text(text, self.origin, relativize=False, check_origin=False)
        soa = self.zone.find_rdataset(self.origin, "SOA"); self.zone.find_node(self.origin, create=True).replace_rdataset(dns.rdataset.from_rdata(300, self.dnskey))
        names = sorted(self.zone.nodes); self.names = names
        for i, n in enumerate(names):
            kinds = sorted({int(r.rdtype) for r in self.zone[n]} | {46, 47}); cut = n != self.origin and any(r.rdtype == T.NS for r in self.zone[n])
            self.zone[n].replace_rdataset(dns.rdataset.from_text("IN", "NSEC", 300, f"{names[(i + 1) % len(names)]} " + " ".join(T.to_text(k) for k in kinds)))
        self.signatures = {}
        for n in names:
            cut = n != self.origin and any(r.rdtype == T.NS for r in self.zone[n])
            for r in list(self.zone[n]):
                if not (cut and r.rdtype == T.NS): self.signatures[(n, int(r.rdtype))] = self.sign(n, r)
    def sign(self, name, rdataset, begin=NOW - DAY, end=NOW + 30 * DAY):
        rr = dns.rrset.RRset(name, 1, rdataset.rdtype); rr.update(rdataset); s = dns.dnssec.sign(rr, self.key, self.origin, self.dnskey, inception=begin, expiration=end); out = dns.rrset.RRset(name, 1, T.RRSIG, rdataset.rdtype); out.add(s, 300); return out
    def get(self, name, kind):
        """The records with their signature, or an empty list."""
        n = self.zone.nodes.get(name); r = n and n.get_rdataset(1, kind)
        if not r: return []
        rr = dns.rrset.RRset(name, 1, r.rdtype); rr.update(r); return [rr] + ([self.signatures[(name, int(r.rdtype))]] if (name, int(r.rdtype)) in self.signatures else [])
    def before(self, name): return max((n for n in self.names if n <= name), default=self.names[-1])

class Authority:
    """Answers for all made-up zones, and spoils some answers on the way."""
    def __init__(self, zones):
        self.zones = zones; self.asked = []
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.udp.bind(("127.0.0.1", 0)); self.port = self.udp.getsockname()[1]; self.tcp = socket.socket(); self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: self.tcp.bind(("127.0.0.1", self.port)); break
            except OSError: self.udp.close(); self.tcp.close()
        self.tcp.listen(50)
        for x in (self.packets, self.calls): threading.Thread(target=x, daemon=True).start()
    def packets(self):
        while True:
            data, who = self.udp.recvfrom(65535); threading.Thread(target=self.packet, args=(data, who), daemon=True).start()
    def packet(self, data, who):
        try:
            if b"\x04late" in data.lower(): time.sleep(.25)
            self.udp.sendto(self.answer(data).to_wire(max_size=65535), who)
        except Exception as e: print("authority:", repr(e))
    def calls(self):
        while True:
            c, _ = self.tcp.accept()
            with c:
                try: q, _ = dns.query.receive_tcp(c, time.time() + 5); dns.query.send_tcp(c, self.answer(q.to_wire()))
                except Exception: pass
    def answer(self, data):
        q = dns.message.from_wire(data); name = dns.name.from_text(q.question[0].name.to_text().lower()); kind = q.question[0].rdtype; self.asked.append((str(name), T.to_text(kind))); r = dns.message.make_response(q); r.flags |= dns.flags.AA; r.answer = []
        z = max((z for z in self.zones if name.is_subdomain(z.origin) and not (kind == T.DS and name == z.origin)), key=lambda z: len(z.origin), default=None)
        if z is None: r.set_rcode(dns.rcode.REFUSED); return r
        first = name.labels[0].decode()
        found = z.get(name, kind) or (z.get(name, T.CNAME) if kind != T.DS else [])
        if found: r.answer = found
        else:
            r.authority = z.get(z.origin, T.SOA)
            if name not in z.zone.nodes: r.set_rcode(dns.rcode.NXDOMAIN); near = z.before(name); r.authority += z.get(near, T.NSEC); r.authority += z.get(z.origin, T.NSEC) if near != z.origin else []
            else: r.authority += z.get(name, T.NSEC)
        # What a forger, or a careless owner, would do.
        if found and kind == T.A:
            if first == "changed": r.answer = [dns.rrset.from_text(name, 300, "IN", "A", "203.0.113.66")] + found[1:]
            if first == "stripped": r.answer = found[:1]
            if first == "old": r.answer = [found[0], z.sign(name, found[0], NOW - 60 * DAY, NOW - 30 * DAY)]
            if first == "early": r.answer = [found[0], z.sign(name, found[0], NOW + 5 * DAY, NOW + 30 * DAY)]
        if first == "hidden": r.answer = []; r.set_rcode(dns.rcode.NXDOMAIN); r.authority = z.get(z.origin, T.SOA)
        return r


def main():
    program, unbound, checkconf = sys.argv[1:4]
    a, b = ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate(); stranger = ed25519.Ed25519PrivateKey.generate(); E, D = dns.dnssec.Algorithm.ECDSAP256SHA256, dns.dnssec.Algorithm.ED25519
    head = lambda o: f"{o} 300 IN SOA ns.{o} admin.{o} 1 3600 600 86400 300\n{o} 300 IN NS ns.{o}\nns.{o} 300 IN A 127.0.0.1\n"
    child = Signed("child.test.", head("child.test.") + "www.child.test. 300 IN A 192.0.2.3\n", b, D); fake = Signed("fake.test.", head("fake.test.") + "www.fake.test. 300 IN A 192.0.2.4\n", stranger, D)
    ds = lambda z, key=None: dns.dnssec.make_ds(z.origin, key or z.dnskey, "SHA256").to_text()
    # Four signed zones inside each other, of which every answer is slow.
    late = [Signed("d.c.b.late.test.", head("d.c.b.late.test.") + "www.d.c.b.late.test. 300 IN A 192.0.2.5\n", b, D)]
    for n in ("c.b.late.test.", "b.late.test.", "late.test."): z = late[-1]; late.append(Signed(n, head(n) + f"{z.origin} 300 IN NS ns.{z.origin}\n{z.origin} 300 IN DS {ds(z)}\n", b, D))
    other = dns.dnssec.make_dnskey(b.public_key(), D, flags=257)
    names = "good changed stripped old early hidden".split(); top = Signed("test.", head("test.") + "".join(f"{n}.test. 300 IN A 192.0.2.1\n" for n in names) + "alias.test. 300 IN CNAME good.test.\nout.test. 300 IN CNAME www.plain.\nchild.test. 300 IN NS ns.child.test.\n" + f"child.test. 300 IN DS {ds(child)}\nlate.test. 300 IN NS ns.late.test.\nlate.test. 300 IN DS {ds(late[-1])}\nfake.test. 300 IN NS ns.fake.test.\nfake.test. 300 IN DS {ds(fake, other)}\n", a, E)
    plain = Signed("plain.", head("plain.") + "www.plain. 300 IN A 192.0.2.9\n", stranger, D); plain.signatures = {}
    for n in list(plain.zone.nodes): plain.zone[n].rdatasets = [r for r in plain.zone[n].rdatasets if r.rdtype not in (T.NSEC, T.DNSKEY)]
    owner = Authority([top, child, *late, fake, plain])
    with tempfile.TemporaryDirectory() as t:
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); real = (ROOT / "packaging/unbound/unbound.conf").read_text(); c = Path(t) / "unbound.conf"
        # First the file as it is, with only its folder changed.
        key = Path(t) / "root.key"; key.write_text(". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"); mine = real.replace("/var/lib/gcdns-unbound", t); c.write_text(mine); r = subprocess.run([checkconf, str(c)], capture_output=True, text=True); ok(r.returncode == 0, "Unbound accepts the file", r.stdout + r.stderr)
        changed = re.sub(r"127\.0\.0\.1@5335", f"127.0.0.1@{port}", re.sub(r"\n    auto-trust-anchor-file:.*", f'\n    trust-anchor: "test. IN DS {ds(top)}"\n    local-zone: "test." nodefault\n    do-not-query-localhost: no', mine)); changed += "".join(f'\nforward-zone:\n    name: "{z}"\n    forward-addr: 127.0.0.1@{owner.port}\n' for z in ("test.", "plain.")); c.write_text(changed)
        u = subprocess.Popen([unbound, "-d", "-c", str(c)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True); direct = lambda n, k="A", **m: dns.query.udp(dns.message.make_query(n, k, **m), "127.0.0.1", port=port, timeout=5); ok(until(lambda: u.poll() is not None or not isinstance(quiet(lambda: direct("www.plain.")), Exception), 15) and u.poll() is None, "Unbound starts", u.poll())
        g = f.Resolver(program, t, [{"address": "127.0.0.1", "port": port, "checks_dnssec": True}]); records = lambda m: sorted(x.to_text() for s in m.answer if s.rdtype != T.RRSIG for x in s); note = lambda m: [int.from_bytes(o.to_wire()[:2], "big") for o in m.options if int(o.otype) == 15]
        for n, want in (("good.test.", ["192.0.2.1"]), ("www.child.test.", ["192.0.2.3"]), ("alias.test.", ["192.0.2.1", "good.test."])):
            m = g.ask(n, want_dnssec=True); ok(m.rcode() == 0 and records(m) == want and m.flags & dns.flags.AD and any(s.rdtype == T.RRSIG for s in m.answer), f"{n} is proven", m)
        m = g.ask("good.test.", want_dnssec=True); ok(m.flags & dns.flags.AD, "from memory too", m); m = g.ask("good.test."); ok(records(m) == ["192.0.2.1"] and not m.flags & dns.flags.AD and all(s.rdtype != T.RRSIG for s in m.answer), "whoever does not ask for it gets a plain answer", m)
        q = dns.message.make_query("good.test.", "A"); q.flags |= dns.flags.AD; m = dns.query.udp(q, "127.0.0.1", port=g.port, timeout=5); ok(m.flags & dns.flags.AD, "the mark in the question is enough to be told", m)
        for n in ("www.plain.", "out.test."): m = g.ask(n, want_dnssec=True); ok(m.rcode() == 0 and "192.0.2.9" in records(m) and not m.flags & dns.flags.AD, f"{n}: an answer without proof is an answer, but not marked", m)
        start = time.monotonic(); m = g.ask("www.d.c.b.late.test.", want_dnssec=True); took = time.monotonic() - start; ok(m.rcode() == 0 and m.flags & dns.flags.AD and took > 2, "several slow steps in a row are waited for", (took, m))
        m = g.ask("nothing.test.", want_dnssec=True); ok(m.rcode() == 3 and m.flags & dns.flags.AD, "that a name is not there can be proven", m); m = g.ask("good.test.", "TXT", want_dnssec=True); ok(m.rcode() == 0 and not m.answer and m.flags & dns.flags.AD, "that a type is not there as well", m)
        for n, codes in (("changed.test.", (6,)), ("stripped.test.", (10, 6)), ("old.test.", (7,)), ("early.test.", (8,)), ("hidden.test.", (12, 6, 10)), ("www.fake.test.", (9, 6, 10))):
            m = g.ask(n, want_dnssec=True); ok(m.rcode() == 2 and not m.answer and not m.flags & dns.flags.AD, f"{n} is refused", m); ok(note(m) and note(m)[0] in codes, f"{n}: and the asker is told why", (note(m), m)); m = g.ask(n); ok(m.rcode() == 2 and not m.answer, f"{n} is refused for those who don't know DNSSEC as well", m)
            m = g.ask(n, tcp=True, want_dnssec=True); ok(m.rcode() == 2 and not m.answer, f"{n}: also over TCP", m)
        q = dns.message.make_query("changed.test.", "A", want_dnssec=True); q.flags |= dns.flags.CD; m = dns.query.udp(q, "127.0.0.1", port=g.port, timeout=5); ok(records(m) == ["203.0.113.66"] and not m.flags & dns.flags.AD, "whoever wants to check it themselves can get it, without the mark", m); m = g.ask("changed.test.", want_dnssec=True); ok(m.rcode() == 2 and not m.answer, "and nobody else gets that one", m)
        # Without the validator there are no answers, instead of unchecked ones.
        u.send_signal(signal.SIGTERM); said, _ = u.communicate(timeout=20); ok(u.returncode == 0 and ".test" not in said and "plain" not in said, "Unbound ends, and has written down no names", (u.returncode, said[-500:])); m = g.ask("ns.test.", want_dnssec=True); ok(m.rcode() == 2 and not m.answer, "without the validator nothing is answered unchecked", m); m = g.ask("good.test.", want_dnssec=True); ok(m.flags & dns.flags.AD, "what was proven before is still there", m); code, out = g.end(); ok(code == 0, "gcdns ends", (code, out))
    print(f"{f.done} checks, {f.bad} failed"); sys.exit(f.bad > 0)


main()
