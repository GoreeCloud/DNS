#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the forwarding resolver between made-up askers and made-up servers, honest ones and others.

forwarding.py <built server program> [--rounds N] [--seed N]

Everything stays on this computer. The names end in .test, which belongs to nobody. The askers and servers use dnspython, and `dig`
as well if it is there.
"""
import argparse, collections, json, random, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
import dns.edns, dns.exception, dns.flags, dns.message, dns.name, dns.query, dns.rcode, dns.rdatatype, dns.rrset

done = bad = 0
def ok(good, what, more=""):
    global done, bad
    done += 1
    if not good: bad += 1; print(f"FAIL  {what}\n      {str(more)[:1500]}", flush=True)
    return good
def until(f, seconds=5):
    end = time.monotonic() + seconds
    while not f():
        if time.monotonic() > end: return False
        time.sleep(.01)
    return True


class Server:
    """A made-up server. What it does depends on the first label of the name."""
    def __init__(self, name):
        self.name, self.asked, self.odd, self.lock = name, collections.Counter(), [], threading.Lock()
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.udp.bind(("127.0.0.1", 0)); self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(); self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: self.tcp.bind(("127.0.0.1", self.port)); break
            except OSError: self.udp.close(); self.tcp.close()
        self.tcp.listen(100)
        for f in (self.packets, self.calls): threading.Thread(target=f, daemon=True).start()
    def look(self, data, way):
        q = dns.message.from_wire(data); name = q.question[0].name; kind = name.labels[0].decode(errors="replace").lower()
        with self.lock:
            self.asked[(str(name).lower(), way)] += 1
            # Nothing about the asker may get here.
            if q.options or q.payload != 1232 or not q.flags & dns.flags.RD or q.flags & dns.flags.AD or len(q.question) != 1: self.odd.append(q.to_text())
        return q, name, kind
    def answer(self, q, name, kind):
        r = dns.message.make_response(q, recursion_available=True); r.flags |= dns.flags.AD | dns.flags.AA; t = q.question[0].rdtype
        add = lambda section, n, ttl, kind, *data: section.append(dns.rrset.from_text(n, ttl, "IN", kind, *data))
        up = name.parent() if len(name) > 1 else name
        if kind.startswith("nx"): r.set_rcode(dns.rcode.NXDOMAIN)
        if kind.startswith(("nx", "none")): add(r.authority, up, 900, "SOA", "a. b. 1 2 3 4 300")
        elif kind.startswith("broken"): r.set_rcode(dns.rcode.SERVFAIL)
        elif kind.startswith(("big", "cut")): add(r.answer, name, 60, "A", *(f"192.0.2.{i}" for i in range(1, 201)))
        elif kind.startswith("extra"): add(r.answer, name, 60, "A", "192.0.2.1"); add(r.answer, "bank.test.", 9999, "A", "203.0.113.66")
        elif kind.startswith("alias"): add(r.answer, name, 60, "CNAME", "target.test."); add(r.answer, "target.test.", 30, "A", "192.0.2.7")
        elif kind.startswith("fleeting"): add(r.answer, name, 0, "A", "192.0.2.1")
        elif kind.startswith("short"): add(r.answer, name, 1, "A", "192.0.2.1")
        elif t == dns.rdatatype.TXT: add(r.answer, name, 60, "TXT", f'"{self.name}"')
        elif t == dns.rdatatype.AAAA: add(r.answer, name, 60, "AAAA", "2001:db8::1")
        else: add(r.answer, name, 60, "A", "192.0.2.1")
        if q.ednsflags & dns.flags.DO and r.answer: add(r.answer, name, 60, "RRSIG", "A 8 2 60 20300101000000 20200101000000 1 test. AAAA")
        return r
    def packets(self):
        while True:
            data, who = self.udp.recvfrom(65535); threading.Thread(target=self.packet, args=(data, who), daemon=True).start()
    def packet(self, data, who):
        q, name, kind = self.look(data, "udp"); r = self.answer(q, name, kind); send = lambda m: self.udp.sendto(m if isinstance(m, bytes) else m.to_wire(max_size=65535), who)
        if kind.startswith(("silent", "dead")): return
        if kind.startswith("slow"): time.sleep(.3)
        if kind.startswith(("liar", "guess")):
            for i in range(40 if kind.startswith("guess") else 1):
                f = dns.message.from_wire(r.to_wire()); f.answer = [dns.rrset.from_text(name, 60, "IN", "A", "203.0.113.66")]; f.id = (q.id + 1 + i) % 65536; send(f)
            f.id = q.id; f.question = [dns.rrset.RRset(dns.name.from_text("other.test."), 1, 1)]; send(f); f.question = [dns.rrset.RRset(dns.name.from_text(str(name).swapcase()), 1, q.question[0].rdtype)]; send(f)
            f.question = q.question; f.flags &= ~dns.flags.QR; send(f); send(b"rubbish"); send(b""); send(struct.pack(">H", q.id) + b"\x81\x80" + b"\xff" * 5000)
        if kind.startswith("flat"): r.question = [dns.rrset.RRset(dns.name.from_text(str(name).lower()), 1, q.question[0].rdtype)]
        if kind.startswith(("big", "cut")): r.answer = r.answer[:1] if kind.startswith("cut") else []; r.flags |= dns.flags.TC; r.answer = [dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.1")] if kind.startswith("cut") else []
        send(r)
    def calls(self):
        while True: c, _ = self.tcp.accept(); threading.Thread(target=self.call, args=(c,), daemon=True).start()
    def call(self, c):
        with c:
            try:
                n = struct.unpack(">H", c.recv(2, socket.MSG_WAITALL))[0]; q, name, kind = self.look(c.recv(n, socket.MSG_WAITALL), "tcp")
                if kind.startswith("dead"): time.sleep(8); return
                w = self.answer(q, name, kind).to_wire(max_size=65535); w = struct.pack(">H", len(w)) + w
                # In pieces, as it can happen on a real network.
                for i in range(0, len(w), 700): c.sendall(w[i:i + 700])
            except (OSError, struct.error): pass
    def times(self, name, way=None): return sum(n for (a, w), n in self.asked.items() if a == name and way in (None, w))


class Resolver:
    def __init__(self, program, folder, servers, allow=("127.0.0.1", "127.0.1.0/24", "::1"), listen=("127.0.0.1",), cache=8192, rate=100000):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        f = Path(folder) / f"{self.port}.json"; f.write_text(json.dumps({"listen": listen, "port": self.port, "allow": allow, "upstreams": [x if isinstance(x, dict) else {"address": "127.0.0.1", "port": getattr(x, "port", x)} for x in servers], "cache": cache, "rate": rate}))
        self.p = subprocess.Popen([program, "serve", str(f)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace"); self.err = []
        first = self.p.stdout.readline(); ok(first.startswith("ready"), "it starts", first)
        threading.Thread(target=lambda: self.err.extend(self.p.stderr), daemon=True).start()
    def ask(self, name, kind="A", tcp=False, source=None, timeout=8, where="127.0.0.1", **more):
        q = dns.message.make_query(name, kind, **more); return (dns.query.tcp if tcp else dns.query.udp)(q, where, timeout=timeout, port=self.port, source=source)
    def end(self):
        self.p.send_signal(signal.SIGTERM)
        try: out, _ = self.p.communicate(timeout=20)
        except (subprocess.TimeoutExpired, ValueError): self.p.kill(); out = "killed"
        return self.p.returncode, out
def quiet(f):
    try: return f()
    except (dns.exception.DNSException, OSError, EOFError) as e: return e


def limits(program, t, one):
    """Cookies, and what one asker may take."""
    r = Resolver(program, t, [one], rate=20, listen=("127.0.0.1",)); mine = b"8 bytes!"
    def cookie(data, name="cookie.test.", **more): return r.ask(name, options=[dns.edns.GenericOption(10, data)], payload=1232, use_edns=0, **more)
    got = lambda m: next((o.to_wire() for o in m.options if int(o.otype) == 10), None)
    m = cookie(mine); c = got(m); ok(m.rcode() == 0 and c and len(c) == 40 and c[:8] == mine and len(m.options) == 1, "a cookie is answered with one of 40 bytes", (m, c)); m = cookie(c); ok(m.rcode() == 0 and got(m) == c, "and stays good", m)
    m = cookie(mine + b"x" * 32); ok(m.rcode() == 0 and got(m)[:8] == mine and got(m)[8:] != b"x" * 32, "a wrong one gets a right one", m); m = cookie(c, source="127.0.1.1"); ok(got(m) != c and got(m)[:8] == mine, "one of somebody else is no good", m)
    for n in (1, 7, 9, 15, 41): m = cookie(b"x" * n); ok(m.rcode() == 1 and not m.options, f"{n} bytes are no cookie", m)
    def alone(data):
        q = dns.message.Message(); q.use_edns(0, options=[dns.edns.GenericOption(10, data)]); return dns.query.udp(q, "127.0.0.1", timeout=5, port=r.port)
    m = alone(mine); ok(m.rcode() == 0 and len(got(m)) == 40 and not m.question, "a cookie without a question", m); m = alone(got(m)); ok(m.rcode() == 0, "and with the right one", m); m = alone(mine + b"x" * 32); ok(m.rcode() == 23 and len(got(m)) == 40, "and with a wrong one", m)
    if shutil.which("dig"): x = subprocess.run(["dig", "@127.0.0.1", "-p", str(r.port), "+tries=1", "+cookie=" + c.hex(), "dig.test.", "A"], capture_output=True, text=True).stdout; ok("(good)" in x and "192.0.2.1" in x, "dig finds the cookie good", x)
    r.ask("known.test.", source="127.0.1.9")
    # Two hundred at once from one asker, for a name that is in memory.
    def burst(source, n, options=()):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((source, 0)); s.settimeout(.7); w = dns.message.make_query("known.test.", "A", use_edns=0, options=list(options)).to_wire(); [s.sendto(w, ("127.0.0.1", r.port)) for _ in range(n)]; full = short = 0; size = 0
            try:
                while True:
                    b = s.recv(4096); m = dns.message.from_wire(b); full += bool(m.answer); short += not m.answer; size = size if m.answer else max(size, len(b) - len(w))
            except TimeoutError: return full, short, size
    time.sleep(1.1); full, short, size = burst("127.0.1.20", 200); ok(18 <= full <= 45 and 1 <= short <= 20 and size <= 0, "one asker gets its share, a few hints and then silence", (full, short, size))
    m = quiet(lambda: r.ask("known.test.", source="127.0.1.21", timeout=2)); ok(isinstance(m, dns.message.Message) and m.answer, "others don't notice", m)
    m = quiet(lambda: r.ask("known.test.", source="127.0.1.20", tcp=True, timeout=2)); ok(isinstance(m, dns.message.Message) and m.answer, "and the same one can come over TCP", m)
    # Somebody uses the address of another one. Whoever has shown a cookie still gets answers.
    good = got(cookie(mine, source="127.0.1.30")); burst("127.0.1.30", 200); m = quiet(lambda: cookie(good, name="known.test.", source="127.0.1.30", timeout=2)); ok(isinstance(m, dns.message.Message) and m.answer, "a made-up sender can't take the share of the real one", m)
    full, short, size = burst("127.0.1.31", 200, [dns.edns.GenericOption(10, mine)]); ok(18 <= full <= 45 and 1 <= short <= 20 and size <= 32, "with a cookie the hint is the right cookie", (full, short, size)); r.end()
    # One asker with hundreds of names that nobody answers, and one with many connections.
    r = Resolver(program, t, [one]); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.1.40", 0)); [s.sendto(dns.message.make_query(f"dead{i}.test.", "A").to_wire(), ("127.0.0.1", r.port)) for i in range(400)]; time.sleep(.3)
    start = time.monotonic(); m = [quiet(lambda: r.ask(f"free{i}.test.", source="127.0.1.41", timeout=4)) for i in range(5)]; took = time.monotonic() - start; ok(all(isinstance(x, dns.message.Message) and x.answer for x in m) and took < 4, "one asker with four hundred dead names does not hold up the others", (took, m[0])); s.close()
    lines = [socket.create_connection(("127.0.0.1", r.port), source_address=("127.0.1.50", 0), timeout=5) for _ in range(30)]; time.sleep(.5); m = quiet(lambda: r.ask("free9.test.", source="127.0.1.51", tcp=True, timeout=4)); ok(isinstance(m, dns.message.Message) and m.answer, "nor does one with thirty connections", m)
    def closed(x):
        x.settimeout(.05)
        try: return x.recv(1) == b""
        except TimeoutError: return False
        except OSError: return True
    n = sum(map(closed, lines)); ok(n == 22, "it keeps eight of them", n); [x.close() for x in lines]; code, out = r.end(); ok(code == 0, "and it ends well", (code, out, "".join(r.err)[-300:]))


def main():
    a = argparse.ArgumentParser(); a.add_argument("program"); a.add_argument("--rounds", type=int, default=50); a.add_argument("--seed", type=int, default=1); a = a.parse_args(); R = random.Random(a.seed)
    with tempfile.TemporaryDirectory() as t:
        one, two = Server("one"), Server("two"); r = Resolver(a.program, t, [one, two])
        records = lambda m: sorted(x.to_text() for s in m.answer for x in s)
        # What a good day looks like.
        m = r.ask("WwW.Plain.TEST."); ok(m.rcode() == 0 and records(m) == ["192.0.2.1"] and str(m.question[0].name) == "WwW.Plain.TEST." and str(m.answer[0].name) == "WwW.Plain.TEST.", "an answer, with the letters of the asker", m)
        ok(not m.flags & (dns.flags.AD | dns.flags.AA | dns.flags.TC) and m.flags & dns.flags.RA and m.edns == -1, "nothing is claimed that was not checked", m)
        m = r.ask("www.plain.test."); ok(one.times("www.plain.test.") == 1 and records(m) == ["192.0.2.1"], "the second time it comes from memory", one.asked)
        m = r.ask("www.plain.test.", "AAAA"); ok(records(m) == ["2001:db8::1"], "another type is another question", m)
        m = r.ask("www.plain.test.", tcp=True); ok(records(m) == ["192.0.2.1"] and one.times("www.plain.test.") == 2, "over TCP too, from the same memory", m)
        m = r.ask("alias.test."); ok(len(m.answer) == 2 and m.answer[1].ttl <= 30, "an alias with its target", m)
        m = r.ask("extra.test."); ok(len(m.answer) == 1 and "203.0.113.66" not in m.to_text(), "a record that nobody asked for is left out", m)
        for n, code in (("nx1.test.", 3), ("none1.test.", 0)):
            m = [r.ask(n), r.ask(n)]; ok(all(x.rcode() == code and not x.answer and x.authority[0].rdtype == 6 for x in m) and one.times(n) == 1, f"{n}: that something is not there is remembered", m)
        r.ask("fleeting.test."); r.ask("fleeting.test."); ok(one.times("fleeting.test.") == 2, "no time to live, no memory")
        r.ask("short.test."); time.sleep(1.1); r.ask("short.test."); ok(one.times("short.test.") == 2, "asked again when the time is over", one.asked)
        # DNSSEC records, and options of the asker.
        m = r.ask("sig.test.", want_dnssec=True, payload=4096, options=[dns.edns.ECSOption("192.168.1.0", 24), dns.edns.CookieOption(b"12345678", b"")]); ok(any(s.rdtype == 46 for s in m.answer) and m.ednsflags & dns.flags.DO and [int(o.otype) for o in m.options] == [10] and m.payload == 1232, "records of DNSSEC for those who want them", m)
        m = r.ask("sig.test.", use_edns=0); ok(all(s.rdtype != 46 for s in m.answer) and m.edns == 0, "and not for others", m)
        # Long answers.
        for n in ("big.test.", "cut.test."):
            m = r.ask(n, use_edns=0, payload=4096); ok(m.flags & dns.flags.TC and not m.answer, f"{n}: half an answer is never given", m); m = r.ask(n, tcp=True); ok(len(records(m)) == 200 and not m.flags & dns.flags.TC, f"{n}: the whole one comes over TCP", len(records(m)))
        # Servers that lie, are odd, or are gone.
        m = r.ask("liar.test."); ok(records(m) == ["192.0.2.1"] and one.times("liar.test.") == 1, "wrong answers are ignored, and the right one is found", (m, one.times("liar.test.")))
        m = r.ask("guess.test."); ok(records(m) == ["192.0.2.1"] and one.times("guess.test.", "tcp") == 1, "too many wrong ones, so it asks over TCP", (m, one.asked))
        m = r.ask("flat.test."); ok(records(m) == ["192.0.2.1"], "a server that changes the letters is asked over TCP", m)
        start = time.monotonic(); m = r.ask("broken.test."); ok(m.rcode() == 2 and one.times("broken.test.") and two.times("broken.test."), "all servers fail, and all were asked", (m, one.asked)); n = one.times("broken.test."); r.ask("broken.test."); ok(one.times("broken.test.") == n, "and that is remembered for a moment")
        start = time.monotonic(); m = r.ask("dead.test."); took = time.monotonic() - start; ok(m.rcode() == 2 and took < 5.6, "an asker never waits for more than about five seconds", (m, took))
        ok(not one.odd and not two.odd, "nothing about the asker is passed on", (one.odd + two.odd)[:1])
        # Many who ask the same at once are one question.
        for k in range(5):
            got = []; crowd = [threading.Thread(target=lambda: got.append(quiet(lambda: r.ask(f"slow{k}.test.")))) for _ in range(40)]; [x.start() for x in crowd]; [x.join() for x in crowd]
            n = one.times(f"slow{k}.test."), two.times(f"slow{k}.test."); ok(len(got) == 40 and all(isinstance(x, dns.message.Message) and records(x) == ["192.0.2.1"] for x in got) and max(n) == 1, "forty ask the same, and no server is asked twice", (n, [x for x in got if not isinstance(x, dns.message.Message)][:3]))
        # Strangers.
        m = quiet(lambda: r.ask("www.plain.test.", source="127.0.0.9")); ok(isinstance(m, dns.message.Message) and m.rcode() == 5 and not m.answer, "a stranger is refused, also what is in memory", m); m = quiet(lambda: r.ask("www.plain.test.", source="127.0.0.9", tcp=True, timeout=3)); ok(isinstance(m, Exception), "over TCP too", m)
        before = sum(one.asked.values()) + sum(two.asked.values()); quiet(lambda: r.ask("stranger.test.", source="127.0.0.9")); ok(sum(one.asked.values()) + sum(two.asked.values()) == before, "and nothing is asked for a stranger")
        m = quiet(lambda: r.ask("www.plain.test.", source="127.0.1.77")); ok(isinstance(m, dns.message.Message) and m.rcode() == 0, "a listed network is let in", m)
        # Raw packets.
        def raw(data, source="127.0.0.1", wait=.5):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((source, 0)); s.settimeout(wait); s.sendto(data, ("127.0.0.1", r.port))
                try: return s.recv(65535)
                except TimeoutError: return None
        q = dns.message.make_query("www.plain.test.", "A").to_wire(); response = bytes([q[0], q[1], q[2] | 0x80]) + q[3:]
        ok(raw(response) is None and raw(b"x") is None and raw(b"") is None, "answers and scraps are never answered"); ok((raw(q[:-1]) or b"\0" * 4)[3] & 15 == 1 and raw(q[:-1], "127.0.0.9") is None, "half a question is told so, but not to strangers")
        # The answer to a stranger is never larger than what the stranger sent, except for the 11 bytes that EDNS needs.
        x = raw(dns.message.make_query("a.very.long.name.of.a.stranger.test.", "TXT", want_dnssec=True).to_wire(), "127.0.0.9"); ok(x and len(x) <= len(dns.message.make_query("a.very.long.name.of.a.stranger.test.", "TXT", want_dnssec=True).to_wire()), "a stranger can't make packets grow", x and len(x))
        # TCP: several questions on one connection, slow senders and rude ones.
        with socket.create_connection(("127.0.0.1", r.port), timeout=10) as c:
            for i in range(5): w = dns.message.make_query(f"row{i}.test.", "A"); [c.sendall(bytes([b])) for b in struct.pack(">H", len(w.to_wire())) + w.to_wire()]; n = struct.unpack(">H", c.recv(2, socket.MSG_WAITALL))[0]; m = dns.message.from_wire(c.recv(n, socket.MSG_WAITALL)); ok(w.is_response(m) and records(m) == ["192.0.2.1"], f"question {i} on one connection", m)
        for junk in (b"\0", b"\0\0", b"\xff\xff" + b"x" * 100, b"\0\x05hello"):
            with socket.create_connection(("127.0.0.1", r.port), timeout=10) as c: c.sendall(junk); c.shutdown(socket.SHUT_WR); quiet(lambda: c.recv(10))
        # Damaged packets, all kinds. It has to be there afterwards.
        base = [dns.message.make_query(n, k, want_dnssec=d).to_wire() for n in ("www.plain.test.", ".", "a." * 60 + "test.") for k in ("A", "TXT", "SOA") for d in (False, True)]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(a.rounds * 60):
                b = bytearray(R.choice(base))
                for _ in range(R.choice((1, 1, 2, 5))): b[R.randrange(len(b))] = R.getrandbits(8)
                if R.random() < .2: b = b[:R.randrange(len(b))]
                if R.random() < .1: b += R.randbytes(R.randrange(600))
                s.sendto(bytes(b), ("127.0.0.1", r.port))
                if i % 50 == 0: time.sleep(.01)
        ok(until(lambda: isinstance(quiet(lambda: r.ask("www.plain.test.", timeout=1)), dns.message.Message), 30), f"{a.rounds * 60} damaged packets later it still answers"); ok(r.p.poll() is None, "and it is the same program")
        # Many at once, each with its own answer.
        wrong = []
        def caller(k):
            for i in range(a.rounds):
                n = f"c{k}-{i % 7}.test."; kind = R.choice(("A", "AAAA", "TXT")); m = quiet(lambda: r.ask(n, kind, tcp=i % 10 == 0, source=f"127.0.1.{100 + k}")); want = {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"], "TXT": None}[kind]
                if not isinstance(m, dns.message.Message) or (records(m) != want if want else records(m) not in (['"one"'], ['"two"'])): wrong.append((n, kind, m))
        crowd = [threading.Thread(target=caller, args=(k,)) for k in range(20)]; start = time.monotonic(); [x.start() for x in crowd]; [x.join() for x in crowd]; took = time.monotonic() - start
        ok(not wrong, f"{len(wrong)} of {20 * a.rounds} questions went wrong", wrong[:2])
        if shutil.which("dig"):
            x = subprocess.run(["dig", "@127.0.0.1", "-p", str(r.port), "+tries=1", "+short", "dig.test.", "A"], capture_output=True, text=True).stdout; ok(x == "192.0.2.1\n", "dig understands it", x)
        code, out = r.end(); ok(code == 0 and "stopped" in out, "it ends when asked to", (code, out))
        # What it says must not tell who asked for what.
        said = out + "".join(r.err); ok(".test" not in said and "plain" not in said and "127.0.0.9" not in said, "it writes down no names and no askers", said[:500])
        # The first server is gone, or only silent: the second one answers, and the first is left alone for a while.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); gone = s.getsockname()[1]; r = Resolver(a.program, t, [gone, two]); start = time.monotonic(); m = [r.ask(f"gone{i}.test.", "TXT") for i in range(10)]; took = time.monotonic() - start
        ok(all(records(x) == ['"two"'] for x in m) and took < 4, "without the first server the second one answers, and only the first question is slow", (took, m[0])); r.end(); s.close()
        # No memory at all, a small one, and IPv6 next to IPv4.
        r = Resolver(a.program, t, [one], cache=0); r.ask("bare.test."); r.ask("bare.test."); ok(one.times("bare.test.") == 2, "without a cache it asks every time"); r.end()
        if socket.has_ipv6 and not isinstance(quiet(lambda: socket.create_server(("::1", 0), family=socket.AF_INET6).close()), Exception):
            r = Resolver(a.program, t, [one], listen=("127.0.0.1", "::1"), cache=64); m = [r.ask(f"both{i}.test.", where=w, tcp=x) for i in range(100) for w, x in (("127.0.0.1", False), ("::1", i % 2 == 0))]; ok(all(records(x) == ["192.0.2.1"] for x in m), "on two addresses at once, with a small memory"); r.end()
        limits(a.program, t, one)
        # A port that is taken is an error at the start, not half a resolver.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); s.listen(); f = Path(t) / "taken.json"; f.write_text(json.dumps({"listen": ["127.0.0.1"], "port": s.getsockname()[1], "allow": ["127.0.0.1"], "upstreams": [{"address": "192.0.2.1"}]})); x = subprocess.run([a.program, "serve", str(f)], capture_output=True, text=True, timeout=20); ok(x.returncode == 1 and "can't listen" in x.stderr and "ready" not in x.stdout, "a port that is taken is an error", x)
            x = subprocess.run([a.program, "check", str(f)], capture_output=True, text=True, timeout=20); ok(x.returncode == 0 and "is good" in x.stdout, "a good file is good", x); f.write_text(f.read_text().replace('["127.0.0.1"], "upstreams"', '["0.0.0.0/0"], "upstreams"')); x = subprocess.run([a.program, "serve", str(f)], capture_output=True, text=True, timeout=20); ok(x.returncode == 1 and "open to strangers" in x.stderr, "it does not start for everybody", x)
    print(f"{done} checks, {bad} failed, seed {a.seed}"); sys.exit(bad > 0)


main()
