#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hold the Codi message reader and writer against dnspython, an independent implementation.

compare.py <built compare program> [--messages N] [--damaged N] [--seed N]

Makes valid messages and damaged copies of them. For each one:
 - both accept it: every field has to be equal, and what Codi writes has to mean the same to dnspython;
 - only Codi accepts it: failure;
 - only dnspython accepts it: failure, unless Codi gives a reason from STRICTER;
 - the Codi program stops: failure.
All data is made up here. Nothing is sent over a network.
"""
import argparse, collections, random, subprocess, sys
import dns.edns, dns.exception, dns.flags, dns.message, dns.name, dns.rdata, dns.rdataclass, dns.rdatatype

IN = 1
# Codi looks into these types. dnspython has to treat all others as plain bytes too, for a like-for-like comparison.
ANY_CLASS = {2, 5, 6, 12, 15, 16, 17, 18, 21, 39}
IN_CLASS = {1, 26, 28, 33, 35, 36}
# dnspython treats these as plain bytes, and the unit tests cover them: MD, MF, MB, MG, MR, MINFO. TSIG needs a key there.
SKIP_TYPES = {3, 4, 7, 8, 9, 14, 250}
# Codi refuses these on purpose. Each needs a reason in docs/message-codec.md.
STRICTER = {"compression pointer into the header", "TXT record without text"}

real_class = dns.rdata.get_rdata_class
def plain_class(rdclass, rdtype, *rest, **named):
    if rdtype == 41 or rdtype in ANY_CLASS or (rdclass == IN and rdtype in IN_CLASS):
        return real_class(rdclass, rdtype, *rest, **named)
    return dns.rdata.GenericRdata
dns.rdata.get_rdata_class = plain_class
dns.edns.get_option_class = lambda otype: dns.edns.GenericOption


def show(packet):
    """The same line that compare.codi prints, or None if dnspython refuses the packet."""
    try:
        m = dns.message.from_wire(packet, one_rr_per_rrset=True)
    except (dns.exception.DNSException, ValueError):
        return None
    f = m.flags
    bits = "".join("1" if f & b else "0" for b in (0x8000, 0x400, 0x200, 0x100, 0x80, 0x20, 0x10))
    out = f"{m.id} {bits} {(f >> 11) & 15} {f & 15} | Q"
    for q in m.question:
        out += f" {q.name.to_wire().hex()}/{int(q.rdtype)}/{int(q.rdclass)}"
    for name, section in (("AN", m.answer), ("AU", m.authority), ("AD", m.additional)):
        out += f" | {name}"
        for rrset in section:
            for rd in rrset:
                out += f" {rrset.name.to_wire().hex()}/{int(rrset.rdtype)}/{int(rrset.rdclass)}/{rrset.ttl}/{rd.to_wire().hex()}"
    out += " | E"
    if m.opt is not None:
        e = m.ednsflags
        out += f" {m.payload}/{e >> 24}/{(e >> 16) & 255}/{1 if e & 0x8000 else 0}"
        for o in m.options:
            out += f" {int(o.otype)}:{o.to_wire().hex()}"
    return out


class Maker:
    def __init__(self, rng):
        self.r = rng

    def name(self, pool):
        r = self.r
        if pool and r.random() < 0.6:
            base = r.choice(pool)
            if r.random() < 0.5:
                return base
        else:
            base = dns.name.root
        labels = [bytes(r.choice(b"abcXYZ019-_.\\\x00\xff ") for _ in range(r.choice((1, 2, 5, 12, 63)))) for _ in range(r.randint(0, 4))]
        try:
            name = dns.name.Name(labels + list(base.labels))
        except dns.exception.DNSException:
            name = base
        pool.append(name)
        return name

    def raw(self, low, high):
        return self.r.randbytes(self.r.randint(low, high))

    def data(self, out, start, rtype, pool, compress):
        """Appends record data, with compressed names where a sender may use them."""
        r = self.r
        n = lambda: self.name(pool).to_wire(out, compress)
        whole = lambda: out.write(self.name(pool).to_wire())  # these may never be compressed
        text = lambda: (lambda b: out.write(bytes([len(b)]) + b))(self.raw(0, 40))
        if rtype == 1: out.write(self.raw(4, 4))
        elif rtype == 28: out.write(self.raw(16, 16))
        elif rtype in (2, 5, 12): n()
        elif rtype == 39: whole()
        elif rtype == 36: out.write(self.raw(2, 2)); whole()
        elif rtype == 6: n(); n(); out.write(self.raw(20, 20))
        elif rtype == 17: n(); n()
        elif rtype in (15, 18, 21): out.write(self.raw(2, 2)); n()
        elif rtype == 26: out.write(self.raw(2, 2)); n(); n()
        elif rtype == 33: out.write(self.raw(6, 6)); n()
        elif rtype == 35: out.write(self.raw(4, 4)); text(); text(); text(); n()
        elif rtype == 16:
            for _ in range(r.randint(1, 4)): text()
        else: out.write(self.raw(0, 60))

    def message(self):
        import io
        r, out, compress, pool = self.r, io.BytesIO(), {}, []
        counts = [r.choice((0, 1, 1, 1, 2)), r.randint(0, 5), r.randint(0, 3), r.randint(0, 3)]
        opt = r.random() < 0.6
        opcode = r.choice((0, 0, 0, 0, 1, 2, 4, 6, 15))
        flags = (r.getrandbits(16) & 0x87ff) | opcode << 11
        out.write(r.getrandbits(16).to_bytes(2, "big") + flags.to_bytes(2, "big"))
        for c in counts[:3] + [counts[3] + opt]: out.write(c.to_bytes(2, "big"))
        for _ in range(counts[0]):
            self.name(pool).to_wire(out, compress)
            out.write(r.choice((1, 28, 255, 65, r.randint(1, 65535))).to_bytes(2, "big") + r.choice((1, 1, 1, 3, 255)).to_bytes(2, "big"))
        place = r.randint(0, counts[3])
        for s in (1, 2, 3):
            for i in range(counts[s] + 1):
                if s == 3 and opt and i == place:
                    options = b"".join(c.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d for c, d in ((r.choice((3, 8, 10, 12, 15, 65001)), self.raw(0, 30)) for _ in range(r.randint(0, 3))))
                    out.write(b"\0\0\x29" + r.getrandbits(16).to_bytes(2, "big") + r.getrandbits(32).to_bytes(4, "big") + len(options).to_bytes(2, "big") + options)
                if i == counts[s]: break
                rtype = r.choice(sorted(ANY_CLASS | IN_CLASS) + [46, 47, 48, 43, 64, 65, 257, 65280])
                rclass = IN if rtype in IN_CLASS or r.random() < 0.9 else 3
                self.name(pool).to_wire(out, compress)
                out.write(rtype.to_bytes(2, "big") + rclass.to_bytes(2, "big") + r.choice((0, 60, 2**31 - 1, 2**31, r.getrandbits(32))).to_bytes(4, "big") + b"\0\0")
                start = out.tell()
                self.data(out, start, rtype, pool, compress)
                size = out.tell() - start
                out.seek(start - 2); out.write(size.to_bytes(2, "big")); out.seek(0, 2)
        return out.getvalue()

    def damage(self, packet):
        r, b = self.r, bytearray(packet)
        for _ in range(r.choice((1, 1, 1, 2, 4))):
            at = r.randrange(len(b)) if b else 0
            kind = r.randrange(6)
            if not b: b.append(0)
            elif kind == 0: b[at] = r.getrandbits(8)
            elif kind == 1: b[at] ^= 1 << r.randrange(8)
            elif kind == 2: del b[at:]
            elif kind == 3: b[at:at] = r.randbytes(r.randint(1, 4))
            elif kind == 4: del b[at:at + r.randint(1, 4)]
            else: b[at:at + 2] = bytes([0xc0 | r.randrange(2), r.getrandbits(8)])
        return bytes(b)


def types(shown):
    """The record types in a line from show."""
    return {int(x.split("/")[1]) for part in shown.split(" | ")[2:5] for x in part.split()[1:]}


def skipped(packet):
    """Updates have rules of their own in dnspython, and some types are left to the unit tests."""
    return len(packet) >= 12 and (packet[2] >> 3) & 15 == 5


def main():
    a = argparse.ArgumentParser()
    a.add_argument("program")
    a.add_argument("--messages", type=int, default=5000)
    a.add_argument("--damaged", type=int, default=20000)
    a.add_argument("--seed", type=int, default=1)
    a = a.parse_args()
    maker = Maker(random.Random(a.seed))
    valid = [maker.message() for _ in range(a.messages)]
    packets = [(True, p) for p in valid] + [(False, maker.damage(maker.r.choice(valid))) for _ in range(a.damaged)]
    packets = [(v, p) for v, p in packets if not skipped(p)]
    run = subprocess.run([a.program], input="".join(p.hex() + "\n" for _, p in packets), capture_output=True, text=True, timeout=600)
    lines = run.stdout.splitlines()
    if run.returncode or len(lines) != len(packets):
        at = packets[len(lines)][1].hex() if len(lines) < len(packets) else "-"
        sys.exit(f"the program stopped with {run.returncode} at packet {at}: {run.stderr[-500:]}")
    count, reasons, failures = collections.Counter(), collections.Counter(), []
    for (is_valid, packet), line in zip(packets, lines):
        theirs = show(packet)
        if line.startswith("refused "):
            why = line[8:]
            reasons[why] += 1
            if theirs is None: count["both refuse"] += 1
            elif why in STRICTER: count["stricter on purpose"] += 1
            elif types(theirs) & SKIP_TYPES: count["left to the unit tests"] += 1
            else: failures.append((f"only Codi refuses: {why}", packet))
            continue
        ours, written = line[3:].split(" | W ")
        if types(ours) & SKIP_TYPES: count["left to the unit tests"] += 1; continue
        if theirs is None: failures.append(("only Codi accepts", packet)); continue
        if ours != theirs: failures.append((f"different\n  codi   {ours}\n  python {theirs}", packet)); continue
        if show(bytes.fromhex(written)) != theirs: failures.append(("written message means something else", packet)); continue
        count["same, valid" if is_valid else "same, damaged"] += 1
    print(f"seed {a.seed}, {len(packets)} packets:", ", ".join(f"{v} {k}" for k, v in sorted(count.items())))
    for why, n in reasons.most_common(): print(f"  {n:6} refused: {why}")
    if count["same, valid"] < a.messages * 0.9: failures.append(("too few valid messages were compared", b""))
    if failures:
        print(f"{len(failures)} FAILED")
        for why, packet in failures[:8]: print(f"- {why}\n  {packet.hex()}")
        sys.exit(1)
    print("passed")


main()
