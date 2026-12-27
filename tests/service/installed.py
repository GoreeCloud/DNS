#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Installs GoreeCloud DNS as services, breaks it and takes it away again. Only for a computer that is thrown away afterwards.

Usage: sudo THROWAWAY=yes installed.py <gcdns> <gcdns-lists>     Unbound has to be in /opt/gcdns, and the port 5300 has to be free
"""
import json, os, re, signal, subprocess, sys, tempfile, time
from pathlib import Path
import dns.exception, dns.flags, dns.message, dns.query, dns.rcode
import fetching

ROOT = Path(__file__).resolve().parents[2]; INSTALL = ROOT / "packaging/systemd/install.sh"; SETTINGS = Path("/etc/gcdns/gcdns.json"); BOTH = ("gcdns-unbound", "gcdns"); done = bad = 0
def ok(good, what, more=""):
    global done, bad
    done += 1
    if not good: bad += 1; print(f"FAIL  {what}\n      {str(more)[:3000]}", flush=True)
def run(*a): r = subprocess.run([str(x) for x in a], capture_output=True, text=True, timeout=120); return r.returncode, r.stdout + r.stderr
def show(unit, what): return run("systemctl", "show", "-P", what, unit)[1].strip()
def journal(unit): return run("journalctl", "-u", unit, "--no-pager", "-o", "cat")[1]
def until(f, most=20):
    end = time.monotonic() + most
    while time.monotonic() < end:
        if f(): return True
        time.sleep(.2)
    return False
def ask(name, kind="A", at="127.0.0.1", port=5300, tcp=False):
    q = dns.message.make_query(name, kind); q.flags |= dns.flags.AD
    try: return (dns.query.tcp if tcp else dns.query.udp)(q, at, port=port, timeout=6)
    except (dns.exception.DNSException, OSError): return None
def works(**k): m = ask("localhost.", **k); return m is not None and m.rcode() == 0 and [str(x) for r in m.answer for x in r] == ["127.0.0.1"]
def ports(): return sorted({re.sub(r"%\w+", "", l.split()[4]) for l in run("ss", "-Hlntup")[1].splitlines() if re.search(r'"(gcdns|unbound)"', l)})

def main():
    if os.environ.get("THROWAWAY") != "yes" or os.geteuid(): raise SystemExit("this changes the computer. Read what is at the top first")
    program = sys.argv[1:3]
    code, said = run(INSTALL, *program); ok(code == 0, "it installs", said)
    ok(all(show(u, "ActiveState") == "inactive" and show(u, "UnitFileState") == "disabled" for u in (*BOTH, "gcdns-lists.timer")) and not ports(), "installing starts nothing", ports())
    ok(SETTINGS.stat().st_mode & 0o777 == 0o600, "only the administrator reads the settings")
    code, said = run("systemctl", "enable", "--now", *BOTH); ok(code == 0 and until(works), "both start, and a question goes through both", said + journal("gcdns") + journal("gcdns-unbound"))
    if bad: raise SystemExit("it does not even start")
    ok(works(tcp=True) and works(at="::1"), "over TCP and IPv6 as well")
    ok(ports() == ["127.0.0.1:5300", "127.0.0.1:5335", "[::1]:5300"], "only this computer can reach them", ports())
    for u in BOTH:
        pid = show(u, "MainPID"); state = Path(f"/proc/{pid}/status").read_text(); get = lambda k: re.search(rf"^{k}:\s*(\S+)", state, re.M)[1]; root = Path(f"/proc/{pid}/root")
        ok(get("Uid") != "0" and get("NoNewPrivs") == "1" and get("Seccomp") == "2", f"{u}: not the administrator, and closed off", state)
        ok(int(get("CapBnd"), 16) == (1 << 10 if u == "gcdns" else 0), f"{u}: no right that is not needed", get("CapBnd"))
        ok(not any((root / "home").iterdir()) and not any((root / "root").iterdir()), f"{u}: sees nothing in home folders")
    etc = sorted(x.name for x in Path(f"/proc/{show('gcdns', 'MainPID')}/root/etc").rglob("*")); ok(etc == ["gcdns", "ld.so.cache", "lists"], "gcdns sees none of the settings of this computer", etc)
    ok(Path("/var/lib/private/gcdns-unbound/root.key").stat().st_size > 100, "the key of the root is there")
    ask("a-name-that-nobody-may-find.localhost."); ok("nobody-may-find" not in journal("gcdns") + journal("gcdns-unbound"), "no question is written down")

    for u in BOTH:
        old = show(u, "MainPID"); os.kill(int(old), signal.SIGKILL)
        ok(until(lambda: show(u, "MainPID") not in ("0", old)) and until(works), f"{u} comes back after it was killed", journal(u)[-1500:])
    run("systemctl", "stop", "gcdns-unbound"); m = ask("something.invalid."); ok(m is not None and m.rcode() == dns.rcode.SERVFAIL, "without the validator, nothing unchecked is given", m)
    run("systemctl", "start", "gcdns-unbound"); ok(until(lambda: (m := ask("other.localhost.")) is not None and m.rcode() == 0), "it goes on when the validator is back")

    before = SETTINGS.read_text(); other = json.loads(before); other["listen"] = ["127.0.0.77"]; other["port"] = 53; SETTINGS.write_text(json.dumps(other))
    run("systemctl", "restart", "gcdns"); ok(until(lambda: works(at="127.0.0.77", port=53)), "it may open port 53", journal("gcdns")[-1500:])
    SETTINGS.write_text(before.replace('"rate"', '"rat"')); code, said = run("systemctl", "restart", "gcdns"); ok(code != 0 and "rat" in journal("gcdns"), "wrong settings are refused, and the journal says why", said + journal("gcdns")[-800:])
    SETTINGS.write_text(before.replace("200", "300")); run("systemctl", "reset-failed", "gcdns"); run("systemctl", "restart", "gcdns"); ok(until(works), "right ones work again", journal("gcdns")[-1500:])
    code, said = run(INSTALL, *program); ok(code == 0 and "300" in SETTINGS.read_text() and Path("/opt/gcdns/bin/gcdns.before").exists(), "an update leaves the settings alone, and keeps the program before it", said)
    # A list from a website on this computer, whose certificate only this test trusts.
    with tempfile.TemporaryDirectory() as t:
        root = fetching.certificate(t, "Made-up root"); w = fetching.Website(fetching.certificate(t, "localhost", root)[2]); w.pages["/ads"] = "||ads.localhost^\n"; Path("/etc/gcdns/test.pem").write_bytes(root[2].read_bytes()); drop = Path("/run/systemd/system/gcdns-lists.service.d"); drop.mkdir(parents=True); (drop / "test.conf").write_text("[Service]\nEnvironment=SSL_CERT_FILE=/etc/gcdns/test.pem\n"); run("systemctl", "daemon-reload")
        new = json.loads(SETTINGS.read_text()); new["filters"] = [{"name": "Ads", "file": "/var/lib/gcdns-lists/ads.txt", "from": f"https://localhost:{w.port}/ads", "private": True}, {"name": "Mine", "file": "/etc/gcdns/lists/mine.txt"}]; Path("/etc/gcdns/lists/mine.txt").write_text("||mine.localhost^\n"); os.chmod("/etc/gcdns/lists/mine.txt", 0o644); SETTINGS.write_text(json.dumps(new)); run("systemctl", "restart", "gcdns"); ok(until(works) and "not fetched yet" in journal("gcdns"), "with a list that is not there yet, names still work", journal("gcdns")[-800:])
        code, said = run("systemctl", "start", "gcdns-lists"); blocked = lambda: (m := ask("x.ads.localhost.")) is not None and [str(x) for r in m.answer for x in r] == ["0.0.0.0"]; ok(code == 0 and until(blocked), "it is fetched, and the running resolver takes it on", said + journal("gcdns-lists")[-1500:] + journal("gcdns")[-500:])
        lists = Path("/var/lib/gcdns-lists"); ok(lists.stat().st_mode & 0o777 == 0o700 and lists.owner() == "gcdns" and run("runuser", "-u", "nobody", "--", "cat", str(lists / "ads.txt"))[0] != 0, "nobody else reads the lists"); pid = show("gcdns", "MainPID"); ok(run("nsenter", "-t", pid, "-m", "-S", str(lists.stat().st_uid), "touch", "/var/lib/gcdns-lists/x")[0] != 0 and not (lists / "x").exists(), "the resolver can't change them")
        code, said = run("systemctl", "enable", "--now", "gcdns-lists.timer"); ok(code == 0 and show("gcdns-lists.timer", "ActiveState") == "active", "the daily timer", said); run("systemctl", "restart", "gcdns"); ok(until(blocked) and (m := ask("mine.localhost.")) is not None and [str(x) for r in m.answer for x in r] == ["0.0.0.0"], "they are there after a start as well, and so is a list written by hand", journal("gcdns")[-800:])
    m = ask("example.com."); print("for information, the real internet: " + ("no answer" if m is None else f"{dns.rcode.to_text(m.rcode())}, {'proven' if m.flags & dns.flags.AD else 'not proven'}"))
    start = time.monotonic(); run("systemctl", "stop", "gcdns"); ok(time.monotonic() - start < 15 and show("gcdns", "Result") == "success" and journal("gcdns").rstrip().splitlines()[-3:].count("stopped") == 1, "it ends in order", journal("gcdns")[-500:])
    code, said = run(INSTALL, "--remove"); ok(code == 0 and not ports() and not Path("/opt/gcdns").exists() and all(show(u, "LoadState") == "not-found" for u in (*BOTH, "gcdns-lists.service", "gcdns-lists.timer")) and SETTINGS.exists(), "it goes away again, and the settings stay", said)
    print(f"{done} checks, {bad} failed"); sys.exit(bad > 0)

if __name__ == "__main__": main()
