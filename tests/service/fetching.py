#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fetches lists from a made-up website, good and bad ones, and lets a running resolver take them on.

fetching.py <built server program> <built program for the lists>

Everything stays on this computer. The website has a certificate of its own, which only these programs trust.
"""
import datetime, http.server, ipaddress, json, os, signal, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import filtering as f
ok = f.ok

def certificate(folder, name, by=None):
    key = ec.generate_private_key(ec.SECP256R1()); who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]); now = datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateBuilder().subject_name(who).issuer_name(by[1] if by else who).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
    b = b.add_extension(x509.BasicConstraints(ca=by is None, path_length=None), True)
    if by: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(by[0].public_key()), False)
    else: b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    c = b.sign(by[0] if by else key, hashes.SHA256()); p = Path(folder) / f"{name}.pem"; p.write_bytes(c.public_bytes(serialization.Encoding.PEM) + (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) if by else b"")); return key, who, p

class Website:
    """Gives what is in `pages`: a text, or a function that does something else."""
    def __init__(self, cert):
        site = self; self.pages, self.seen = {}, []
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def do_GET(self):
                site.seen.append((self.path, self.headers.get("If-None-Match"))); page = site.pages.get(self.path)
                if page is None: self.send_error(404); return
                if callable(page): page(self); return
                tag = f'"{hash(page) & 0xffffffff:x}"'
                if self.headers.get("If-None-Match") == tag: self.send_response(304); self.send_header("ETag", tag); self.end_headers(); return
                self.send_response(200); self.send_header("ETag", tag); self.send_header("Content-Length", str(len(page))); self.end_headers(); self.wfile.write(page.encode())
        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); self.s.handle_error = lambda *a: None; c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert); self.s.socket = c.wrap_socket(self.s.socket, server_side=True, do_handshake_on_connect=False); self.port = self.s.server_address[1]; threading.Thread(target=self.s.serve_forever, daemon=True).start()
def goes(to, status=302):
    def page(h): h.send_response(status); h.send_header("Location", to); h.send_header("Content-Length", "0"); h.end_headers()
    return page
def cut(h): h.send_response(200); h.send_header("Content-Length", "100000"); h.end_headers(); h.wfile.write(b"||cut.test^\n" * 50); h.wfile.flush(); h.close_connection = True; h.connection.close()
def huge(h):
    h.send_response(200); h.send_header("Content-Length", str(70 << 20)); h.end_headers()
    try:
        for _ in range(70): h.wfile.write(b"||huge.test^\n" * 80660)
    except OSError: pass

def main():
    program, fetcher = sys.argv[1:3]
    with tempfile.TemporaryDirectory() as t:
        t = Path(t); root = certificate(t, "Made-up root"); w = Website(certificate(t, "localhost", root)[2]); wrong = Website(certificate(t, "other.test", root)[2]); env = {**os.environ, "SSL_CERT_FILE": str(root[2])}; at = f"https://localhost:{w.port}"
        config = t / "config.json"
        def settings(*lists): config.write_text(json.dumps({"listen": ["127.0.0.1"], "port": 5300, "allow": ["127.0.0.1"], "upstreams": [{"address": "127.0.0.1", "port": 1}], "filters": [{"name": n, "file": str(t / f"{n}.txt"), "from": at + p if p.startswith("/") else p, "private": True, **more} for n, p, more in lists]}))
        def fetch(*more, **e): r = subprocess.run([fetcher, str(config), *more], capture_output=True, text=True, timeout=200, env={**env, **e}); return r.returncode, r.stdout, r.stderr
        ads = t / "Ads.txt"; settings(("Ads", "/ads", {})); first = "".join(f"||n{i}.ads.test^\n" for i in range(100)); w.pages["/ads"] = first
        code, out, err = fetch(); ok(code == 0 and out == "Ads: 100 rules, 0 lines not used\n" and ads.read_text() == first and ads.stat().st_mode & 0o777 == 0o600, "a list is fetched", (code, out, err))
        code, out, err = fetch(); ok(code == 0 and "nothing new" in out and w.seen[-1][1], "a second time, the server only says that nothing is new", (out, err, w.seen[-1]))
        ads.write_text("||by.hand.test^\n"); code, out, err = fetch(); ok(code == 0 and ads.read_text() == first and w.seen[-1][1] is None, "a file that somebody changed is fetched again", (out, err, w.seen[-1]))
        w.pages["/ads"] = first + "||new.test^\n"; code, out, err = fetch(); ok(code == 0 and "101 rules" in out and "new.test" in ads.read_text(), "a changed list is taken", (out, err)); good = ads.read_text()
        def refused(what, page, part, *more, url="/ads", **e):
            if page is not None: w.pages["/ads"] = page
            settings(("Ads", url, more[0] if more else {})); code, out, err = fetch(**e); ok(code == 1 and part in err and ads.read_text() == good and not [x for x in t.iterdir() if x.name.startswith(".new")], f"{what}: the old list stays", (code, out, err))
        refused("less than half", "||n1.ads.test^\n" * 3 + "||n2.ads.test^\n", "had 101"); refused("a web page", "<html>\n<p>Moved</p>\n", "no rule for names"); refused("nothing", "", "no rule for names"); refused("not there", None, "404", url="/gone")
        refused("broken off", cut, "Ads"); refused("too large", huge, "Ads"); refused("it blocks its own website", good + "||localhost^\n", "it blocks localhost"); refused("without encryption", goes("http://localhost:1/x"), "not encrypted"); refused("round and round", goes("/ads"), "without end"); refused("nowhere", goes("ftp://x/"), "not encrypted")
        refused("another website's certificate", None, "Ads", url=f"https://localhost:{wrong.port}/ads"); refused("a certificate that nobody trusts", good, "Ads", SSL_CERT_FILE="/dev/null", SSL_CERT_DIR="/nowhere")
        before = len(w.seen); refused("a place at home that is not marked as one", good, "private network", {"private": False}); ok(len(w.seen) == before, "and it was not even asked")
        w.pages["/ads"] = "||only.test^\n"; settings(("Ads", "/ads", {})); code, out, err = fetch("smaller"); ok(code == 0 and "1 rules" in out and ads.read_text() == "||only.test^\n", "a smaller list, if somebody says so", (out, err))
        w.pages.update({"/a": goes("/b", 301), "/b": goes(at + "/c", 307), "/c": "||c.test^\n", "/ok": "||ok.test^\n"}); settings(("Far", "/a", {}), ("Gone", "/gone", {}), ("Fine", "/ok", {})); code, out, err = fetch()
        ok(code == 1 and "Far: 1 rules" in out and "Fine: 1 rules" in out and "Gone: it said 404" in err and "1 of 3" in err, "it follows to another page, and one bad list does not hold up the others", (code, out, err)); ok(fetch("everything")[0] == 1, "anything else is a mistake")

        # A resolver that runs meanwhile.
        s = f.Server(); live = t / "Live.txt"; w.pages["/live"] = "||ads.test^\n"; g = f.Resolver(program, t, s, {"Mine": "||mine.test^\n"}); g.end(); c = json.loads(g.file.read_text()); c["filters"].append({"name": "Live", "file": str(live), "from": at + "/live", "private": True}); g.file.write_text(json.dumps(c)); config.write_text(g.file.read_text()); said = []; errors = []
        g.p = subprocess.Popen([program, "serve", str(g.file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); ok(g.p.stdout.readline().startswith("ready"), "it starts without the list that was not fetched yet"); [threading.Thread(target=lambda p=p, l=l: l.extend(p), daemon=True).start() for p, l in ((g.p.stdout, said), (g.p.stderr, errors))]
        def until(what, right, more=""):
            end = time.monotonic() + 25
            while not right() and time.monotonic() < end: time.sleep(.2)
            return ok(right(), what, (said, errors, more))
        blocked = lambda n: f.said(g.ask(n)) == ["0.0.0.0"]; until("and says so", lambda: "filter Live: not fetched yet, so it blocks nothing\n" in said); ok(blocked("mine.test.") and not blocked("ads.test."), "the other list works")
        lost = []; stop = threading.Event()
        def crowd():
            while not stop.is_set():
                try: lost.append("mine") if not blocked("mine.test.") else None
                except Exception as e: lost.append(repr(e))
                time.sleep(.01)
        [threading.Thread(target=crowd, daemon=True).start() for _ in range(4)]
        ok(fetch()[0] == 0, "it is fetched"); until("the resolver takes it on by itself", lambda: blocked("x.ads.test.")); w.pages["/live"] = "||other.test^\n"; ok(fetch()[0] == 0, "and changes"); until("the change as well", lambda: blocked("other.test.") and not blocked("ads.test."))
        live.write_text("<html>"); until("a broken file is told", lambda: any("Live" in e and "from before stay" in e for e in errors)); ok(blocked("other.test.") and blocked("mine.test."), "and changes nothing"); n = len(errors); live.unlink(); until("a lost one too", lambda: len(errors) > n); ok(blocked("other.test."), "and changes nothing either"); time.sleep(11); ok(len(errors) == n + 1, "it is told only once", errors)
        ok(fetch()[0] == 0, "it is fetched again"); until("and everything is well", lambda: "Live" in said[-1] and blocked("other.test.")); stop.set(); time.sleep(.2); ok(not lost, "no question was lost or answered wrongly meanwhile", lost[:3])
        start = time.monotonic(); g.p.send_signal(signal.SIGTERM); g.p.wait(20); ok(g.p.returncode == 0 and time.monotonic() - start < 3, "it still ends at once", time.monotonic() - start)
    print(f"{f.done} checks, {f.bad} failed"); sys.exit(f.bad > 0)

if __name__ == "__main__": main()
