#!/usr/bin/env python3
"""Read-only dashboard of scan results. Everything shown comes from untrusted mail, so it is escaped."""
import base64, hmac, html, json, os
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DATA = Path(os.environ.get("PHISHLAB_DATA", "/var/lib/phishlab"))
PASSWORD = Path(os.environ.get("PHISHLAB_PASS", "/etc/phishlab/dash.pass")).read_text().strip()
PORT = int(os.environ.get("PHISHLAB_PORT", "8088"))
STYLE = """body{font-family:system-ui,sans-serif;background:#10151b;color:#e6edf3;margin:24px}
a{color:#6cb6ff}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #2d3742;padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}.card{background:#1a222c;border-radius:8px;padding:12px 20px}.card b{display:block;font-size:28px}
.MALICIOUS{color:#ff7b72;font-weight:700}.SUSPICIOUS{color:#e3b341;font-weight:700}.NO{color:#56d364}"""

def e(value):
    return html.escape(str(value))

def defang(value):
    return str(value).replace("http", "hxxp").replace(".", "[.]")

def load():
    rows = []
    try:
        with open(DATA / "scans.jsonl") as log:
            for line in deque(log, maxlen=500):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    return rows[::-1]

def verdict(r):
    return f'<span class="{e(r["verdict"].split()[0])}">{e(r["verdict"])}</span>'

def table(head, rows):
    cells = "".join(f"<tr>{''.join(f'<td>{c}</td>' for c in row)}</tr>" for row in rows)
    return f"<table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>{cells}</table>"

def overview(rows, only):
    count = lambda test: sum(1 for r in rows if test(r))
    cards = [("Scanned", len(rows), ""), ("Malicious", count(lambda r: r["verdict"].startswith("MAL")), "?show=MAL"),
             ("Suspicious", count(lambda r: r["verdict"].startswith("SUS")), "?show=SUS"),
             ("No strong signs", count(lambda r: r["verdict"].startswith("NO")), "?show=NO"),
             ("Quarantined", count(lambda r: r["action"] == "quarantined"), "?show=Q")]
    shown = [r for r in rows if not only or (r["action"] == "quarantined" if only == "Q" else r["verdict"].startswith(only))]
    body = '<div class="cards">' + "".join(f'<a class="card" href="/{q}">{n}<b>{v}</b></a>' for n, v, q in cards) + "</div>"
    return body + table(["Time", "From", "Subject", "Verdict", "Score", "Action", ""],
        [[e(r["time"]), e(r["from"]), e(r["subject"]), verdict(r), e(r["score"]), e(r["action"]),
          f'<a href="/mail?id={e(r["id"])}">details</a>'] for r in shown])

def detail(r):
    a = r["auth"]
    out = f'<p><a href="/">back</a></p><h2>{e(r["subject"])}</h2><p>{verdict(r)} &nbsp; score {e(r["score"])} &nbsp; {e(r["action"])} &nbsp; id {e(r["id"])}</p>'
    out += "<h3>Why</h3>" + table(["Check", "Evidence"], [[e(k), e("; ".join(v))] for k, v in r["findings"].items()])
    out += "<h3>Sender</h3>" + table(["Field", "Value"], [[k, e(r[k])] for k in ("from", "reply_to", "return_path")])
    if r.get("attached_mails"):
        out += "<h3>Attached mail (.eml)</h3>" + table(["From", "Reply-To", "Subject", "Authentication claimed in file"],
            [[e(m["from"]), e(m["reply_to"]), e(m["subject"]), e(m["auth_claimed"])] for m in r["attached_mails"]])
    out += "<h3>Authentication</h3>" + table(["SPF", "DKIM", "DMARC", "Recorded by", "Trusted"],
        [[e(a["spf"]), e(a["dkim"]), e(a["dmarc"]), e(a["server"]), e(a["trusted"])]])
    out += "<h3>Sending path</h3>" + table(["Hop"], [[e(h)] for h in r["hops"]])
    out += "<h3>Links</h3>" + table(["Link (defanged)", "Found in"], [[e(defang(u["url"])), e(u["found_in"])] for u in r["urls"]])
    out += "<h3>Decoded</h3>" + table(["Layers", "Where", "Result"], [[e(d["layers"]), e(d["where"]), e(defang(d["result"]))] for d in r["decoded"]])
    out += "<h3>Attachments</h3>" + table(["Name", "Type", "Size", "SHA-256"],
        [[e(f["name"]), e(f["detected"]), e(f["size"]), e(f["sha256"])] for f in r["attachments"]])
    out += "<h3>Reputation</h3>" + table(["Result"], [[e(x)] for x in r["reputation"]])
    return out

class Handler(BaseHTTPRequestHandler):
    timeout = 20

    def send(self, code, body, extra=()):
        page = f'<!doctype html><meta charset="utf-8"><title>PhishLab</title><style>{STYLE}</style><h1>PhishLab</h1>{body}'.encode()
        self.send_response(code)
        for name, value in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(page))),
                            ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'"),
                            ("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"), *extra):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(page)

    def do_GET(self):
        wanted = "Basic " + base64.b64encode(f"analyst:{PASSWORD}".encode()).decode()
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), wanted.encode()):
            return self.send(401, "Login needed", [("WWW-Authenticate", 'Basic realm="PhishLab"')])
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        rows = load()
        if url.path == "/":
            return self.send(200, overview(rows, query.get("show", [""])[0]))
        if url.path == "/mail":
            for r in rows:
                if r["id"] == query.get("id", [""])[0]:
                    return self.send(200, detail(r))
        self.send(404, "Not found")

ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
