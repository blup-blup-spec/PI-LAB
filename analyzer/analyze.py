#!/usr/bin/env python3
"""Report-only phishing analysis of one .eml file. Never opens links or runs attachments."""
import base64, binascii, difflib, email, hashlib, html, io, ipaddress, json, re, sys, zipfile
from email import policy
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit
import yaml
from enrich import enrich

HERE = Path(__file__).resolve().parent
MAX_EML = 12_000_000
MAX_TEXT = 300_000
MAX_DEPTH = 5
MAX_DECODED = 100
URL_RE = re.compile(r"""(?:https?|ftp)://[^\s<>"'\)\]]+""", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){10,}(?![0-9a-fA-F])")

def clean(value, limit=200):
    """Make untrusted text safe to print."""
    return "".join(c if c.isprintable() else "?" for c in str(value))[:limit]

def defang(url):
    return clean(url).replace("http", "hxxp").replace(".", "[.]")

# ---------- 1. layered decoding ----------
def readable(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6 or sum(c.isprintable() or c in "\r\n\t" for c in text) / len(text) < 0.95:
        return None
    return text

def utf16_or_text(data):
    if len(data) > 7 and data[1::2].count(0) > len(data) // 3:   # PowerShell style UTF-16
        data = data.decode("utf-16-le", "ignore").encode()
    return readable(data)

def one_layer(text):
    unquoted = unquote(text)
    if unquoted != text and re.search(r"%[0-9a-fA-F]{2}", text):
        yield "url", unquoted
    unescaped = html.unescape(text)
    if unescaped != text and re.search(r"&#x?[0-9a-fA-F]+;", text):
        yield "html-entity", unescaped
    if re.search(r"(\\x[0-9a-fA-F]{2}){4,}", text):
        yield "backslash-hex", re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)
    for token in HEX_RE.findall(text)[:50]:
        out = utf16_or_text(bytes.fromhex(token))
        if out:
            yield "hex", out
    for token in B64_RE.findall(text)[:200]:
        body = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            data = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        out = utf16_or_text(data)
        if out:
            yield "base64", out

def decode_all(text):
    found, seen, queue = [], {text}, [(text, [])]
    while queue and len(found) < MAX_DECODED:
        current, chain = queue.pop(0)
        if len(chain) >= MAX_DEPTH:
            continue
        for name, out in one_layer(current[:MAX_TEXT]):
            if out not in seen and len(found) < MAX_DECODED:
                seen.add(out)
                found.append((" -> ".join(chain + [name]), out))
                queue.append((out, chain + [name]))
    return found

# ---------- helpers ----------
def base_domain(host):
    parts = host.lower().strip(".").split(".")
    n = 3 if len(parts) > 2 and parts[-2] in {"co", "com", "org", "net", "ac", "gov", "edu"} else 2
    return ".".join(parts[-n:])

def lookalike(host, protected):
    if not host:
        return None
    dom = base_domain(host)
    if dom in protected:
        return None
    swapped = dom.replace("0", "o").replace("1", "l").replace("rn", "m").replace("vv", "w")
    for good in protected:
        if swapped == good or difflib.SequenceMatcher(None, dom, good).ratio() >= 0.85:
            return good
    return None

class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.href, self.text = [], None, []
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.href, self.text = a["href"], []
        elif tag in ("form", "iframe", "img") and (a.get("action") or a.get("src")):
            self.links.append((a.get("action") or a.get("src"), ""))
    def handle_data(self, data):
        if self.href:
            self.text.append(data)
    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append((self.href, "".join(self.text).strip()))
            self.href = None

def file_type(data):
    for magic, name in ((b"MZ", "exe"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"),
                        (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"\x7fELF", "elf"), (b"\xd0\xcf\x11\xe0", "ole")):
        if data.startswith(magic):
            return name
    return "unknown"

def yara_rules():
    path = HERE / "rules.yar"
    try:
        import yara
        return (yara.compile(str(path)), "loaded") if path.exists() else (None, "no rules.yar")
    except ImportError:
        return None, "python3-yara not installed"

# ---------- analysis ----------
def analyze(path):
    cfg = yaml.safe_load((HERE / "rules.yml").read_text())
    raw = Path(path).read_bytes()
    if len(raw) > MAX_EML:
        sys.exit("File too large")
    msg = email.message_from_bytes(raw, policy=policy.compat32)
    findings, urls, decoded, attachments, texts = {}, {}, [], [], []

    def flag(rule, detail):
        findings.setdefault(rule, []).append(clean(detail))

    def head(name):
        parts = email.header.decode_header(str(msg.get(name, "")))
        return " ".join(p.decode(c if c and c != "unknown-8bit" else "utf-8", "replace") if isinstance(p, bytes) else p
                        for p, c in parts)

    def address(name):
        found = getaddresses([str(msg.get(name, ""))])
        return found[0][1].lower() if found else ""

    sender, reply, bounce = address("From"), address("Reply-To"), address("Return-Path")
    domain = lambda a: a.rpartition("@")[2]
    if reply and base_domain(domain(reply)) != base_domain(domain(sender)):
        flag("reply_to_differs", f"From {sender}, Reply-To {reply}")
    if bounce and base_domain(domain(bounce)) != base_domain(domain(sender)):
        flag("return_path_differs", f"From {sender}, Return-Path {bounce}")

    # authentication: only the top-most result header, which the receiving server adds last
    auth = {"server": "", "spf": "not found", "dkim": "not found", "dmarc": "not found", "trusted": False}
    for name, value in msg.items():
        if name.lower() in ("authentication-results", "arc-authentication-results"):
            value = " ".join(str(value).split())
            fields = [f.strip() for f in value.split(";")]
            auth["server"] = next((f for f in fields if f and not f.startswith("i=") and "=" not in f), "")
            auth["trusted"] = auth["server"].split(" ")[0] in cfg["trusted_auth_servers"]
            for key in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{key}=(\w+)", value)
                if m:
                    auth[key] = m[1].lower()
            break
    for key in ("spf", "dkim", "dmarc"):
        if auth[key] in ("fail", "softfail", "permerror"):
            flag(f"{key}_fail", f"{key}={auth[key]} recorded by {auth['server']}")
    if not auth["trusted"]:
        flag("auth_missing", "no authentication result from a trusted server")

    hops = [" ".join(str(v).split()) for v in msg.get_all("Received", [])][::-1]

    def add_url(url, source, shown=""):
        url = url.strip().rstrip(".,;")
        if url.lower().startswith(("http://", "https://", "ftp://")):
            urls.setdefault(url, (source, shown))

    def scan_text(text, source):
        texts.append(text)
        for url in URL_RE.findall(text):
            add_url(url, source)
        for chain, out in decode_all(text):
            decoded.append({"where": source, "layers": chain, "result": out})
            for url in URL_RE.findall(out):
                add_url(url, f"{source}, decoded by {chain}")
            for word in cfg["decoded_keywords"]:
                if word in out.lower():
                    flag("hidden_keyword", f"'{word}' hidden in {source} ({chain})")

    # mails attached to this mail (.eml): open them too, at most 3
    parts, inner_mails = list(msg.walk()), []
    for part in parts:                       # the list grows while a nested .eml is opened
        if len(inner_mails) >= 3:
            break
        if part.get_content_type() == "message/rfc822" and part.is_multipart():
            inner_mails.append(part.get_payload(0))
        elif not part.is_multipart() and str(part.get_filename() or "").lower().endswith(".eml"):
            inner = email.message_from_bytes(part.get_payload(decode=True) or b"", policy=policy.compat32)
            if inner.get("From"):
                inner_mails.append(inner)
                parts.extend(inner.walk())

    attached = []
    for inner in inner_mails:
        get = lambda n: (getaddresses([str(inner.get(n, ""))]) or [("", "")])[0][1].lower()
        who, back = get("From"), get("Reply-To")
        subject = str(email.header.make_header(email.header.decode_header(str(inner.get("Subject", "")))))
        results = " ".join(str(inner.get("Authentication-Results", "")).split())
        found = {k: m[1].lower() for k in ("spf", "dkim", "dmarc") if (m := re.search(rf"\b{k}=(\w+)", results))}
        attached.append({"from": who, "reply_to": back, "subject": subject, "auth_claimed": found})
        if back and base_domain(domain(back)) != base_domain(domain(who)):
            flag("reply_to_differs", f"attached mail: From {who}, Reply-To {back}")
        for k, v in found.items():
            if v in ("fail", "softfail", "permerror"):
                flag(f"{k}_fail", f"attached mail claims {k}={v}")
        if lookalike(domain(who), set(cfg["protected_domains"])):
            flag("lookalike_domain", f"attached mail sender {domain(who)}")
        hops += ["attached mail: " + " ".join(str(v).split()) for v in inner.get_all("Received", [])][::-1]
        scan_text(subject, "attached mail subject")

    scan_text(head("Subject"), "subject")
    for part in parts:
        if part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        name = part.get_filename()
        if name:
            name = str(email.header.make_header(email.header.decode_header(name)))
        kind = part.get_content_type()
        if name or part.get_content_disposition() == "attachment" or part.get_content_maintype() != "text":
            name = name or "(no name)"
            pieces = name.lower().strip(". ").split(".")
            ext = pieces[-1] if len(pieces) > 1 else ""
            real = "iso" if data[32769:32774] == b"CD001" else file_type(data)
            attachments.append({"name": name, "declared": kind, "detected": real, "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest()})
            if ext in cfg["risky_extensions"]:
                flag("risky_extension", name)
            if len(pieces) > 2 and ext in cfg["risky_extensions"] and pieces[-2] in ("pdf", "doc", "docx", "jpg", "png", "txt", "xlsx"):
                flag("double_extension", name)
            if real in ("exe", "elf") and ext not in ("exe", "dll", "scr") or ext in ("pdf", "png", "jpg") and real not in (ext, "unknown"):
                flag("type_mismatch", f"{name} is really {real}")
            if real == "zip":
                try:
                    if any("vbaproject.bin" in n.lower() for n in zipfile.ZipFile(io.BytesIO(data)).namelist()):
                        flag("office_macro", name)
                except zipfile.BadZipFile:
                    pass
            if readable(data[:MAX_TEXT]):
                scan_text(readable(data[:MAX_TEXT]), f"attachment {clean(name, 60)}")
        else:
            charset = part.get_content_charset() or "utf-8"
            try:
                text = data.decode(charset, "replace")
            except LookupError:
                text = data.decode("utf-8", "replace")
            if kind == "text/html":
                parser = Links()
                parser.feed(text[:MAX_TEXT])
                for href, shown in parser.links:
                    add_url(href, "html link", shown)
                    if shown:
                        urls[href.strip().rstrip(".,;")] = ("html link", shown)
            scan_text(text, kind)

    protected = set(cfg["protected_domains"])
    if lookalike(domain(sender), protected):
        flag("lookalike_domain", f"sender {domain(sender)} imitates {lookalike(domain(sender), protected)}")
    for url, (source, shown) in urls.items():
        try:
            split = urlsplit(url)
            host = (split.hostname or "").lower()
        except ValueError:
            continue
        if lookalike(host, protected):
            flag("lookalike_domain", f"link {host} imitates {lookalike(host, protected)}")
        if "xn--" in host or not host.isascii():
            flag("punycode_domain", host)
        try:
            ipaddress.ip_address(host)
            flag("ip_address_link", defang(url))
        except ValueError:
            if host.isdigit():
                flag("ip_address_link", defang(url))
        if base_domain(host) in cfg["url_shorteners"]:
            flag("url_shortener", host)
        if "@" in split.netloc:
            flag("at_sign_in_url", defang(url))
        m = re.search(r"(?:https?://|www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})", shown.lower())
        if m and "@" not in shown and base_domain(m[1]) != base_domain(host):
            flag("link_text_mismatch", f"shows {m[1]} but goes to {host}")

    everything = " ".join(texts).lower()
    words = [w for w in cfg["urgency_words"] if w in everything]
    if words:
        flag("urgency_language", ", ".join(words))

    rules, yara_status = yara_rules()
    if rules:
        for part in parts:
            if not part.is_multipart():
                for match in rules.match(data=part.get_payload(decode=True) or b"", timeout=20):
                    flag("yara_match", f"{match.rule} in {part.get_filename() or part.get_content_type()}")

    reputation = enrich([f["sha256"] for f in attachments], hops, flag)

    score = sum(cfg["scores"][rule] for rule in findings)
    verdict = ("MALICIOUS (likely)" if score >= cfg["verdict"]["malicious"]
               else "SUSPICIOUS" if score >= cfg["verdict"]["suspicious"] else "NO STRONG WARNING SIGNS")
    return {"from": sender, "reply_to": reply, "return_path": bounce, "subject": head("Subject"), "auth": auth,
            "hops": hops, "urls": [{"url": u, "found_in": s} for u, (s, _) in urls.items()], "decoded": decoded,
            "attachments": attachments, "attached_mails": attached, "yara": yara_status, "reputation": reputation, "findings": findings, "score": score, "verdict": verdict}

def report(r):
    print("=== SENDER ===")
    for key in ("from", "reply_to", "return_path", "subject"):
        print(f"  {key:12} {clean(r[key]) or '-'}")
    a = r["auth"]
    print("=== AUTHENTICATION ===")
    print(f"  recorded by  {clean(a['server']) or '-'} ({'trusted' if a['trusted'] else 'NOT VERIFIED'})")
    print(f"  SPF={a['spf']}  DKIM={a['dkim']}  DMARC={a['dmarc']}")
    for m in r["attached_mails"]:
        print("=== ATTACHED MAIL ===")
        print(f"  from {clean(m['from'])}  reply_to {clean(m['reply_to']) or '-'}")
        print(f"  subject {clean(m['subject'])}")
        print(f"  authentication claimed inside the file: {clean(m['auth_claimed']) or '-'}")
    print("=== SENDING PATH (oldest first) ===")
    for i, hop in enumerate(r["hops"], 1):
        print(f"  {i}. {clean(hop, 160)}")
    print("=== LINKS (defanged) ===")
    for u in r["urls"]:
        print(f"  {defang(u['url'])}   [{clean(u['found_in'], 80)}]")
    print("=== DECODED LAYERS ===")
    for d in r["decoded"][:20]:
        print(f"  {d['layers']} ({d['where']}): {defang(d['result'][:120])}")
    print("=== ATTACHMENTS ===")
    for f in r["attachments"]:
        print(f"  {clean(f['name'])}  declared={clean(f['declared'])}  detected={f['detected']}  {f['size']} bytes")
        print(f"    SHA-256 {f['sha256']}")
    print(f"=== YARA: {r['yara']} ===")
    print("=== REPUTATION ===")
    for line in r["reputation"]:
        print(f"  {clean(line)}")
    print("=== FINDINGS ===")
    for rule, details in r["findings"].items():
        print(f"  [{rule}] " + "; ".join(dict.fromkeys(details)))
    print(f"\nVERDICT: {r['verdict']}   score {r['score']}")

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 1:
        sys.exit("usage: analyze.py mail.eml [--json]")
    result = analyze(args[0])
    print(json.dumps(result)) if "--json" in sys.argv else report(result)
