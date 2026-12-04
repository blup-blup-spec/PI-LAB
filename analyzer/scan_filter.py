#!/usr/bin/env python3
"""Postfix content filter: analyze, then deliver or quarantine. On any error the mail stays queued."""
import json, os, re, subprocess, sys, time, uuid
from pathlib import Path

APP = Path(__file__).resolve().parent
DATA = Path(os.environ.get("PHISHLAB_DATA", "/var/lib/phishlab"))
sys.path.insert(0, str(APP))

def rewrite(raw, verdict, score):
    """Add verdict headers; label the subject if the mail is not clean. The body is untouched."""
    split = re.search(rb"\r?\n\r?\n", raw)
    head, rest = (raw[:split.start()], raw[split.start():]) if split else (raw.rstrip(b"\r\n"), b"\n\n")
    kept, skipping = [], False
    for line in head.split(b"\n"):
        line = line.rstrip(b"\r")
        if line[:1] not in (b" ", b"\t"):
            skipping = line.lower().startswith((b"x-phishlab-", b"delivered-to:"))
        if not skipping:
            kept.append(line)
    if verdict != "NO STRONG WARNING SIGNS":
        label = f"[{verdict.split()[0]} {score}]".encode()
        for i, line in enumerate(kept):
            if line.lower().startswith(b"subject:"):
                kept[i] = b"Subject: " + label + b" " + line[8:].strip()
                break
        else:
            kept.append(b"Subject: " + label)
    kept += [f"X-PhishLab-Verdict: {verdict}".encode(), f"X-PhishLab-Score: {score}".encode()]
    return b"\n".join(kept) + rest

def deliver(raw, sender, recipients):
    subprocess.run(["/usr/sbin/sendmail", "-G", "-i", "-f", sender or "<>", "--", *recipients],
                   input=raw, check=True, timeout=60)

def record(entry):
    with open(DATA / "scans.jsonl", "a") as log:
        log.write(json.dumps(entry) + "\n")

def scan(sender, recipients):
    import analyze, enrich
    enrich.CACHE = DATA / "cache.json"
    raw = sys.stdin.buffer.read()
    ident = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    work = DATA / "work" / (ident + ".eml")
    clean_sender = re.sub(r"[\r\n<>]", "", sender)
    work.write_bytes(f"Return-Path: <{clean_sender}>\n".encode() + raw)
    try:
        result = analyze.analyze(work)
    finally:
        work.unlink(missing_ok=True)
    verdict, score = result["verdict"], result["score"]
    action = "quarantined" if verdict.startswith("MALICIOUS") else "delivered"
    if action == "quarantined":
        (DATA / "quarantine" / (ident + ".eml")).write_bytes(raw)
        (DATA / "quarantine" / (ident + ".env")).write_text(json.dumps({"sender": sender, "recipients": recipients}))
    else:
        deliver(rewrite(raw, verdict, score), sender, recipients)
    result["decoded"] = [{**d, "result": d["result"][:200]} for d in result.get("decoded", [])[:10]]
    record({"id": ident, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "action": action,
            "event": "phishlab_scan", "to": recipients, **result})

def release(ident):
    if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}", ident):
        sys.exit("bad id")
    mail, env = DATA / "quarantine" / (ident + ".eml"), DATA / "quarantine" / (ident + ".env")
    info = json.loads(env.read_text())
    deliver(rewrite(mail.read_bytes(), "RELEASED FROM QUARANTINE", 0), info["sender"], info["recipients"])
    mail.unlink()
    env.unlink()
    print("released", ident)

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--release":
        release(sys.argv[2])
    elif len(sys.argv) >= 4 and sys.argv[1].startswith("--sender=") and sys.argv[2] == "--":
        try:
            scan(sys.argv[1][9:], sys.argv[3:])
        except BaseException as error:      # includes sys.exit inside the analyzer
            print(f"scan failed, mail kept in queue: {type(error).__name__}", file=sys.stderr)
            sys.exit(75)
    else:
        sys.exit("usage: scan_filter.py --sender=ADDR -- RECIPIENT... | --release ID")
