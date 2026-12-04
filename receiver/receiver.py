#!/usr/bin/env python3
import hmac, re, smtplib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SECRET = (Path.home() / "receiver.secret").read_text().strip().encode()
RECIPIENT = "analyst@firebx.online"
MAX_BYTES = 10_240_000

class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def reply(self, code, text):
        self.send_response(code)
        self.end_headers()
        self.wfile.write((text + "\n").encode())

    def do_POST(self):
        if self.path != "/mail":
            return self.reply(404, "not found")
        given = self.headers.get("X-Secret", "").encode()
        if not SECRET or not hmac.compare_digest(given, SECRET):
            return self.reply(403, "forbidden")
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) == 0:
            return self.reply(411, "length required")
        if int(length) > MAX_BYTES:
            return self.reply(413, "too large")
        raw = self.rfile.read(int(length))
        if len(raw) != int(length):
            return self.reply(400, "incomplete")
        sender = self.headers.get("X-Mail-From", "")
        if not re.fullmatch(r"[A-Za-z0-9._%+=-]+@[A-Za-z0-9.-]+", sender):
            sender = ""
        try:
            with smtplib.SMTP("127.0.0.1", 25, timeout=20) as smtp:
                smtp.sendmail(sender, [RECIPIENT], raw)
        except (OSError, smtplib.SMTPException) as error:
            self.log_message("delivery failed: %r", error)
            return self.reply(502, "delivery failed")
        self.log_message("delivered %d bytes from %r", len(raw), sender)
        self.reply(200, "ok")

ThreadingHTTPServer(("127.0.0.1", 8025), Handler).serve_forever()
