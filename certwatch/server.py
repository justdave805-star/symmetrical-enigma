# Railway entry point: serves the web app and API, and runs the daily alert job.
import os, sys, hmac, threading, time
from datetime import datetime, timezone, timedelta
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
import check, v1, cron, selar
from _lib import reply

# Only these files are public; the Python source is never served
FILES = {"/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
         "/app.js": ("app.js", "text/javascript"), "/config.js": ("config.js", "text/javascript")}


class App(BaseHTTPRequestHandler):
    timeout = 30
    user_id = v1.handler.user_id

    def route(self):
        path = urlsplit(self.path).path
        if path == "/api/v1" or path.startswith("/api/v1/"):
            return v1.handler.handle_request(self)
        if path == "/api/selar" and self.command == "POST":
            return selar.handle(self)
        if path == "/api/check" and self.command == "POST":
            return check.handler.do_POST(self)
        if path == "/api/cron" and self.command == "GET":  # for an outside scheduler
            secret = os.environ.get("CRON_SECRET")
            sent = self.headers.get("Authorization") or ""
            if not secret or not hmac.compare_digest(sent.encode(), f"Bearer {secret}".encode()):
                return reply(self, 401, {"error": "Unauthorized"})
            return reply(self, 200, cron.run())
        if path in FILES and self.command in ("GET", "HEAD"):
            name, kind = FILES[path]
            with open(os.path.join(ROOT, name), "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(data)
            return
        self.send_error(404)

    def log_request(self, code="-", size="-"):  # keep the webhook secret out of logs
        print(self.command, urlsplit(self.path).path, code, flush=True)

    do_GET = do_HEAD = do_POST = do_DELETE = route


def daily_alerts():
    """Run every day at 07:00 UTC. alerts_sent stops repeat emails after restarts."""
    while True:
        now = datetime.now(timezone.utc)
        next_run = now.replace(hour=7, minute=0, second=0, microsecond=0)
        if next_run <= now:
            next_run += timedelta(days=1)
        time.sleep((next_run - now).total_seconds())
        try:
            print("alert job", cron.run(), flush=True)
        except Exception as e:
            print("alert job failed:", type(e).__name__, flush=True)


if __name__ == "__main__":
    needed = ("SUPABASE_SERVICE_ROLE_KEY", "BREVO_API_KEY", "ALERT_FROM_EMAIL")
    if all(os.environ.get(n) for n in needed):
        threading.Thread(target=daily_alerts, daemon=True).start()
    else:
        print("Email alerts off: set " + ", ".join(needed), flush=True)
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 8080))), App).serve_forever()
