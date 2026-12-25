# Used by the dashboard. Runs as the signed-in user, so row level security applies.
import os, sys, uuid
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler
sys.path.insert(0, os.path.dirname(__file__))
from _lib import db, check_many, reply, read_json, DBError


def recently_checked(row):
    t = row.get("last_checked")
    return bool(t) and datetime.now(timezone.utc) - datetime.fromisoformat(t) < timedelta(seconds=60)


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if not token:
            return reply(self, 401, {"error": "Sign in first"})
        try:
            ids = [str(uuid.UUID(i)) for i in read_json(self).get("ids", [])][:25]
            if not ids:
                return reply(self, 400, {"error": "No domains given"})
            rows = db("GET", f"domains?select=id,host,last_checked&id=in.({','.join(ids)})", token=token)
            due = [r for r in rows if not recently_checked(r)]
            for row, result in zip(due, check_many([r["host"] for r in due])):
                db("PATCH", "domains?id=eq." + row["id"], result, token=token)
            reply(self, 200, {"checked": len(due)})
        except DBError as e:
            reply(self, e.code, {"error": str(e)})
        except (ValueError, TypeError, AttributeError):
            reply(self, 400, {"error": "Bad request"})
