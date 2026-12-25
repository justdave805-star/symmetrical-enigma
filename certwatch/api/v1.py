# Public API for your other platforms. Authenticated with a CertWatch API key.
import os, sys, hashlib, urllib.parse
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler
sys.path.insert(0, os.path.dirname(__file__))
from _lib import db, check, clean_host, reply, read_json, DBError

FIELDS = "id,host,status,issuer,ssl_expires,domain_expires,hostname_ok,error,last_checked"


def public(row):
    return {k: row.get(k) for k in FIELDS.split(",")}


class handler(BaseHTTPRequestHandler):
    def user_id(self):
        key = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        if not key.startswith("cw_"):
            return None
        digest = hashlib.sha256(key.encode()).hexdigest()
        rows = db("PATCH", "api_keys?key_hash=eq." + digest,
                  {"last_used": datetime.now(timezone.utc).isoformat()})
        return rows[0]["user_id"] if rows else None

    def handle_request(self):
        try:
            user = self.user_id()
            if not user:
                return reply(self, 401, {"error": "Missing or invalid API key"})
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            data = read_json(self) if self.command == "POST" else {}
            value = data.get("domain") or (query.get("domain") or [None])[0]
            host = clean_host(value) if value else None
            if (value or self.command != "GET") and not host:
                return reply(self, 400, {"error": "Give a domain such as example.com"})
            base = f"domains?user_id=eq.{user}"
            match = base + (f"&host=eq.{host}" if host else "") + f"&select={FIELDS}"

            if self.command == "GET":
                rows = db("GET", match + "&order=created_at")
                if host and not rows:
                    return reply(self, 404, {"error": "Domain is not tracked"})
                return reply(self, 200, {"domains": [public(r) for r in rows]})
            if self.command == "DELETE":
                rows = db("DELETE", match)
                return reply(self, 200 if rows else 404, {"deleted": len(rows)})

            # POST: add the domain if new (the plan limit applies), then check it
            rows = db("GET", match)
            if not rows:
                rows = db("POST", "domains", {"user_id": user, "host": host})
            row = rows[0]
            last = row.get("last_checked")
            if not last or datetime.now(timezone.utc) - datetime.fromisoformat(last) > timedelta(seconds=60):
                row = db("PATCH", "domains?id=eq." + row["id"], check(host))[0]
            reply(self, 200, public(row))
        except DBError as e:
            limit = "plan allows" in str(e)
            reply(self, 403 if limit else 502, {"error": str(e) if limit else "Database error"})
        except ValueError:
            reply(self, 400, {"error": "Bad request"})
        except KeyError:
            reply(self, 500, {"error": "Server is not configured"})

    do_GET = do_POST = do_DELETE = handle_request
