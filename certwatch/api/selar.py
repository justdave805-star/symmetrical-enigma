# Selar sale notifications. Selar publishes no signature, so a secret in the URL authenticates.
# URL to give Selar: https://YOUR-APP/api/selar?token=SELAR_WEBHOOK_SECRET
import os, re, json, hmac, urllib.parse
from _lib import db, reply, DBError


def normalise(data, out=None):
    """Flatten nested data and simplify keys: 'Customer Email' and customer_email both match."""
    out = {} if out is None else out
    for k, v in data.items():
        if isinstance(v, dict):
            normalise(v, out)
        else:
            out.setdefault(re.sub(r"[^a-z]", "", str(k).lower()), v)
    return out


def parse_sale(data):
    d = normalise(data)
    pick = lambda *names: next((str(d[n]).strip() for n in names if d.get(n) not in (None, "")), None)
    product = pick("productname", "product", "producttitle") or ""
    words = set(re.findall(r"[a-z]+", product.lower()))
    plan = "exclusive" if "exclusive" in words else "lite" if "lite" in words else None
    status = (pick("status", "paymentstatus") or "").lower()
    failed = any(w in status for w in ("fail", "pending", "refund", "cancel", "abandon", "unpaid"))
    return {"p_order": pick("orderid", "reference", "saleid", "transactionid"),
            "p_email": pick("customeremail", "buyeremail", "email"),
            "p_plan": None if failed else plan, "p_product": product[:200],
            "p_amount": (pick("amountpaid", "amount") or "")[:40]}


def handle(handler):
    secret = os.environ.get("SELAR_WEBHOOK_SECRET", "")
    token = urllib.parse.parse_qs(urllib.parse.urlsplit(handler.path).query).get("token", [""])[0]
    if len(secret) < 24 or not hmac.compare_digest(token.encode(), secret.encode()):
        return reply(handler, 401, {"error": "Unauthorized"})
    try:
        size = int(handler.headers.get("Content-Length") or 0)
        if size > 50_000:
            return reply(handler, 413, {"error": "Too large"})
        raw = handler.rfile.read(size).decode()
        if "json" in (handler.headers.get("Content-Type") or "") or raw.lstrip().startswith("{"):
            data = json.loads(raw)
        else:
            data = dict(urllib.parse.parse_qsl(raw))
        sale = parse_sale(data)
        # Field names only: no buyer details in the logs
        print("selar fields", sorted(normalise(data)), flush=True)
        if not (sale["p_order"] and sale["p_email"] and sale["p_plan"]):
            print("selar ignored: missing order id, email or a paid Lite/Exclusive product", flush=True)
            return reply(handler, 200, {"result": "ignored"})
        result = db("POST", "rpc/apply_payment", sale)
        print("selar", result, sale["p_order"], flush=True)
        reply(handler, 200, {"result": result})
    except (ValueError, AttributeError, UnicodeDecodeError):
        reply(handler, 400, {"error": "Bad request"})
    except (DBError, KeyError, OSError):
        reply(handler, 500, {"error": "Could not record the payment"})
