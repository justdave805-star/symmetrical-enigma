# Daily job: re-check domains and email expiry and change alerts through Brevo.
import os, sys, json, html, urllib.request
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(__file__))
from _lib import db, check_many


def send_email(to, subject, text):
    body = {"sender": {"name": "CertWatch", "email": os.environ["ALERT_FROM_EMAIL"]},
            "to": [{"email": to}], "subject": subject,
            "htmlContent": f"<p>{html.escape(text)}</p>"}
    req = urllib.request.Request("https://api.brevo.com/v3/smtp/email", data=json.dumps(body).encode(),
                                 headers={"api-key": os.environ["BREVO_API_KEY"],
                                          "Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).close()


def due_threshold(expires, thresholds, now):
    """Smallest chosen threshold that the days remaining have reached, or None."""
    if not expires:
        return None
    days = (datetime.fromisoformat(expires.replace("Z", "+00:00")) - now).days
    return next((t for t in sorted(thresholds) if 0 <= days <= t), None)


def alert(row, result, profile):
    now = datetime.now(timezone.utc)
    old, new = row.get("alerted_fingerprint"), result.get("fingerprint")
    if profile["email_alerts"]:
        if profile["change_alerts"] and old and new and old != new:
            send_email(profile["email"], f"Certificate changed: {row['host']}",
                       f"The SSL certificate for {row['host']} changed. New issuer: {result['issuer']}.")
        for kind, field, label in (("ssl", "ssl_expires", "SSL certificate"),
                                   ("domain", "domain_expires", "Domain registration")):
            expires = result.get(field)
            t = due_threshold(expires, profile["thresholds"], now)
            if t is None:
                continue
            key = f"domain_id=eq.{row['id']}&kind=eq.{kind}&expires=eq.{expires[:10]}&threshold=eq.{t}"
            if db("GET", "alerts_sent?" + key):
                continue
            send_email(profile["email"], f"{label} expiring: {row['host']}",
                       f"{label} for {row['host']} expires on {expires[:10]}.")
            db("POST", "alerts_sent", {"domain_id": row["id"], "kind": kind,
                                       "expires": expires[:10], "threshold": t})
    if new:
        db("PATCH", "domains?id=eq." + row["id"], {"alerted_fingerprint": new})


def run():
    rows = db("GET", "domains?select=*,profiles(email,email_alerts,change_alerts,thresholds)"
                     "&order=last_checked.asc.nullsfirst&limit=100")
    failed = 0
    for row, result in zip(rows, check_many([r["host"] for r in rows])):
        try:
            db("PATCH", "domains?id=eq." + row["id"], result)
            alert(row, result, row["profiles"])
        except Exception as e:
            failed += 1
            print("alert failed", row["host"], type(e).__name__)
    return {"checked": len(rows), "failed": failed}
