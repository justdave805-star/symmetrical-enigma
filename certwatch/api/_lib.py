import json, os, re, socket, ssl, ipaddress, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.x509.oid import NameOID

SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://tjvvxtrxmnxlyqiscykb.supabase.co")
PUBLISHABLE_KEY = os.environ.get("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_9G1dCkN7KZ55ZUJ0dA4omQ_98hgeAPH")

HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$")


def clean_host(value):
    s = str(value or "").strip().lower()
    try:
        host = urllib.parse.urlsplit(s if "://" in s else "//" + s).hostname or ""
    except ValueError:
        return None
    host = host.rstrip(".")
    if not HOST_RE.match(host) or host.split(".")[-1].isdigit():
        return None
    return host


def is_public(ip):
    a = ipaddress.ip_address(ip)
    if a.version == 6 and a not in ipaddress.ip_network("2000::/3"):
        return False
    return a.is_global and not a.is_multicast


def resolve_public(host, port=443):
    ips = [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not ips or not all(is_public(i) for i in ips):
        raise ValueError("Domain points to a non-public address")
    return sorted(ips, key=lambda i: ":" in i)[0]  # prefer IPv4


def _handshake(ip, port, host, context):
    with socket.create_connection((ip, port), timeout=7) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def check_ssl(host, ip, port=443, context=None):
    """Return certificate facts, including for expired or untrusted certificates."""
    insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE  # read only; trust is checked separately below
    cert = x509.load_der_x509_certificate(_handshake(ip, port, host, insecure))
    error, hostname_ok = None, True
    try:
        _handshake(ip, port, host, context or ssl.create_default_context())
    except ssl.SSLCertVerificationError as e:
        error = e.verify_message
        hostname_ok = "mismatch" not in error.lower()
    names = (cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
             or cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME))
    expires = cert.not_valid_after_utc
    if hostname_ok:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            patterns = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
            parent = host.split(".", 1)[1]
            hostname_ok = host in patterns or "*." + parent in patterns
        except x509.ExtensionNotFound:
            hostname_ok = False
    days = (expires - datetime.now(timezone.utc)).days
    status = ("expired" if days < 0 else "invalid" if error or not hostname_ok
              else "expiring" if days <= 14 else "valid")
    return {"status": status, "issuer": names[0].value if names else "Unknown",
            "ssl_expires": expires.isoformat(), "hostname_ok": hostname_ok, "error": error,
            "fingerprint": cert.fingerprint(cert.signature_hash_algorithm).hex()
            if cert.signature_hash_algorithm else None}


def domain_expiry(host):
    """Domain registration expiry from RDAP. None when the registry does not publish it."""
    labels = host.split(".")
    for i in range(len(labels) - 2, -1, -1):  # example.com first, then co.uk style names
        try:
            req = urllib.request.Request("https://rdap.org/domain/" + ".".join(labels[i:]),
                                         headers={"Accept": "application/rdap+json",
                                                  "User-Agent": "CertWatch/1.0"})
            with urllib.request.urlopen(req, timeout=5) as r:
                for event in json.load(r).get("events", []):
                    if event.get("eventAction") == "expiration":
                        return event["eventDate"]
        except Exception:
            continue
    return None


def check(host):
    result = {"status": "unreachable", "issuer": None, "ssl_expires": None,
              "hostname_ok": None, "error": None, "fingerprint": None}
    try:
        result.update(check_ssl(host, resolve_public(host)))
    except Exception as e:
        result["error"] = str(e)[:200]
    result["domain_expires"] = domain_expiry(host)
    result["last_checked"] = datetime.now(timezone.utc).isoformat()
    return result


def check_many(hosts):
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(check, hosts))


class DBError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def db(method, path, body=None, token=None):
    """PostgREST call. With a user token RLS applies; without one the secret key is used."""
    if token:
        headers = {"apikey": PUBLISHABLE_KEY, "Authorization": "Bearer " + token}
    else:
        key = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
        headers = {"apikey": key}
        if key.startswith("eyJ"):
            headers["Authorization"] = "Bearer " + key
    headers.update({"Content-Type": "application/json", "Prefer": "return=representation"})
    req = urllib.request.Request(f"{SUPABASE_URL}/rest/v1/{path}", method=method, headers=headers,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return json.loads(raw) if raw else []
    except urllib.error.HTTPError as e:
        try:
            message = json.load(e).get("message", "Database error")
        except Exception:
            message = "Database error"
        raise DBError(e.code, message)


def reply(handler, code, body):
    data = json.dumps(body).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(data)


def read_json(handler):
    n = int(handler.headers.get("Content-Length") or 0)
    if n > 10_000:
        raise ValueError("Request too large")
    data = json.loads(handler.rfile.read(n) or b"{}")
    if not isinstance(data, dict):
        raise ValueError("Body must be a JSON object")
    return data
