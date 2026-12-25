import os, socket, ssl, subprocess, sys, tempfile, threading
from datetime import datetime, timezone, timedelta
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
import _lib, cron

for ip in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.1"]:
    assert not _lib.is_public(ip), ip
assert _lib.is_public("8.8.8.8")
assert _lib.clean_host("https://Example.com/x") == "example.com"
assert _lib.clean_host("localhost") is None and _lib.clean_host("127.0.0.1") is None
now = datetime.now(timezone.utc)
assert cron.due_threshold((now + timedelta(days=5, hours=1)).isoformat(), [1, 7, 30], now) == 7
assert cron.due_threshold((now + timedelta(days=90)).isoformat(), [30], now) is None

d = tempfile.mkdtemp(); k, c = d + "/k.pem", d + "/c.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", k, "-out", c, "-days", "30",
                "-subj", "/CN=test.local", "-addext", "subjectAltName=DNS:test.local"], check=True, capture_output=True)
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); server.load_cert_chain(c, k)
s = socket.create_server(("127.0.0.1", 0)); port = s.getsockname()[1]
def serve():
    while True:
        conn, _ = s.accept()
        try: server.wrap_socket(conn, server_side=True).close()
        except OSError: pass
threading.Thread(target=serve, daemon=True).start()
trusted = ssl.create_default_context(cafile=c)
good = _lib.check_ssl("test.local", "127.0.0.1", port, trusted)
assert good["status"] == "valid" and good["hostname_ok"], good
assert _lib.check_ssl("test.local", "127.0.0.1", port)["status"] == "invalid"
wrong = _lib.check_ssl("other.local", "127.0.0.1", port, trusted)
assert wrong["status"] == "invalid" and not wrong["hostname_ok"], wrong
print("all checker tests passed")
