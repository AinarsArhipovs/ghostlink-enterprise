import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import select
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# --- PASTE YOUR GENERATED PUBLIC KEY BELOW (KEEP THE TRIPLE QUOTES) ---
VENDOR_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGh32Tx6alnySqsPRR7FSGAo6AXXy
aswISmSw2SkvcpuE1ATQIyT7Ccf0kRFIzI5ko1GA8xEfz4HEIfcxDYHb8w==
-----END PUBLIC KEY-----"""

DB_FILE = os.environ.get("GHOSTLINK_DB_PATH", "ghostlink_enterprise.db")
PROXY_PORT = int(os.environ.get("GHOSTLINK_PROXY_PORT", 8888))
DASHBOARD_PORT = int(os.environ.get("GHOSTLINK_DASHBOARD_PORT", 8889))
SLACK_WEBHOOK_URL = os.environ.get("GHOSTLINK_SLACK_WEBHOOK", "")
LICENSE_KEY = os.environ.get("GHOSTLINK_LICENSE_KEY", "")

# Defense-in-Depth Security Controls
ADMIN_USER = os.environ.get("GHOSTLINK_ADMIN_USER", "admin")
_RAW_ADMIN_PASSWORD = os.environ.get("GHOSTLINK_ADMIN_PASSWORD", "")
if not _RAW_ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(18)
    AUTO_GENERATED_PWD = True
else:
    ADMIN_PASSWORD = _RAW_ADMIN_PASSWORD
    AUTO_GENERATED_PWD = False

PROXY_TOKEN = os.environ.get("GHOSTLINK_PROXY_TOKEN", "")
ALLOW_PRIVATE_TARGETS = os.environ.get("GHOSTLINK_ALLOW_PRIVATE", "false").lower() == "true"
RETENTION_DAYS = int(os.environ.get("GHOSTLINK_RETENTION_DAYS", 7))

MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MB memory exhaustion guard
MAX_URL_LENGTH = 2048
MAX_AUTH_FAILURES = 5
LOCKOUT_SECONDS = 300  # 5-minute IP lockout on brute-force attempts

COST_PER_1K_CALLS = 0.45
MONTHLY_MULTIPLIER = 720

# Thread-safe brute-force tracker: {ip: [failure_count, lockout_until_ts]}
_AUTH_FAILURES = {}
_AUTH_LOCK = threading.Lock()

def is_ip_locked_out(client_ip: str) -> bool:
    now = time.time()
    with _AUTH_LOCK:
        record = _AUTH_FAILURES.get(client_ip)
        if not record:
            return False
        if record[1] > now:
            return True
        if record[1] != 0 and record[1] <= now:
            del _AUTH_FAILURES[client_ip]
        return False

def record_auth_failure(client_ip: str):
    now = time.time()
    with _AUTH_LOCK:
        count, _ = _AUTH_FAILURES.get(client_ip, [0, 0.0])
        count += 1
        lock_until = (now + LOCKOUT_SECONDS) if count >= MAX_AUTH_FAILURES else 0.0
        _AUTH_FAILURES[client_ip] = [count, lock_until]

def clear_auth_failures(client_ip: str):
    with _AUTH_LOCK:
        _AUTH_FAILURES.pop(client_ip, None)

def validate_license(key: str) -> dict:
    """Verifies asymmetric ECDSA P-256 signature and expiration date offline."""
    if not key or not key.startswith("GL-") or "." not in key:
        print("[FATAL] Missing or malformed GHOSTLINK_LICENSE_KEY. Contact sales@ghostlink.io.")
        sys.exit(1)

    try:
        body, sig_b64 = key[3:].split(".", 1)
        signature = base64.urlsafe_b64decode(sig_b64.encode("utf-8"))
        public_key = serialization.load_pem_public_key(VENDOR_PUBLIC_KEY_PEM)
        public_key.verify(signature, body.encode("utf-8"), ec.ECDSA(hashes.SHA256()))

        payload = json.loads(base64.urlsafe_b64decode(body.encode("utf-8")).decode("utf-8"))
        if time.time() > payload["exp"]:
            exp_date = datetime.fromtimestamp(payload["exp"], tz=timezone.utc).strftime("%Y-%m-%d")
            print(f"[FATAL] License for {payload['org']} expired on {exp_date}.")
            sys.exit(1)

        return payload
    except Exception as e:
        print(f"[FATAL] Invalid or forged license signature: {e}")
        sys.exit(1)

LICENSE_INFO = validate_license(LICENSE_KEY)

def is_blocked_destination(hostname: str) -> bool:
    """Blocks IPv4 & IPv6 SSRF against cloud metadata, loopback, and private RFC1918 ranges."""
    if ALLOW_PRIVATE_TARGETS:
        return False
    try:
        for info in socket.getaddrinfo(hostname, None):
            ip_str = info[4][0].split("%")[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return True
        return False
    except Exception:
        return True  # Fail closed if DNS resolution fails suspiciously

def init_db():
    db_dir = os.path.dirname(DB_FILE)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""
        CREATE TABLE IF NOT EXISTS traffic_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint TEXT, method TEXT, status_code INTEGER,
            payload_hash TEXT, bytes_transferred INTEGER, timestamp REAL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerted_endpoints (
            endpoint TEXT PRIMARY KEY, alert_type TEXT, alerted_at REAL
        )
    """)
    conn.commit()
    conn.close()

def purge_old_logs():
    cutoff = time.time() - (RETENTION_DAYS * 86400)
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("DELETE FROM traffic_log WHERE timestamp < ?", (cutoff,))
    conn.commit()
    conn.close()

def send_slack_alert(endpoint, diagnosis, est_annual_waste):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT 1 FROM alerted_endpoints WHERE endpoint = ?", (endpoint,))
    if c.fetchone():
        conn.close()
        return

    c.execute(
        "INSERT INTO alerted_endpoints (endpoint, alert_type, alerted_at) VALUES (?, ?, ?)",
        (endpoint, diagnosis, time.time()),
    )
    conn.commit()
    conn.close()

    message = {
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "GhostLink FinOps & Security Alert"}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Organization:*\n{LICENSE_INFO['org']}"},
                    {"type": "mrkdwn", "text": f"*Endpoint:*\n`{endpoint}`"},
                    {"type": "mrkdwn", "text": f"*Diagnosis:*\n{diagnosis}"},
                    {"type": "mrkdwn", "text": f"*Est. Annual Waste:*\n£{est_annual_waste:,.2f}/yr"},
                ],
            },
        ]
    }

    if not SLACK_WEBHOOK_URL:
        return

    try:
        req = urllib.request.Request(
            SLACK_WEBHOOK_URL,
            data=json.dumps(message).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass

def log_request(endpoint, method, status_code, body_bytes):
    payload_hash = hashlib.sha256(body_bytes).hexdigest()[:12]
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute(
        """INSERT INTO traffic_log 
           (endpoint, method, status_code, payload_hash, bytes_transferred, timestamp) 
           VALUES (?, ?, ?, ?, ?, ?)""",
        (endpoint, method, status_code, payload_hash, len(body_bytes), time.time()),
    )
    conn.commit()
    conn.close()

class GhostProxyHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _check_proxy_auth(self) -> bool:
        """Enforces Proxy-Authorization with brute-force IP lockout when PROXY_TOKEN is set."""
        if not PROXY_TOKEN:
            return True
        client_ip = self.client_address[0]
        if is_ip_locked_out(client_ip):
            self.send_error(429, "Too Many Failed Auth Attempts: IP Temporarily Locked.")
            return False

        auth = self.headers.get("Proxy-Authorization", "")
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                _, _, token = decoded.partition(":")
                if hmac.compare_digest(token, PROXY_TOKEN):
                    clear_auth_failures(client_ip)
                    return True
            except Exception:
                pass

        record_auth_failure(client_ip)
        self.send_response(407)
        self.send_header("Proxy-Authenticate", 'Basic realm="GhostLink Proxy"')
        self.end_headers()
        return False

    def do_GET(self):
        self._handle_http_proxy("GET")

    def do_POST(self):
        self._handle_http_proxy("POST")

    def do_PUT(self):
        self._handle_http_proxy("PUT")

    def do_DELETE(self):
        self._handle_http_proxy("DELETE")

    def do_CONNECT(self):
        if not self._check_proxy_auth():
            return

        if len(self.path) > MAX_URL_LENGTH:
            self.send_error(414, "URI Too Long")
            return

        host, _, port_str = self.path.partition(":")
        port = int(port_str) if port_str else 443
        target_label = f"https://{host}:{port}"

        if is_blocked_destination(host):
            self.send_error(403, "GhostLink SSRF Protection: Blocked private/metadata target.")
            return

        try:
            remote_sock = socket.create_connection((host, port), timeout=10)
            self.send_response(200, "Connection Established")
            self.end_headers()

            total_bytes = 0
            sockets = [self.connection, remote_sock]
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 30)
                if exceptional or not readable:
                    break
                for s in readable:
                    data = s.recv(8192)
                    if not data:
                        remote_sock.close()
                        log_request(target_label, "CONNECT", 200, str(total_bytes).encode())
                        return
                    total_bytes += len(data)
                    if s is self.connection:
                        remote_sock.sendall(data)
                    else:
                        self.connection.sendall(data)
        except Exception as e:
            log_request(target_label, "CONNECT", 502, str(e).encode())
            self.send_error(502, f"GhostLink Tunnel Error: {e}")

    def _handle_http_proxy(self, method):
        if not self._check_proxy_auth():
            return

        target_url = self.path
        if len(target_url) > MAX_URL_LENGTH:
            self.send_error(414, "URI Too Long")
            return

        if not target_url.startswith("http://"):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"GhostLink Proxy: Route outbound HTTP/HTTPS traffic here.")
            return

        parsed = urllib.parse.urlparse(target_url)
        if parsed.hostname and is_blocked_destination(parsed.hostname):
            self.send_error(403, "GhostLink SSRF Protection: Blocked private/metadata target.")
            return

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > MAX_BODY_BYTES or content_length < 0:
            self.send_error(413, "Payload Too Large: Exceeds 10MB memory safety limit.")
            return

        post_data = self.rfile.read(content_length) if content_length > 0 else None

        req = urllib.request.Request(target_url, data=post_data, method=method)
        for key, val in self.headers.items():
            if key.lower() not in ["host", "content-length", "proxy-authorization"]:
                req.add_header(key, val)

        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                status = resp.getcode()
                resp_body = resp.read(MAX_BODY_BYTES)
                log_request(target_url, method, status, resp_body)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(resp_body)
        except urllib.error.HTTPError as e:
            err_body = e.read(MAX_BODY_BYTES)
            log_request(target_url, method, e.code, err_body)
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as e:
            log_request(target_url, method, 502, str(e).encode())
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"GhostLink Upstream Error: {e}".encode())

    def log_message(self, format, *args):
        pass

def analyze_traffic():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        SELECT 
            endpoint, COUNT(*), COUNT(DISTINCT payload_hash),
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END),
            SUM(bytes_transferred), MIN(timestamp), MAX(timestamp)
        FROM traffic_log GROUP BY endpoint
    """)
    rows = c.fetchall()
    conn.close()

    report, total_annual_savings, zombie_count, security_risks = [], 0.0, 0, 0

    for endpoint, total, unique_resp, errors, total_bytes, first_seen, last_seen in rows:
        elapsed_hours = max((last_seen - first_seen) / 3600.0, 1 / 60.0)
        projected_monthly_calls = (total / elapsed_hours) * MONTHLY_MULTIPLIER
        est_annual_cost = ((projected_monthly_calls / 1000.0) * COST_PER_1K_CALLS) * 12

        status, badge_class, is_waste = "HEALTHY", "healthy", False

        if errors == total:
            status, badge_class, is_waste = "DEAD ZOMBIE (100% Failing)", "danger", True
        elif total >= 3 and unique_resp == 1 and not endpoint.startswith("https://"):
            status, badge_class, is_waste = "STALE ZOMBIE (Identical Loop)", "warning", True
        elif endpoint.startswith("http://"):
            status, badge_class = "SECURITY RISK (Unencrypted HTTP)", "danger"
            security_risks += 1

        if is_waste:
            zombie_count += 1
            total_annual_savings += est_annual_cost
            threading.Thread(target=send_slack_alert, args=(endpoint, status, est_annual_cost), daemon=True).start()
        elif status.startswith("SECURITY"):
            threading.Thread(target=send_slack_alert, args=(endpoint, status, 0.0), daemon=True).start()

        report.append({
            "endpoint": endpoint,
            "total_calls": total,
            "unique_payloads": unique_resp,
            "data_kb": round(total_bytes / 1024, 2),
            "est_annual_waste": round(est_annual_cost if is_waste else 0.0, 2),
            "diagnosis": status,
            "badge_class": badge_class,
        })

    return report, round(total_annual_savings, 2), zombie_count, security_risks

class DashboardUIHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _send_security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';",
        )

    def _check_dashboard_auth(self) -> bool:
        """Enforces mandatory Basic Auth with brute-force IP lockout."""
        client_ip = self.client_address[0]
        if is_ip_locked_out(client_ip):
            self.send_response(429)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"429 Too Many Failed Attempts: IP locked for 5 minutes.")
            return False

        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
                user, _, pwd = decoded.partition(":")
                if hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(pwd, ADMIN_PASSWORD):
                    clear_auth_failures(client_ip)
                    return True
            except Exception:
                pass

        record_auth_failure(client_ip)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="GhostLink Enterprise FinOps"')
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(b"401 Unauthorized")
        return False

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if not self._check_dashboard_auth():
            return

        report, total_savings, zombie_count, security_risks = analyze_traffic()
        exp_str = datetime.fromtimestamp(LICENSE_INFO["exp"], tz=timezone.utc).strftime("%Y-%m-%d")

        if self.path == "/api/audit":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({
                "licensed_org": LICENSE_INFO["org"],
                "tier": LICENSE_INFO["tier"],
                "annual_savings_gbp": total_savings,
                "zombie_endpoints": zombie_count,
                "security_risks": security_risks,
                "endpoints": report,
            }).encode())
            return

        rows_html = "".join(
            f"""<tr>
                <td class="mono">{html.escape(i['endpoint'])}</td>
                <td>{i['total_calls']}</td>
                <td>{i['unique_payloads']}</td>
                <td>{i['data_kb']} KB</td>
                <td class="waste">{f"£{i['est_annual_waste']:,.2f}/yr" if i['est_annual_waste'] > 0 else "—"}</td>
                <td><span class="badge {i['badge_class']}">{i['diagnosis']}</span></td>
            </tr>"""
            for i in report
        ) or '<tr><td colspan="6" style="text-align:center;color:#8b949e;padding:24px;">Awaiting outbound proxy traffic on port 8888...</td></tr>'

        html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta http-equiv="refresh" content="5">
    <title>GhostLink Enterprise | {html.escape(LICENSE_INFO['org'])}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 32px; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #30363d; padding-bottom: 16px; margin-bottom: 24px; }}
        .title {{ font-size: 24px; font-weight: 700; color: #f0f6fc; }}
        .subtitle {{ font-size: 13px; color: #8b949e; }}
        .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 32px; }}
        .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; }}
        .card-label {{ font-size: 13px; color: #8b949e; text-transform: uppercase; }}
        .card-val {{ font-size: 32px; font-weight: 700; margin-top: 8px; color: #58a6ff; }}
        .card-val.green {{ color: #3fb950; }} .card-val.red {{ color: #f85149; }}
        table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 14px 16px; text-align: left; border-bottom: 1px solid #30363d; font-size: 14px; }}
        th {{ background: #21262d; color: #8b949e; }}
        .mono {{ font-family: monospace; font-size: 13px; color: #79c0ff; }}
        .waste {{ font-weight: 600; color: #3fb950; }}
        .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }}
        .healthy {{ background: rgba(63, 185, 80, 0.15); color: #3fb950; }}
        .warning {{ background: rgba(210, 153, 34, 0.15); color: #d29922; }}
        .danger {{ background: rgba(248, 81, 73, 0.15); color: #f85149; }}
    </style>
</head>
<body>
    <div class="header">
        <div>
            <div class="title">GhostLink {html.escape(LICENSE_INFO['tier'])}</div>
            <div class="subtitle">Licensed to: <strong>{html.escape(LICENSE_INFO['org'])}</strong> (Valid until {exp_str})</div>
        </div>
        <div class="subtitle">ECDSA Signed • UI Auth: <strong>MANDATORY ON</strong> • Brute-Force Lockout: <strong>ON</strong></div>
    </div>
    <div class="grid">
        <div class="card"><div class="card-label">Est. Annual Recoverable Waste</div><div class="card-val green">£{total_savings:,.2f}</div></div>
        <div class="card"><div class="card-label">Zombie Endpoints Flagged</div><div class="card-val">{zombie_count}</div></div>
        <div class="card"><div class="card-label">Unencrypted Security Risks</div><div class="card-val red">{security_risks}</div></div>
    </div>
    <table>
        <thead><tr><th>Endpoint</th><th>Calls</th><th>Unique Payloads</th><th>Bandwidth</th><th>Est. Annual Waste</th><th>Diagnosis</th></tr></thead>
        <tbody>{rows_html}</tbody>
    </table>
</body></html>"""

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(html_page.encode("utf-8"))

    def log_message(self, format, *args):
        pass

class HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

def background_watcher():
    last_purge = 0.0
    while True:
        try:
            analyze_traffic()
            if time.time() - last_purge > 3600:
                purge_old_logs()
                last_purge = time.time()
        except Exception:
            pass
        time.sleep(5)

def run_server(port, handler):
    HardenedHTTPServer(("0.0.0.0", port), handler).serve_forever()

if __name__ == "__main__":
    init_db()
    print(f"[*] Asymmetric License Verified: {LICENSE_INFO['org']} ({LICENSE_INFO['tier']})")
    if AUTO_GENERATED_PWD:
        print(f"[!] GHOSTLINK_ADMIN_PASSWORD not set. Generated one-time admin password: {ADMIN_PASSWORD}")
    threading.Thread(target=background_watcher, daemon=True).start()
    threading.Thread(target=run_server, args=(PROXY_PORT, GhostProxyHandler), daemon=True).start()
    run_server(DASHBOARD_PORT, DashboardUIHandler)
