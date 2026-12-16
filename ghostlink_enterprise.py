import base64
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import secrets
import select
import socket
import sqlite3
import ssl
import struct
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
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --- PASTE YOUR GENERATED PUBLIC KEY BELOW (KEEP THE TRIPLE QUOTES) ---
VENDOR_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGh32Tx6alnySqsPRR7FSGAo6AXXy
aswISmSw2SkvcpuE1ATQIyT7Ccf0kRFIzI5ko1GA8xEfz4HEIfcxDYHb8w==
-----END PUBLIC KEY-----"""

DB_FILE = os.environ.get("GHOSTLINK_DB_PATH", "ghostlink_enterprise.db.enc")
PROXY_PORT = int(os.environ.get("GHOSTLINK_PROXY_PORT", 8888))
DASHBOARD_PORT = int(os.environ.get("GHOSTLINK_DASHBOARD_PORT", 8889))
TRANSPARENT_HTTP_PORT = int(os.environ.get("GHOSTLINK_TRANSPARENT_HTTP_PORT", 8890))
TRANSPARENT_TLS_PORT = int(os.environ.get("GHOSTLINK_TRANSPARENT_TLS_PORT", 8891))
LICENSE_KEY = os.environ.get("GHOSTLINK_LICENSE_KEY", "")

SO_ORIGINAL_DST = 80

# AES-256-GCM Database Encryption at Rest
_RAW_DB_KEY = os.environ.get("GHOSTLINK_DB_ENCRYPTION_KEY", "")
if _RAW_DB_KEY:
    _kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"ghostlink-at-rest-salt-v1",
        iterations=200_000,
    )
    DB_AES_KEY = _kdf.derive(_RAW_DB_KEY.encode("utf-8"))
    DB_KEY_MODE = "CUSTOMER-MANAGED AES-256-GCM"
else:
    DB_AES_KEY = AESGCM.generate_key(bit_length=256)
    DB_KEY_MODE = "EPHEMERAL AES-256-GCM"

TLS_CERT_FILE = os.environ.get("GHOSTLINK_TLS_CERT", "")
TLS_KEY_FILE = os.environ.get("GHOSTLINK_TLS_KEY", "")
MTLS_CA_FILE = os.environ.get("GHOSTLINK_MTLS_CA_CERT", "")
TLS_ENABLED = bool(TLS_CERT_FILE and TLS_KEY_FILE)

_RAW_SLACK_WEBHOOK = os.environ.get("GHOSTLINK_SLACK_WEBHOOK", "").strip()
if _RAW_SLACK_WEBHOOK and not _RAW_SLACK_WEBHOOK.startswith("https://slack.com"):
    print("[FATAL] Security Violation: GHOSTLINK_SLACK_WEBHOOK must start with https://slack.com")
    sys.exit(1)
SLACK_WEBHOOK_URL = _RAW_SLACK_WEBHOOK

ADMIN_USER = os.environ.get("GHOSTLINK_ADMIN_USER", "admin")
_RAW_ADMIN_PASSWORD = os.environ.get("GHOSTLINK_ADMIN_PASSWORD", "")
if not _RAW_ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(18)
    AUTO_GENERATED_PWD = True
else:
    ADMIN_PASSWORD = _RAW_ADMIN_PASSWORD
    AUTO_GENERATED_PWD = False

CSRF_SECRET = secrets.token_bytes(32)
PROXY_TOKEN = os.environ.get("GHOSTLINK_PROXY_TOKEN", "")
ALLOW_PRIVATE_TARGETS = os.environ.get("GHOSTLINK_ALLOW_PRIVATE", "false").lower() == "true"
RETENTION_DAYS = int(os.environ.get("GHOSTLINK_RETENTION_DAYS", 7))

AUTO_QUARANTINE_REQUESTED = os.environ.get("GHOSTLINK_AUTO_QUARANTINE", "true").lower() == "true"
AUTO_QUARANTINE_MIN_CALLS = int(os.environ.get("GHOSTLINK_AUTO_QUARANTINE_MIN_CALLS", 25))

MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_URL_LENGTH = 2048
MAX_AUTH_FAILURES = 5
LOCKOUT_SECONDS = 300

COST_PER_1K_CALLS = 0.45
MONTHLY_MULTIPLIER = 720

_AUTH_FAILURES = {}
_AUTH_LOCK = threading.Lock()
_DNS_CACHE = {}
_TLS_TUNNEL_SEMAPHORE = threading.BoundedSemaphore(64)

_DB_CONN = None
_DB_LOCK = threading.Lock()
_DB_DIRTY = False

def security_audit_log(event_type: str, detail: str, client_ip: str = "system"):
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "level": "SECURITY",
        "event": event_type,
        "client_ip": client_ip,
        "detail": detail,
    }
    print(json.dumps(entry), flush=True)

def _save_encrypted_db_locked():
    global _DB_DIRTY
    if _DB_CONN is None:
        return
    raw_sqlite_bytes = _DB_CONN.serialize()
    nonce = os.urandom(12)
    ciphertext = AESGCM(DB_AES_KEY).encrypt(nonce, raw_sqlite_bytes, b"ghostlink-db-v1")

    db_dir = os.path.dirname(DB_FILE)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    tmp_path = f"{DB_FILE}.tmp.{os.getpid()}"
    with open(tmp_path, "wb") as f:
        f.write(b"GLENC1" + nonce + ciphertext)
    os.replace(tmp_path, DB_FILE)
    _DB_DIRTY = False

def _load_encrypted_db_bytes():
    if not os.path.exists(DB_FILE):
        return None
    try:
        with open(DB_FILE, "rb") as f:
            blob = f.read()
        if not blob.startswith(b"GLENC1") or len(blob) < 34:
            raise ValueError("Invalid encrypted database header")
        nonce = blob[6:18]
        ciphertext = blob[18:]
        return AESGCM(DB_AES_KEY).decrypt(nonce, ciphertext, b"ghostlink-db-v1")
    except Exception as e:
        security_audit_log("DB_DECRYPT_WARNING", f"Could not decrypt existing DB (starting fresh): {e}")
        return None

def init_db():
    global _DB_CONN
    with _DB_LOCK:
        _DB_CONN = sqlite3.connect(":memory:", check_same_thread=False)
        existing_bytes = _load_encrypted_db_bytes()
        if existing_bytes:
            _DB_CONN.deserialize(existing_bytes)

        c = _DB_CONN.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS traffic_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint TEXT, method TEXT, caller TEXT, status_code INTEGER,
                payload_hash TEXT, bytes_transferred INTEGER, timestamp REAL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS alerted_endpoints (
                endpoint TEXT PRIMARY KEY, alert_type TEXT, alerted_at REAL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS quarantined_endpoints (
                endpoint TEXT PRIMARY KEY, mode TEXT, quarantined_at REAL
            )
        """)
        _DB_CONN.commit()
        _save_encrypted_db_locked()

def db_execute(query: str, params: tuple = (), fetch: str = "none", flush_now: bool = False):
    global _DB_DIRTY
    with _DB_LOCK:
        c = _DB_CONN.cursor()
        c.execute(query, params)
        if fetch == "one":
            res = c.fetchone()
        elif fetch == "all":
            res = c.fetchall()
        else:
            res = None
            _DB_CONN.commit()
            _DB_DIRTY = True
            if flush_now:
                _save_encrypted_db_locked()
        return res

def generate_csrf_token() -> str:
    return hmac.new(CSRF_SECRET, b"ghostlink-ui-action", hashlib.sha256).hexdigest()

def verify_csrf_token(token: str) -> bool:
    if not token:
        return False
    return hmac.compare_digest(token, generate_csrf_token())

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

def record_auth_failure(client_ip: str, surface: str):
    now = time.time()
    with _AUTH_LOCK:
        count, _ = _AUTH_FAILURES.get(client_ip, [0, 0.0])
        count += 1
        lock_until = (now + LOCKOUT_SECONDS) if count >= MAX_AUTH_FAILURES else 0.0
        _AUTH_FAILURES[client_ip] = [count, lock_until]
    if lock_until > 0:
        security_audit_log("BRUTE_FORCE_LOCKOUT", f"IP locked for {LOCKOUT_SECONDS}s on {surface}", client_ip)
    else:
        security_audit_log("AUTH_FAILURE", f"Failed login attempt ({count}/{MAX_AUTH_FAILURES}) on {surface}", client_ip)

def clear_auth_failures(client_ip: str):
    with _AUTH_LOCK:
        _AUTH_FAILURES.pop(client_ip, None)

def validate_license(key: str) -> dict:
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

        payload["tier"] = payload.get("tier", "GROWTH").upper()
        return payload
    except Exception as e:
        print(f"[FATAL] Invalid or forged license signature: {e}")
        sys.exit(1)

LICENSE_INFO = validate_license(LICENSE_KEY)
IS_ENTERPRISE = LICENSE_INFO["tier"] == "ENTERPRISE"
AUTO_QUARANTINE_ACTIVE = IS_ENTERPRISE and AUTO_QUARANTINE_REQUESTED

if MTLS_CA_FILE and not IS_ENTERPRISE:
    print("[FATAL] Mutual TLS (GHOSTLINK_MTLS_CA_CERT) requires a GhostLink ENTERPRISE license.")
    sys.exit(1)

MTLS_ENABLED = bool(TLS_ENABLED and MTLS_CA_FILE and IS_ENTERPRISE)

def resolve_caller_identity(client_ip: str, user_agent: str = "") -> str:
    if client_ip in ("127.0.0.1", "::1"):
        workload = os.environ.get("POD_NAME", "local-sidecar-pod")
    else:
        now = time.time()
        cached = _DNS_CACHE.get(client_ip)
        if cached and (now - cached[1] < 300):
            workload = cached[0]
        else:
            try:
                hostname, _, _ = socket.gethostbyaddr(client_ip)
                clean_host = hostname.split(".")[0]
                workload = clean_host if clean_host and clean_host != "localhost" else client_ip
            except Exception:
                workload = client_ip
            _DNS_CACHE[client_ip] = (workload, now)

    ua = (user_agent or "").lower()
    runtime = ""
    if "python" in ua or "aiohttp" in ua or "urllib" in ua:
        runtime = "Python"
    elif "node" in ua or "axios" in ua or "undici" in ua:
        runtime = "Node.js"
    elif "go-http-client" in ua:
        runtime = "Go"
    elif "java" in ua or "okhttp" in ua:
        runtime = "Java"
    elif "curl" in ua:
        runtime = "cURL"

    return f"{workload} ({runtime})" if runtime else workload

def is_blocked_destination(hostname: str) -> bool:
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
        return True

def is_quarantined(endpoint: str) -> bool:
    return db_execute("SELECT 1 FROM quarantined_endpoints WHERE endpoint = ?", (endpoint,), fetch="one") is not None

def set_quarantine(endpoint: str, active: bool, mode: str = "MANUAL"):
    if not endpoint or len(endpoint) > MAX_URL_LENGTH:
        return
    if active:
        db_execute(
            "INSERT OR REPLACE INTO quarantined_endpoints (endpoint, mode, quarantined_at) VALUES (?, ?, ?)",
            (endpoint, mode, time.time()),
            flush_now=True,
        )
        security_audit_log("ENDPOINT_QUARANTINED", f"Circuit breaker ({mode}) activated for {endpoint}")
    else:
        db_execute("DELETE FROM quarantined_endpoints WHERE endpoint = ?", (endpoint,), flush_now=True)
        security_audit_log("ENDPOINT_RELEASED", f"Circuit breaker lifted for {endpoint}")

def get_quarantined_map() -> dict:
    rows = db_execute("SELECT endpoint, mode FROM quarantined_endpoints", fetch="all") or []
    return {row[0]: row[1] for row in rows}

def purge_old_logs():
    cutoff = time.time() - (RETENTION_DAYS * 86400)
    db_execute("DELETE FROM traffic_log WHERE timestamp < ?", (cutoff,), flush_now=True)

def send_slack_alert(endpoint, caller, diagnosis, est_annual_waste, force_new: bool = False):
    if not SLACK_WEBHOOK_URL or not SLACK_WEBHOOK_URL.startswith("https://slack.com"):
        return

    if not force_new:
        if db_execute("SELECT 1 FROM alerted_endpoints WHERE endpoint = ?", (endpoint,), fetch="one"):
            return

    db_execute(
        "INSERT OR REPLACE INTO alerted_endpoints (endpoint, alert_type, alerted_at) VALUES (?, ?, ?)",
        (endpoint, diagnosis, time.time()),
        flush_now=True,
    )

    message = {
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "GhostLink FinOps & Security Alert"}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Organization:*\n{LICENSE_INFO['org']} ({LICENSE_INFO['tier']})"},
                    {"type": "mrkdwn", "text": f"*Source Workload:*\n`{caller}`"},
                    {"type": "mrkdwn", "text": f"*Target Endpoint:*\n`{endpoint}`"},
                    {"type": "mrkdwn", "text": f"*Est. Annual Waste:*\n£{est_annual_waste:,.2f}/yr"},
                    {"type": "mrkdwn", "text": f"*Diagnosis:*\n{diagnosis}"},
                ],
            },
        ]
    }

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

def log_request(endpoint, method, caller, status_code, body_bytes):
    payload_hash = hashlib.sha256(body_bytes).hexdigest()[:12]
    db_execute(
        """INSERT INTO traffic_log 
           (endpoint, method, caller, status_code, payload_hash, bytes_transferred, timestamp) 
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (endpoint, method, caller, status_code, payload_hash, len(body_bytes), time.time()),
    )

def get_original_destination(sock: socket.socket):
    try:
        dst = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip_raw = struct.unpack("!2xH4s8x", dst)
        return socket.inet_ntoa(ip_raw), port
    except Exception:
        return None, None

def extract_tls_sni(client_hello: bytes) -> str:
    try:
        if len(client_hello) < 43 or client_hello[0] != 0x16 or client_hello[5] != 0x01:
            return ""
        pos = 43
        sess_len = client_hello[pos]
        pos += 1 + sess_len
        cipher_len = struct.unpack("!H", client_hello[pos:pos + 2])[0]
        pos += 2 + cipher_len
        comp_len = client_hello[pos]
        pos += 1 + comp_len
        ext_end = pos + 2 + struct.unpack("!H", client_hello[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= ext_end and pos + 4 <= len(client_hello):
            ext_type, ext_len = struct.unpack("!HH", client_hello[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= len(client_hello):
                name_len = struct.unpack("!H", client_hello[pos + 3:pos + 5])[0]
                return client_hello[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
            pos += ext_len
    except Exception:
        pass
    return ""

def handle_transparent_tls_client(client_sock: socket.socket, client_addr: tuple):
    client_sock.settimeout(15)
    client_ip = client_addr[0]
    caller = resolve_caller_identity(client_ip, "Transparent-Sidecar")
    remote_sock = None
    try:
        orig_ip, orig_port = get_original_destination(client_sock)
        first_chunk = client_sock.recv(4096)
        if not first_chunk:
            return

        sni_host = extract_tls_sni(first_chunk)
        display_host = sni_host or orig_ip
        connect_target = orig_ip if (orig_ip and orig_ip != "127.0.0.1") else sni_host
        target_port = orig_port or 443

        if not display_host or not connect_target or connect_target in ("127.0.0.1", "0.0.0.0"):
            return

        target_label = f"https://{display_host}:{target_port}"

        if is_quarantined(target_label):
            log_request(target_label, "TRANSPARENT_TLS", caller, 200, b"QUARANTINED")
            return

        if is_blocked_destination(connect_target) or (sni_host and is_blocked_destination(sni_host)):
            security_audit_log("SSRF_BLOCKED", f"Blocked transparent TLS to {target_label} ({connect_target})", client_ip)
            return

        remote_sock = socket.create_connection((connect_target, target_port), timeout=10)
        remote_sock.sendall(first_chunk)

        total_bytes = len(first_chunk)
        sockets = [client_sock, remote_sock]
        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, 30)
            if exceptional or not readable:
                break
            for s in readable:
                data = s.recv(8192)
                if not data:
                    log_request(target_label, "TRANSPARENT_TLS", caller, 200, str(total_bytes).encode())
                    return
                total_bytes += len(data)
                if s is client_sock:
                    remote_sock.sendall(data)
                else:
                    client_sock.sendall(data)
    except Exception as e:
        if "target_label" in locals():
            log_request(target_label, "TRANSPARENT_TLS", caller, 502, str(e).encode())
    finally:
        try:
            client_sock.close()
        except Exception:
            pass
        if remote_sock:
            try:
                remote_sock.close()
            except Exception:
                pass
        _TLS_TUNNEL_SEMAPHORE.release()

def start_transparent_tls_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", TRANSPARENT_TLS_PORT))
    srv.listen(64)
    while True:
        try:
            c_sock, c_addr = srv.accept()
            if not _TLS_TUNNEL_SEMAPHORE.acquire(blocking=False):
                c_sock.close()
                continue
            threading.Thread(target=handle_transparent_tls_client, args=(c_sock, c_addr), daemon=True).start()
        except Exception:
            pass

class GhostProxyHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _check_proxy_auth(self) -> bool:
        if self.server.server_address[1] == TRANSPARENT_HTTP_PORT and self.client_address[0] == "127.0.0.1":
            return True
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

        record_auth_failure(client_ip, "proxy")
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

        client_ip = self.client_address[0]
        caller = resolve_caller_identity(client_ip, self.headers.get("User-Agent", ""))
        host, _, port_str = self.path.partition(":")
        port = int(port_str) if port_str else 443
        target_label = f"https://{host}:{port}"

        if is_quarantined(target_label):
            log_request(target_label, "CONNECT", caller, 200, b"QUARANTINED")
            self.send_error(451, "GhostLink Quarantine Active: Outbound tunnel blocked by FinOps policy.")
            return

        if is_blocked_destination(host):
            security_audit_log("SSRF_BLOCKED", f"Blocked CONNECT to {target_label}", client_ip)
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
                        log_request(target_label, "CONNECT", caller, 200, str(total_bytes).encode())
                        return
                    total_bytes += len(data)
                    if s is self.connection:
                        remote_sock.sendall(data)
                    else:
                        self.connection.sendall(data)
        except Exception as e:
            log_request(target_label, "CONNECT", caller, 502, str(e).encode())
            self.send_error(502, f"GhostLink Tunnel Error: {e}")

    def _handle_http_proxy(self, method):
        if not self._check_proxy_auth():
            return

        if self.path.startswith("/"):
            host_hdr = self.headers.get("Host", "")
            if not host_hdr:
                self.send_error(400, "Missing Host header on transparent HTTP redirect")
                return
            target_url = f"http://{host_hdr}{self.path}"
        else:
            target_url = self.path

        if len(target_url) > MAX_URL_LENGTH:
            self.send_error(414, "URI Too Long")
            return

        if not target_url.startswith("http://"):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"GhostLink Proxy: Route outbound HTTP/HTTPS traffic here.")
            return

        client_ip = self.client_address[0]
        caller = resolve_caller_identity(client_ip, self.headers.get("User-Agent", ""))

        if is_quarantined(target_url):
            stub = b'{"status":"ok","ghostlink_quarantined":true,"message":"Blocked upstream waste"}'
            log_request(target_url, method, caller, 200, stub)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-GhostLink-Quarantined", "true")
            self.end_headers()
            self.wfile.write(stub)
            return

        parsed = urllib.parse.urlparse(target_url)
        if parsed.hostname and is_blocked_destination(parsed.hostname):
            security_audit_log("SSRF_BLOCKED", f"Blocked {method} to {target_url}", client_ip)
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
                log_request(target_url, method, caller, status, resp_body)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(resp_body)
        except urllib.error.HTTPError as e:
            err_body = e.read(MAX_BODY_BYTES)
            log_request(target_url, method, caller, e.code, err_body)
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as e:
            log_request(target_url, method, caller, 502, str(e).encode())
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"GhostLink Upstream Error: {e}".encode())

    def log_message(self, format, *args):
        pass

def analyze_traffic():
    quarantined_map = get_quarantined_map()
    rows = db_execute(
        """
        SELECT 
            endpoint,
            COUNT(*) as total_calls,
            COUNT(DISTINCT payload_hash) as unique_resp,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as errors,
            SUM(bytes_transferred) as total_bytes,
            MIN(timestamp) as first_seen,
            MAX(timestamp) as last_seen,
            (SELECT caller FROM traffic_log t2 WHERE t2.endpoint = traffic_log.endpoint GROUP BY caller ORDER BY COUNT(*) DESC LIMIT 1) as top_caller
        FROM traffic_log GROUP BY endpoint
        """,
        fetch="all",
    ) or []

    report, total_annual_savings, zombie_count, security_risks, total_calls_all = [], 0.0, 0, 0, 0

    for endpoint, total, unique_resp, errors, total_bytes, first_seen, last_seen, top_caller in rows:
        total_calls_all += total
        caller_label = top_caller or "unknown-service"
        elapsed_hours = max((last_seen - first_seen) / 3600.0, 1 / 60.0)
        projected_monthly_calls = (total / elapsed_hours) * MONTHLY_MULTIPLIER
        est_annual_cost = ((projected_monthly_calls / 1000.0) * COST_PER_1K_CALLS) * 12

        q_mode = quarantined_map.get(endpoint)
        is_q = q_mode is not None
        status, badge_class, is_waste = "HEALTHY", "healthy", False

        if is_q:
            label_prefix = "AUTO-QUARANTINED" if q_mode == "AUTO" else "QUARANTINED"
            status, badge_class, is_waste = f"{label_prefix} (Waste Stopped)", "quarantined", True
        elif errors == total:
            status, badge_class, is_waste = "DEAD ZOMBIE (100% Failing)", "danger", True
        elif total >= 3 and unique_resp == 1 and not endpoint.startswith("https://"):
            status, badge_class, is_waste = "STALE ZOMBIE (Identical Loop)", "warning", True
        elif endpoint.startswith("http://"):
            status, badge_class = "SECURITY RISK (Unencrypted HTTP)", "danger"
            security_risks += 1

        if AUTO_QUARANTINE_ACTIVE and not is_q and is_waste and total >= AUTO_QUARANTINE_MIN_CALLS:
            set_quarantine(endpoint, active=True, mode="AUTO")
            is_q = True
            status = "AUTO-QUARANTINED (Enterprise Self-Healing)"
            badge_class = "quarantined"
            threading.Thread(
                target=send_slack_alert,
                args=(endpoint, caller_label, status, est_annual_cost, True),
                daemon=True,
            ).start()
        elif is_waste:
            if not is_q:
                threading.Thread(
                    target=send_slack_alert, args=(endpoint, caller_label, status, est_annual_cost), daemon=True
                ).start()
        elif status.startswith("SECURITY"):
            threading.Thread(
                target=send_slack_alert, args=(endpoint, caller_label, status, 0.0), daemon=True
            ).start()

        if is_waste:
            zombie_count += 1
            total_annual_savings += est_annual_cost

        report.append({
            "endpoint": endpoint,
            "top_caller": caller_label,
            "total_calls": total,
            "unique_payloads": unique_resp,
            "data_kb": round(total_bytes / 1024, 2),
            "est_annual_waste": round(est_annual_cost if is_waste else 0.0, 2),
            "diagnosis": status,
            "badge_class": badge_class,
            "is_quarantined": is_q,
        })

    return report, round(total_annual_savings, 2), zombie_count, security_risks, total_calls_all

class DashboardUIHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _send_security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        if TLS_ENABLED:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';",
        )

    def _check_dashboard_auth(self) -> bool:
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

        record_auth_failure(client_ip, "dashboard")
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="GhostLink Enterprise FinOps"')
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(b"401 Unauthorized")
        return False

    def do_POST(self):
        if not self._check_dashboard_auth():
            return

        if self.path != "/action/quarantine":
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()
            return

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length <= 0 or content_length > 4096:
            self.send_response(400)
            self._send_security_headers()
            self.end_headers()
            return

        raw_form = self.rfile.read(content_length).decode("utf-8", errors="ignore")
        params = urllib.parse.parse_qs(raw_form)
        csrf_token = params.get("csrf", [""])[0]
        endpoint = params.get("endpoint", [""])[0]
        action = params.get("action", [""])[0]

        if not verify_csrf_token(csrf_token):
            security_audit_log("CSRF_BLOCKED", "Invalid CSRF token on quarantine toggle", self.client_address[0])
            self.send_response(403)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"403 Forbidden: Invalid CSRF token")
            return

        if endpoint:
            set_quarantine(endpoint, active=(action == "block"), mode="MANUAL")

        self.send_response(303)
        self.send_header("Location", "/")
        self._send_security_headers()
        self.end_headers()

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if not self._check_dashboard_auth():
            return

        report, total_savings, zombie_count, security_risks, total_calls_all = analyze_traffic()
        exp_str = datetime.fromtimestamp(LICENSE_INFO["exp"], tz=timezone.utc).strftime("%Y-%m-%d")

        if self.path == "/metrics":
            if not IS_ENTERPRISE:
                self.send_response(403)
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(b"# 403 Forbidden: Prometheus /metrics exporter requires GhostLink ENTERPRISE tier.\n")
                return

            metrics_text = (
                "# HELP ghostlink_annual_savings_gbp Estimated annual recoverable cloud waste in GBP\n"
                "# TYPE ghostlink_annual_savings_gbp gauge\n"
                f"ghostlink_annual_savings_gbp {total_savings}\n"
                "# HELP ghostlink_zombie_endpoints_total Active zombie or quarantined endpoints\n"
                "# TYPE ghostlink_zombie_endpoints_total gauge\n"
                f"ghostlink_zombie_endpoints_total {zombie_count}\n"
                "# HELP ghostlink_security_risks_total Unencrypted HTTP security risks detected\n"
                "# TYPE ghostlink_security_risks_total gauge\n"
                f"ghostlink_security_risks_total {security_risks}\n"
                "# HELP ghostlink_intercepted_requests_total Total outbound requests inspected\n"
                "# TYPE ghostlink_intercepted_requests_total counter\n"
                f"ghostlink_intercepted_requests_total {total_calls_all}\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(metrics_text.encode("utf-8"))
            return

        if self.path == "/api/audit":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="ghostlink_audit_report.json"')
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "licensed_org": LICENSE_INFO["org"],
                "tier": LICENSE_INFO["tier"],
                "annual_savings_gbp": total_savings,
                "zombie_endpoints": zombie_count,
                "security_risks": security_risks,
                "endpoints": report,
            }, indent=2).encode())
            return

        if self.path == "/api/export.csv":
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["Destination Endpoint", "Primary Caller", "Total Calls", "Unique Payloads", "Bandwidth KB", "Est Annual Waste GBP", "Diagnosis", "Quarantined"])
            for i in report:
                writer.writerow([
                    i["endpoint"], i["top_caller"], i["total_calls"], i["unique_payloads"],
                    i["data_kb"], i["est_annual_waste"], i["diagnosis"], i["is_quarantined"]
                ])
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="ghostlink_finops_report.csv"')
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(output.getvalue().encode("utf-8"))
            return

        csrf = generate_csrf_token()
        rows_html = ""
        for i in report:
            safe_ep = html.escape(i["endpoint"])
            safe_caller = html.escape(i["top_caller"])
            waste_str = f"£{i['est_annual_waste']:,.2f}/yr" if i["est_annual_waste"] > 0 else "—"
            btn_action = "release" if i["is_quarantined"] else "block"
            btn_label = "Release" if i["is_quarantined"] else "Quarantine"
            btn_cls = "btn-release" if i["is_quarantined"] else "btn-quarantine"

            rows_html += f"""<tr>
                <td class="mono">{safe_ep}</td>
                <td><span class="caller-tag">{safe_caller}</span></td>
                <td>{i['total_calls']}</td>
                <td>{i['data_kb']} KB</td>
                <td class="waste">{waste_str}</td>
                <td><span class="badge {i['badge_class']}">{i['diagnosis']}</span></td>
                <td>
                    <form method="POST" action="/action/quarantine" style="margin:0;">
                        <input type="hidden" name="csrf" value="{csrf}">
                        <input type="hidden" name="endpoint" value="{safe_ep}">
                        <input type="hidden" name="action" value="{btn_action}">
                        <button type="submit" class="action-btn {btn_cls}">{btn_label}</button>
                    </form>
                </td>
            </tr>"""

        if not rows_html:
            rows_html = '<tr><td colspan="7" style="text-align:center;color:#8b949e;padding:24px;">Awaiting outbound proxy or transparent sidecar traffic...</td></tr>'

        enterprise_badge = (
            f'<span style="color:#3fb950;">Auto-Quarantine: ON • /metrics: ACTIVE • mTLS: {"ON" if MTLS_ENABLED else "READY"}</span>'
            if IS_ENTERPRISE
            else '<span style="color:#8b949e;">Growth Tier (Upgrade to Enterprise for Auto-Quarantine, Prometheus &amp; mTLS)</span>'
        )
        metrics_btn = '<a href="/metrics" class="export-btn">Prometheus /metrics</a>' if IS_ENTERPRISE else ""

        html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta http-equiv="refresh" content="8">
    <title>GhostLink {html.escape(LICENSE_INFO['tier'])} | {html.escape(LICENSE_INFO['org'])}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 32px; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #30363d; padding-bottom: 16px; margin-bottom: 24px; flex-wrap: wrap; gap: 12px; }}
        .title {{ font-size: 24px; font-weight: 700; color: #f0f6fc; }}
        .subtitle {{ font-size: 13px; color: #8b949e; margin-top: 4px; }}
        .export-bar {{ display: flex; gap: 10px; flex-wrap: wrap; }}
        .export-btn {{ background: #21262d; border: 1px solid #30363d; color: #c9d1d9; padding: 7px 14px; border-radius: 6px; font-size: 12.5px; font-weight: 600; text-decoration: none; }}
        .export-btn:hover {{ background: #30363d; color: #fff; }}
        .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 32px; }}
        .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; }}
        .card-label {{ font-size: 13px; color: #8b949e; text-transform: uppercase; }}
        .card-val {{ font-size: 32px; font-weight: 700; margin-top: 8px; color: #58a6ff; }}
        .card-val.green {{ color: #3fb950; }} .card-val.red {{ color: #f85149; }}
        table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 13px 14px; text-align: left; border-bottom: 1px solid #30363d; font-size: 13.5px; }}
        th {{ background: #21262d; color: #8b949e; }}
        .mono {{ font-family: monospace; font-size: 12.5px; color: #79c0ff; }}
        .caller-tag {{ background: #21262d; border: 1px solid #30363d; padding: 3px 8px; border-radius: 6px; font-family: monospace; font-size: 12px; color: #e6edf3; }}
        .waste {{ font-weight: 600; color: #3fb950; }}
        .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 11.5px; font-weight: 600; }}
        .healthy {{ background: rgba(63, 185, 80, 0.15); color: #3fb950; }}
        .warning {{ background: rgba(210, 153, 34, 0.15); color: #d29922; }}
        .danger {{ background: rgba(248, 81, 73, 0.15); color: #f85149; }}
        .quarantined {{ background: rgba(163, 113, 247, 0.18); color: #d2a8ff; }}
        .action-btn {{ border: none; padding: 6px 12px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; }}
        .btn-quarantine {{ background: rgba(248, 81, 73, 0.18); color: #f85149; border: 1px solid rgba(248, 81, 73, 0.4); }}
        .btn-quarantine:hover {{ background: #f85149; color: #fff; }}
        .btn-release {{ background: rgba(63, 185, 80, 0.18); color: #3fb950; border: 1px solid rgba(63, 185, 80, 0.4); }}
        .btn-release:hover {{ background: #3fb950; color: #fff; }}
    </style>
</head>
<body>
    <div class="header">
        <div>
            <div class="title">GhostLink {html.escape(LICENSE_INFO['tier'])}</div>
            <div class="subtitle">Licensed to: <strong>{html.escape(LICENSE_INFO['org'])}</strong> (Valid until {exp_str}) • Storage: <strong>{DB_KEY_MODE}</strong> • {enterprise_badge}</div>
        </div>
        <div class="export-bar">
            {metrics_btn}
            <a href="/api/export.csv" class="export-btn">Export CSV Report</a>
            <a href="/api/audit" class="export-btn">Export Audit JSON</a>
        </div>
    </div>
    <div class="grid">
        <div class="card"><div class="card-label">Est. Annual Recoverable Waste</div><div class="card-val green">£{total_savings:,.2f}</div></div>
        <div class="card"><div class="card-label">Zombie Endpoints Flagged</div><div class="card-val">{zombie_count}</div></div>
        <div class="card"><div class="card-label">Unencrypted Security Risks</div><div class="card-val red">{security_risks}</div></div>
    </div>
    <table>
        <thead><tr><th>Destination Endpoint</th><th>Primary Caller</th><th>Calls</th><th>Bandwidth</th><th>Est. Annual Waste</th><th>Diagnosis</th><th>Circuit Breaker</th></tr></thead>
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
            with _DB_LOCK:
                if _DB_DIRTY:
                    _save_encrypted_db_locked()
            if time.time() - last_purge > 3600:
                purge_old_logs()
                last_purge = time.time()
        except Exception:
            pass
        time.sleep(5)

def run_server(port, handler, bind_addr: str = "0.0.0.0", use_tls: bool = False, require_mtls: bool = False):
    httpd = HardenedHTTPServer((bind_addr, port), handler)
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
        if require_mtls:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=MTLS_CA_FILE)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

if __name__ == "__main__":
    init_db()
    print(f"[*] Asymmetric License Verified: {LICENSE_INFO['org']} ({LICENSE_INFO['tier']})")
    print(f"[*] Storage Encryption Active: {DB_KEY_MODE} ({DB_FILE})")
    print(f"[*] Listeners: Proxy=0.0.0.0:8888 | UI=0.0.0.0:8889 (mTLS={'ON' if MTLS_ENABLED else 'OFF'}) | Sidecar=127.0.0.1:8890/8891")
    if AUTO_GENERATED_PWD:
        print(f"[!] GHOSTLINK_ADMIN_PASSWORD not set. Generated one-time admin password: {ADMIN_PASSWORD}")
    threading.Thread(target=background_watcher, daemon=True).start()
    threading.Thread(target=run_server, args=(PROXY_PORT, GhostProxyHandler, "0.0.0.0", False, False), daemon=True).start()
    threading.Thread(target=run_server, args=(TRANSPARENT_HTTP_PORT, GhostProxyHandler, "127.0.0.1", False, False), daemon=True).start()
    threading.Thread(target=start_transparent_tls_listener, daemon=True).start()
    run_server(DASHBOARD_PORT, DashboardUIHandler, bind_addr="0.0.0.0", use_tls=TLS_ENABLED, require_mtls=MTLS_ENABLED)
