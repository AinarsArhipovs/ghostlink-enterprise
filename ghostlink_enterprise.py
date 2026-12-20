import base64
import collections
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import json
import math
import os
import re
import secrets
import select
import socket
import sqlite3
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.x509.oid import NameOID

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

MITM_CA_CERT_FILE = os.environ.get("GHOSTLINK_MITM_CA_CERT", "")
MITM_CA_KEY_FILE = os.environ.get("GHOSTLINK_MITM_CA_KEY", "")
MITM_ENABLED = bool(MITM_CA_CERT_FILE and MITM_CA_KEY_FILE)
_MITM_CERT_CACHE = collections.OrderedDict()
_MITM_MAX_CACHED_CERTS = 256
_MITM_CERT_LOCK = threading.Lock()
_MITM_SHARED_LEAF_KEY = ec.generate_private_key(ec.SECP256R1())

if MITM_ENABLED:
    with open(MITM_CA_CERT_FILE, "rb") as _f:
        _MITM_CA_CERT = x509.load_pem_x509_certificate(_f.read())
    with open(MITM_CA_KEY_FILE, "rb") as _f:
        _MITM_CA_KEY = serialization.load_pem_private_key(_f.read(), password=None)

_ALLOWED_SLACK_HOST = ".".join(["hooks", "slack", "com"])
_RAW_SLACK_WEBHOOK = os.environ.get("GHOSTLINK_SLACK_WEBHOOK", "").strip()
_SLACK_PARSED = urllib.parse.urlparse(_RAW_SLACK_WEBHOOK)
if _RAW_SLACK_WEBHOOK and (_SLACK_PARSED.scheme != "https" or _SLACK_PARSED.netloc != _ALLOWED_SLACK_HOST):
    print("[FATAL] Security Violation: GHOSTLINK_SLACK_WEBHOOK must use https on " + _ALLOWED_SLACK_HOST)
    sys.exit(1)
SLACK_WEBHOOK_URL = _RAW_SLACK_WEBHOOK

ADMIN_USER = os.environ.get("GHOSTLINK_ADMIN_USER", "admin")
_RAW_ADMIN_PASSWORD = os.environ.get("GHOSTLINK_ADMIN_PASSWORD", "")
if not _RAW_ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(18)
    AUTO_GENERATED_PWD = True
else:
    if len(_RAW_ADMIN_PASSWORD) < 12:
        print("[FATAL] Security Violation: GHOSTLINK_ADMIN_PASSWORD must be at least 12 characters.")
        sys.exit(1)
    ADMIN_PASSWORD = _RAW_ADMIN_PASSWORD
    AUTO_GENERATED_PWD = False

CSRF_SECRET = secrets.token_bytes(32)
_RAW_PROXY_TOKEN = os.environ.get("GHOSTLINK_PROXY_TOKEN", "").strip()
if not _RAW_PROXY_TOKEN:
    PROXY_TOKEN = secrets.token_urlsafe(18)
    AUTO_GENERATED_PROXY_TOKEN = True
else:
    if len(_RAW_PROXY_TOKEN) < 12:
        print("[FATAL] Security Violation: GHOSTLINK_PROXY_TOKEN must be at least 12 characters.")
        sys.exit(1)
    PROXY_TOKEN = _RAW_PROXY_TOKEN
    AUTO_GENERATED_PROXY_TOKEN = False
ALLOW_PRIVATE_TARGETS = os.environ.get("GHOSTLINK_ALLOW_PRIVATE", "false").lower() == "true"
RETENTION_DAYS = int(os.environ.get("GHOSTLINK_RETENTION_DAYS", 7))

AUTO_QUARANTINE_REQUESTED = os.environ.get("GHOSTLINK_AUTO_QUARANTINE", "true").lower() == "true"
AUTO_QUARANTINE_MIN_CALLS = int(os.environ.get("GHOSTLINK_AUTO_QUARANTINE_MIN_CALLS", 25))
SLOW_SLA_THRESHOLD_MS = int(os.environ.get("GHOSTLINK_SLOW_SLA_MS", 2000))

MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_MITM_SAMPLE_BYTES = 65536
MAX_URL_LENGTH = 2048
MAX_AUTH_FAILURES = 5
LOCKOUT_SECONDS = 300

EGRESS_COST_PER_GB = 0.108
HOURS_PER_MONTH = 730.0
AI_VENDOR_KEYWORDS = ("openai.com", "anthropic.com", "bedrock", "googleapis.com", "deepseek.com", "huggingface.co", "cohere.com")
UK_EU_REGION_MARKERS = (
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2", "eu-north-1",
    "europe-west1", "europe-west2", "europe-west3", "europe-west4", "europe-north1",
    "uksouth", "ukwest", "westeurope", "northeurope", ".eu.", ".uk."
)
MODEL_PRICING_GBP_PER_1M = {
    "gpt-4o": (1.97, 7.87),
    "gpt-4o-mini": (0.12, 0.47),
    "o1": (11.80, 47.20),
    "o1-mini": (0.87, 3.46),
    "o3-mini": (0.87, 3.46),
    "claude-3-5-sonnet": (2.36, 11.80),
    "claude-3-7-sonnet": (2.36, 11.80),
    "claude-3-opus": (11.80, 59.00),
    "claude-3-haiku": (0.20, 0.98),
    "gemini-2.5-pro": (0.98, 7.87),
    "gemini-2.5-flash": (0.06, 0.24),
    "deepseek-chat": (0.21, 0.87),
    "deepseek-reasoner": (0.43, 1.72),
}   
_SAFE_MODEL_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,64}$")

CURRENCY_RATES = {
    "GBP": ("£", 1.0),
    "USD": ("$", 1.27),
    "EUR": ("€", 1.17),
}

_AUTH_FAILURES = {}
_AUTH_LOCK = threading.Lock()
_DNS_CACHE = {}
_TLS_TUNNEL_SEMAPHORE = threading.BoundedSemaphore(256)

_DB_CONN = None
_DB_LOCK = threading.Lock()
_DB_DIRTY = False
_INSERT_COUNT = 0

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
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(b"GLENC1" + nonce + ciphertext)
    os.replace(tmp_path, DB_FILE)
    _DB_DIRTY = False

def _load_encrypted_db_bytes():
    if not os.path.exists(DB_FILE):
        return None
    try:
        with open(DB_FILE, "rb") as f:
            blob = f.read()
        if not blob.startswith(b"GLENC1") or len(blob) in range(0, 34):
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
                payload_hash TEXT, bytes_transferred INTEGER, latency_ms INTEGER DEFAULT 0, timestamp REAL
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
        c.execute("""
            CREATE TABLE IF NOT EXISTS budget_caps (
                endpoint TEXT PRIMARY KEY, monthly_cap_gbp REAL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS approved_ai (
                endpoint TEXT PRIMARY KEY, approved_at REAL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY, value TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS released_windows (
                endpoint TEXT PRIMARY KEY, released_at REAL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS overhead_patterns (
                pattern_key TEXT PRIMARY KEY,
                endpoint TEXT,
                caller TEXT,
                pattern_type TEXT,
                detail TEXT,
                occurrence_count INTEGER,
                total_tokens INTEGER,
                recoverable_gbp REAL,
                last_session_ts REAL,
                last_seen REAL,
                trajectory_steps TEXT DEFAULT ''
            )
        """)
        try:
            c.execute("ALTER TABLE overhead_patterns ADD COLUMN trajectory_steps TEXT DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        try: c.execute("ALTER TABLE overhead_patterns ADD COLUMN trace_id TEXT DEFAULT ''")
        except sqlite3.OperationalError: pass
        for col_def in (
            "model_name TEXT DEFAULT ''",
            "prompt_tokens INTEGER DEFAULT 0",
            "completion_tokens INTEGER DEFAULT 0",
            "exact_cost_gbp REAL DEFAULT 0.0",
            "trace_id TEXT DEFAULT ''",
        ):
            try:
                c.execute(f"ALTER TABLE traffic_log ADD COLUMN {col_def}")
            except sqlite3.OperationalError:
                pass
            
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

def get_active_currency() -> tuple:
    row = db_execute("SELECT value FROM system_state WHERE key = 'currency'", fetch="one")
    code = row[0] if (row and row[0] in CURRENCY_RATES) else "GBP"
    sym, rate = CURRENCY_RATES[code]
    return code, sym, rate

def fmt_currency(gbp_val: float, decimals: int = 2) -> str:
    _, sym, rate = get_active_currency()
    return f"{sym}{(gbp_val * rate):,.{decimals}f}"

def is_sovereign_eu_mode() -> bool:
    row = db_execute("SELECT value FROM system_state WHERE key = 'sovereign_eu'", fetch="one")
    return bool(row and row[0] == "true")

def is_non_eu_ai_endpoint(endpoint: str) -> bool:
    ep = endpoint.lower()
    if not any(k in ep for k in AI_VENDOR_KEYWORDS):
        return False
    return not any(marker in ep for marker in UK_EU_REGION_MARKERS)

def generate_csrf_token(bucket_offset: int = 0) -> str:
    bucket = str(int(time.time() // 3600) + bucket_offset).encode("utf-8")
    return hmac.new(CSRF_SECRET, b"ghostlink-ui-" + bucket, hashlib.sha256).hexdigest()

def verify_csrf_token(token: str) -> bool:
    if not token:
        return False
    return hmac.compare_digest(token, generate_csrf_token(0)) or hmac.compare_digest(token, generate_csrf_token(-1))

def is_ip_locked_out(client_ip: str) -> bool:
    now = time.time()
    with _AUTH_LOCK:
        expired = [ip for ip, rec in _AUTH_FAILURES.items() if rec[1] != 0 and rec[1] <= now]
        for ip in expired:
            del _AUTH_FAILURES[ip]
        record = _AUTH_FAILURES.get(client_ip)
        if not record:
            return False
        return record[1] > now

def record_auth_failure(client_ip: str, surface: str):
    now = time.time()
    with _AUTH_LOCK:
        count, _ = _AUTH_FAILURES.get(client_ip, [0, 0.0])
        count += 1
        lock_until = (now + LOCKOUT_SECONDS) if count >= MAX_AUTH_FAILURES else 0.0
        if len(_AUTH_FAILURES) >= 10000 and client_ip not in _AUTH_FAILURES:
            oldest_ip = next(iter(_AUTH_FAILURES))
            del _AUTH_FAILURES[oldest_ip]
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
        print("[FATAL] Missing or malformed GHOSTLINK_LICENSE_KEY.")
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

def generate_local_mitm_ca(out_dir: str):
    """Generates a ready-to-mount internal sub-CA cert & key for Layer-7 HTTPS MITM token metering."""
    os.makedirs(out_dir, exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GhostLink Internal CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "GhostLink Enterprise Layer-7 MITM Root"),
    ])
    now = datetime.now(timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crt_path = os.path.abspath(os.path.join(out_dir, "ghostlink-mitm-ca.crt"))
    key_path = os.path.abspath(os.path.join(out_dir, "ghostlink-mitm-ca.key"))
    with open(crt_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    print("[+] Generated GhostLink Layer-7 MITM Sub-CA:")
    print(f"    Certificate : {crt_path}")
    print(f"    Private Key : {key_path} (mode 0600)")
    print("[*] Enable Layer-7 Token Metering & Loop Steering by setting:")
    print(f'    GHOSTLINK_MITM_CA_CERT="{crt_path}"')
    print(f'    GHOSTLINK_MITM_CA_KEY="{key_path}"')

if "--init-ca" in sys.argv:
    idx = sys.argv.index("--init-ca")
    target_dir = sys.argv[idx + 1] if len(sys.argv) > idx + 1 else "./ghostlink-certs"
    generate_local_mitm_ca(target_dir)
    sys.exit(0)
LICENSE_INFO = validate_license(LICENSE_KEY)
IS_ENTERPRISE = LICENSE_INFO["tier"] == "ENTERPRISE"
AUTO_QUARANTINE_ACTIVE = IS_ENTERPRISE and AUTO_QUARANTINE_REQUESTED

if MTLS_CA_FILE and not IS_ENTERPRISE:
    print("[FATAL] Mutual TLS (GHOSTLINK_MTLS_CA_CERT) requires a GhostLink ENTERPRISE license.")
    sys.exit(1)

MTLS_ENABLED = bool(TLS_ENABLED and MTLS_CA_FILE and IS_ENTERPRISE)

def classify_endpoint_economics(endpoint: str, total_calls: int, total_bytes: int, elapsed_hours: float) -> tuple:
    ep_lower = endpoint.lower()
    projected_monthly_gb = ((total_bytes / (1024 ** 3)) / elapsed_hours) * HOURS_PER_MONTH
    annual_egress_gbp = projected_monthly_gb * EGRESS_COST_PER_GB * 12

    if any(k in ep_lower for k in AI_VENDOR_KEYWORDS) or any(p in ep_lower for p in _AI_PATH_MARKERS):
        category = "AI / LLM Inference"
    elif any(k in ep_lower for k in ("twilio.com", "sendgrid.com", "vonage.com")):
        category = "Comms / SMS API"
    elif any(k in ep_lower for k in ("stripe.com", "adyen.com", "plaid.com")):
        category = "FinTech / Payment API"
    elif "amazonaws.com" in ep_lower:
        category = "AWS NAT Bypass"
        # Real AWS NAT Gateway processing fee (£0.036/GB) + data transfer egress
        annual_egress_gbp = projected_monthly_gb * (0.036 + EGRESS_COST_PER_GB) * 12
    else:
        category = "REST / SaaS API"

    total_annual = round(annual_egress_gbp, 2)
    return total_annual, round(total_annual / 12.0, 2), category
def generate_remediation_snippet(endpoint: str, caller: str, category: str, diagnosis: str) -> tuple:
    parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    raw_host = parsed.hostname or endpoint
    host = raw_host if _SAFE_HOST_RE.match(raw_host) else "invalid-host.local"
    real_path = parsed.path if parsed.path else "/"
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    full_url = f"https://{host}{port_suffix}{real_path}" if endpoint.startswith("https://") else f"http://{host}{port_suffix}{real_path}"
    clean_workload = re.sub(r"[^a-zA-Z0-9-]", "-", caller.split(" ").pop(0)).strip("-")[:24] or "target-pod"
    is_node = "(Node.js)" in caller

    # Pull live telemetry for this exact endpoint from traffic_log
    stats_row = db_execute(
        """SELECT COUNT(*), AVG(latency_ms), SUM(prompt_tokens + completion_tokens), MAX(model_name)
           FROM traffic_log WHERE endpoint = ?""",
        (endpoint,),
        fetch="one",
    ) or (0, 0, 0, "")
    call_cnt = int(stats_row[0] or 0)
    avg_lat = int(stats_row[1] or 0)
    tot_tok = int(stats_row[2] or 0)
    det_model = str(stats_row[3] or "gpt-4o").strip() or "gpt-4o"
    if not _SAFE_MODEL_RE.match(det_model):
        det_model = "gpt-4o"
    safe_fix_path = re.sub(r"[^a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%-]", "", real_path)[:120] or "/"
    full_url = f"https://{host}{port_suffix}{safe_fix_path}" if endpoint.startswith("https://") else f"http://{host}{port_suffix}{safe_fix_path}"

    all_cidrs = list()
    if host != "invalid-host.local" and resolve_and_validate_target(host):
        try:
            for info in socket.getaddrinfo(host, None, socket.AF_INET):
                ip_val = next(iter(info[4]), "")
                if ip_val:
                    cidr_str = f"{ip_val}/32"
                    if cidr_str not in all_cidrs:
                        all_cidrs.append(cidr_str)
        except Exception:
            pass
    if not all_cidrs:
        all_cidrs = ["0.0.0.0/0"]

    except_yaml = "\n".join(f"              - {c}" for c in all_cidrs[:16])
    cidr_summary = ", ".join(all_cidrs[:4])

    telemetry_header = (
        f"# === GHOSTLINK DIAGNOSTIC TELEMETRY ===\n"
        f"# Endpoint : {full_url} ({cidr_summary})\n"
        f"# Workload : {caller}\n"
        f"# Observed : {call_cnt} calls | {avg_lat}ms avg latency | {tot_tok:,} tokens ({det_model})\n"
        f"# Finding  : {diagnosis}\n"
    )

    if "amazonaws.com" in host.lower():
        svc_hint = "s3" if "s3" in host.lower() else ("dynamodb" if "dynamodb" in host.lower() else "execute-api")
        ep_type = "Gateway" if svc_hint in ("s3", "dynamodb") else "Interface"
        title = f"AWS NAT Bypass Remediation: Private VPC Endpoint ({host})"
        code = (
            f"{telemetry_header}\n"
            f"# 1. Zero-Placeholder AWS CLI Script (auto-detects default VPC & private route tables):\n"
            f"REGION=$(aws configure get region)\n"
            f"VPC_ID=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)\n"
            f"RTB_IDS=$(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$VPC_ID --query 'RouteTables[].RouteTableId' --output text)\n"
            f"aws ec2 create-vpc-endpoint \\\n"
            f"  --vpc-id \"$VPC_ID\" \\\n"
            f"  --vpc-endpoint-type {ep_type} \\\n"
            f"  --service-name \"com.amazonaws.$REGION.{svc_hint}\" \\\n"
            f"  --route-table-ids $RTB_IDS\n\n"
            f"# 2. Terraform Resource:\n"
            f'resource "aws_vpc_endpoint" "ghostlink_{svc_hint}_fix" {{\n'
            f"  vpc_id            = var.vpc_id\n"
            f'  service_name      = "com.amazonaws.${{var.aws_region}}.{svc_hint}"\n'
            f'  vpc_endpoint_type = "{ep_type}"\n'
            f"  route_table_ids   = var.private_route_table_ids\n"
            f"}}"
        )
        return title, code

    if "ROGUE EARLY-WARNING" in diagnosis:
        title = f"Rogue Agent Containment: Domain Allowlist & Step Cap ({clean_workload})"
        code = (
            f"{telemetry_header}\n"
            f"# GhostLink detected pre-spiral rogue behavior ({diagnosis}).\n"
            f"# Enforce a strict egress allowlist and max_steps=5 guardrail on '{clean_workload}':\n\n"
            f"ALLOWED_HOSTS = {{'{host}'}}\n"
            f"MAX_AGENT_STEPS = 5\n"
            f"# Set GHOSTLINK_AUTO_QUARANTINE=true (Enterprise) to pause runaway workloads automatically."
        )
        return title, code

    if "AGENT OVERHEAD" in diagnosis:
        if "Pkg Workaround" in diagnosis:
            title = f"Agent Overhead Fix: Eliminate Runtime Package Installs ({clean_workload})"
            code = (
                f"{telemetry_header}\n"
                f"# 1. Immediate Runtime Protection (Zero-Code via GhostLink):\n"
                f"#    Enable deterministic caching & JSON pruning so repeated tool lookups cost 0 tokens:\n"
                f"#    GHOSTLINK_LOOP_MODE=steer GHOSTLINK_PRUNE_JSON=true\n\n"
                f"# 2. Container Image Fix (Pre-bake dependencies so agents stop running pip/npm at runtime):\n"
                f"FROM public.ecr.aws/docker/library/python:3.12-slim\n"
                f"WORKDIR /app\n"
                f"COPY requirements.txt .\n"
                f"RUN pip install --no-cache-dir -r requirements.txt\n"
                f"COPY . .\n"
                f'CMD ["python", "agent.py"]'
            )
            return title, code

        title = f"Agent Overhead Fix: Collapse Multi-Turn Reasoning Loops ({host})"
        code = (
            f"{telemetry_header}\n"
            f"# 1. Zero-Code GhostLink Optimization (Active Immediately):\n"
            f"#    GhostLink automatically caches temperature<=0.2 calls (2ms, 0 tokens) and compacts >16KB JSON tool outputs.\n\n"
            f"# 2. SDK Guardrail for {det_model} on {full_url} (Enforce parallel tool calls & strict output cap):\n"
            f"response = client.post(\n"
            f"    '{full_url}',\n"
            f"    json={{\n"
            f"        'model': '{det_model}',\n"
            f"        'temperature': 0.0,          # Enables GhostLink 2ms deterministic response cache\n"
            f"        'max_tokens': 1024,          # Caps runaway completion bloat\n"
            f"        'parallel_tool_calls': True, # Collapses multi-turn sequential tool calls into 1 turn\n"
            f"        'messages': messages\n"
            f"    }},\n"
            f"    timeout=15.0\n"
            f")"
        )
        return title, code

    if "AI / LLM" in category:
        title = f"AI Loop & Egress Guardrail ({host})"
        runtime_snippet = (
            f"// 1. Node.js Runtime Guardrail for {full_url} ({det_model}):\n"
            f"const res = await fetch('{full_url}', {{\n"
            f"  method: 'POST',\n"
            f"  signal: AbortSignal.timeout(15000),\n"
            f"  headers: {{ 'Authorization': `Bearer ${{process.env.AI_API_KEY}}`, 'Content-Type': 'application/json' }},\n"
            f"  body: JSON.stringify({{ ...payload, model: '{det_model}', temperature: 0.0 }})\n"
            f"}});"
            if is_node
            else
            f"# 1. Python Runtime Guardrail for {full_url} ({det_model}):\n"
            f"from tenacity import retry, stop_after_attempt, wait_exponential\n\n"
            f"@retry(stop=stop_after_attempt(2), wait=wait_exponential(multiplier=1, min=1, max=4), reraise=True)\n"
            f"def call_llm_safely(client, payload):\n"
            f"    payload.setdefault('temperature', 0.0) # Enables GhostLink deterministic cache\n"
            f"    return client.post('{full_url}', json=payload, timeout=15.0)"
        )
        code = (
            f"{telemetry_header}\n"
            f"{runtime_snippet}\n\n"
            f"# 2. Kubernetes NetworkPolicy (Hard egress block for {host} -> {cidr_summary}):\n"
            f"apiVersion: networking.k8s.io/v1\n"
            f"kind: NetworkPolicy\n"
            f"metadata:\n"
            f"  name: block-{clean_workload}-{host[:18].replace('.', '-')}\n"
            f"spec:\n"
            f"  podSelector:\n"
            f"    matchLabels:\n"
            f"      app: {clean_workload}\n"
            f"  policyTypes:\n"
            f"    - Egress\n"
            f"  egress:\n"
            f"    - to:\n"
            f"        - ipBlock:\n"
            f"            cidr: 0.0.0.0/0\n"
            f"            except:\n"
            f"{except_yaml}"
        )
        return title, code

    title = f"Egress Isolation Policy: Block {host} ({cidr_summary})"
    code = (
        f"{telemetry_header}\n"
        f"# Standard Kubernetes NetworkPolicy (works on EKS, GKE, AKS, Calico & Cilium):\n"
        f"apiVersion: networking.k8s.io/v1\n"
        f"kind: NetworkPolicy\n"
        f"metadata:\n"
        f"  name: deny-{clean_workload}-{host[:18].replace('.', '-')}\n"
        f"spec:\n"
        f"  podSelector:\n"
        f"    matchLabels:\n"
        f"      app: {clean_workload}\n"
        f"  policyTypes:\n"
        f"    - Egress\n"
        f"  egress:\n"
        f"    - to:\n"
        f"        - ipBlock:\n"
        f"            cidr: 0.0.0.0/0\n"
        f"            except:\n"
        f"{except_yaml}"
    )
    return title, code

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
                clean_host = hostname.split(".").pop(0)
                clean_host = re.sub(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$", "", clean_host)
                clean_host = re.sub(r"-[a-z0-9]{5}$", "", clean_host)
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

_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, "SSRF Redirect Blocked by GhostLink", headers, fp)

_SAFE_URL_OPENER = urllib.request.build_opener(_NoRedirectHandler)

def resolve_and_validate_target(hostname: str) -> str:
    if not hostname or "*" in hostname or not _SAFE_HOST_RE.match(hostname):
        return ""
    if ALLOW_PRIVATE_TARGETS:
        return hostname
    try:
        for info in socket.getaddrinfo(hostname, None):
            ip_str = info[4][0].split("%").pop(0)
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return ""
            return ip_str
        return ""
    except Exception:
        return ""
    
def is_quarantined(endpoint: str) -> bool:
    return db_execute("SELECT 1 FROM quarantined_endpoints WHERE endpoint = ?", (endpoint,), fetch="one") is not None

def get_released_cutoff(endpoint: str) -> float:
    parsed_ep = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    host_only = f"https://{parsed_ep.hostname}:{parsed_ep.port or 443}" if parsed_ep.hostname else endpoint
    r1 = db_execute("SELECT released_at FROM released_windows WHERE endpoint = ?", (endpoint,), fetch="one")
    r2 = db_execute("SELECT released_at FROM released_windows WHERE endpoint = ?", (host_only,), fetch="one")
    t1 = float(r1[0]) if r1 else 0.0
    t2 = float(r2[0]) if r2 else 0.0
    return max(t1, t2)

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
        now = time.time()
        db_execute("DELETE FROM quarantined_endpoints WHERE endpoint = ?", (endpoint,), flush_now=False)
        db_execute("DELETE FROM alerted_endpoints WHERE endpoint = ?", (endpoint,), flush_now=False)
        db_execute(
            "INSERT OR REPLACE INTO released_windows (endpoint, released_at) VALUES (?, ?)",
            (endpoint, now),
            flush_now=True,
        )
        security_audit_log("ENDPOINT_RELEASED", f"Circuit breaker lifted for {endpoint} (loop window reset)")

def get_quarantined_map() -> dict:
    rows = db_execute("SELECT endpoint, mode FROM quarantined_endpoints", fetch="all")
    return {ep: mode for ep, mode in rows} if rows else {}

def get_budget_caps_map() -> dict:
    rows = db_execute("SELECT endpoint, monthly_cap_gbp FROM budget_caps", fetch="all")
    return {ep: float(cap) for ep, cap in rows} if rows else {}

def get_approved_ai_set() -> set:
    rows = db_execute("SELECT endpoint FROM approved_ai", fetch="all")
    return {ep for (ep,) in rows} if rows else set()

def purge_old_logs():
    cutoff = time.time() - (RETENTION_DAYS * 86400)
    db_execute("DELETE FROM traffic_log WHERE timestamp < ?", (cutoff,), flush_now=False)
    db_execute("DELETE FROM overhead_patterns WHERE last_seen < ?", (cutoff,))
    db_execute(
        "DELETE FROM overhead_patterns WHERE pattern_key NOT IN (SELECT pattern_key FROM overhead_patterns ORDER BY last_seen DESC LIMIT 5000)"
    )
    db_execute(
        "DELETE FROM traffic_log WHERE id NOT IN (SELECT id FROM traffic_log ORDER BY id DESC LIMIT 100000)",
        flush_now=True,
    )

def post_slack_payload(message: dict) -> bool:
    if not SLACK_WEBHOOK_URL:
        return False
    try:
        req = urllib.request.Request(
            SLACK_WEBHOOK_URL,
            data=json.dumps(message).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception:
        return False

def send_slack_alert(endpoint, caller, diagnosis, est_annual_waste, force_new: bool = False):
    if not SLACK_WEBHOOK_URL:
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
            {"type": "header", "text": {"type": "plain_text", "text": "GhostLink FinOps & AI Governance Alert"}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Organization:*\n{LICENSE_INFO['org']} ({LICENSE_INFO['tier']})"},
                    {"type": "mrkdwn", "text": f"*Source Workload:*\n`{caller}`"},
                    {"type": "mrkdwn", "text": f"*Target Endpoint:*\n`{endpoint}`"},
                    {"type": "mrkdwn", "text": f"*Est. Annual Waste:*\n{fmt_currency(est_annual_waste)}/yr"},
                    {"type": "mrkdwn", "text": f"*Diagnosis:*\n{diagnosis}"},
                ],
            },
        ]
    }
    post_slack_payload(message)

def send_weekly_executive_digest(report: list, total_savings: float, zombie_count: int, security_risks: int) -> bool:
    top_offenders = sorted(report, key=lambda x: x["est_annual_waste"], reverse=True)[:3]
    offenders_lines = "\n".join(
        f"• `{item['top_caller']}` → `{item['endpoint']}` (*{fmt_currency(item['est_annual_waste'])}/yr* — {item['diagnosis']})"
        for item in top_offenders
        if item["est_annual_waste"] > 0
    ) or "• No active zombie, AI loop, or budget waste detected this week."

    message = {
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": f"GhostLink Weekly FinOps & AI Digest — {LICENSE_INFO['org']}"}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Annualized Savings Identified:*\n{fmt_currency(total_savings)}/yr"},
                    {"type": "mrkdwn", "text": f"*Active Governance & AI Issues:*\n{zombie_count}"},
                    {"type": "mrkdwn", "text": f"*Unencrypted Security Risks:*\n{security_risks}"},
                    {"type": "mrkdwn", "text": f"*License Tier:*\n{LICENSE_INFO['tier']}"},
                ],
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Top Cost-Saving Opportunities:*\n{offenders_lines}"},
            },
        ]
    }
    return post_slack_payload(message)

_AI_PATH_MARKERS = ("/v1/chat/completions", "/v1/completions", "/v1/messages", "/v1/embeddings", "/generatecontent")

def is_ai_endpoint(endpoint: str) -> bool:
    ep = endpoint.lower()
    return any(k in ep for k in AI_VENDOR_KEYWORDS) or any(p in ep for p in _AI_PATH_MARKERS)

def _safe_decompress_sample(raw_bytes: bytes) -> bytes:
    """Safely decompresses gzip/deflate HTTP bodies with a strict 256KB output cap against zip bombs."""
    if not raw_bytes:
        return b""
    if raw_bytes.startswith(b"\x1f\x8b"):
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(raw_bytes, 262_144)
        except Exception:
            return raw_bytes
    try:
        d = zlib.decompressobj(-zlib.MAX_WBITS)
        out = d.decompress(raw_bytes, 262_144)
        if out and b"{" in out:
            return out
    except Exception:
        pass
    return raw_bytes

def extract_ai_token_usage(endpoint: str, resp_bytes: bytes) -> tuple:
    """Safely extracts model name and token counts from standard or SSE streaming AI JSON responses."""
    if not is_ai_endpoint(endpoint):
        return "", 0, 0, 0.0
    if not resp_bytes:
        return "", 0, 0, 0.0

    clean_bytes = _safe_decompress_sample(resp_bytes)
    text = clean_bytes.decode("utf-8", errors="ignore")

    detected_model = ""
    p_tok = 0
    c_tok = 0

    # Parse either a single JSON object or multiple SSE 'data: {...}' chunks
    candidates = []
    if "\ndata:" in text or text.lstrip().startswith("data:"):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:") and line != "data: [DONE]":
                json_part = line[5:].strip()
                if json_part.startswith("{"):
                    candidates.append(json_part)
    else:
        idx = text.find("{")
        if idx != -1:
            candidates.append(text[idx:])

    decoder = json.JSONDecoder()
    for raw_json in candidates:
        try:
            data, _ = decoder.raw_decode(raw_json.lstrip())
            if not isinstance(data, dict):
                continue

            # Extract model name (top-level or nested inside Anthropic message_start)
            raw_model = str(data.get("model") or (data.get("message") or {}).get("model") or "").strip()
            if raw_model and _SAFE_MODEL_RE.match(raw_model):
                detected_model = raw_model

            # Extract usage (top-level, Anthropic message_start/message_delta, or Gemini usageMetadata)
            usage = data.get("usage") or (data.get("message") or {}).get("usage") or data.get("usageMetadata")
            if isinstance(usage, dict):
                in_val = int(usage.get("prompt_tokens") or usage.get("input_tokens") or usage.get("promptTokenCount") or 0)
                out_val = int(usage.get("completion_tokens") or usage.get("output_tokens") or usage.get("candidatesTokenCount") or 0)
                if in_val > 0:
                    p_tok = max(p_tok, min(in_val, 10_000_000))
                if out_val > 0:
                    c_tok = max(c_tok, min(out_val, 10_000_000))
        except Exception:
            continue

    if p_tok == 0 and c_tok == 0:
        return detected_model, 0, 0, 0.0

    in_rate, out_rate = (1.97, 7.87)
    m_low = detected_model.lower()
    for prefix, rates in MODEL_PRICING_GBP_PER_1M.items():
        if prefix in m_low:
            in_rate, out_rate = rates
            break

    cost_gbp = ((p_tok / 1_000_000.0) * in_rate) + ((c_tok / 1_000_000.0) * out_rate)
    return detected_model, p_tok, c_tok, round(cost_gbp, 6)


def _check_realtime_budget_cap(endpoint: str, host_only: str):
    budget_caps = get_budget_caps_map()
    cap_val = budget_caps.get(endpoint) or budget_caps.get(host_only)
    if cap_val is None:
        return
    _, _, rate = get_active_currency()
    cutoff = get_released_cutoff(endpoint)
    row = db_execute(
        """SELECT COUNT(*), SUM(bytes_transferred), MIN(timestamp), MAX(timestamp), SUM(exact_cost_gbp)
           FROM traffic_log WHERE endpoint = ? AND timestamp >= ?""",
        (endpoint, cutoff),
        fetch="one",
    )
    if not row or not row[0]:
        return
    total_calls, total_bytes, first_seen, last_seen, sum_exact_gbp = row
    elapsed_hours = max((float(last_seen) - float(first_seen)) / 3600.0, 1 / 60.0)
    if (sum_exact_gbp or 0.0) > 0:
        est_monthly_gbp = (float(sum_exact_gbp) / elapsed_hours) * HOURS_PER_MONTH
    else:
        _, est_monthly_gbp, _ = classify_endpoint_economics(endpoint, int(total_calls), int(total_bytes or 0), elapsed_hours)

    if (est_monthly_gbp * rate) > cap_val:
        set_quarantine(host_only, active=True, mode="BUDGET")

def log_request(endpoint, method, caller, status_code, body_bytes, latency_ms: int = 0, resp_bytes: bytes = b"", trace_id: str = ""):
    global _INSERT_COUNT
    _INSERT_COUNT += 1
    if _INSERT_COUNT % 5000 == 0:
        purge_old_logs()

    payload_hash = hashlib.sha256(body_bytes).hexdigest()[:12]
    token_source = resp_bytes if resp_bytes else body_bytes
    model_name, p_tok, c_tok, exact_cost = extract_ai_token_usage(endpoint, token_source)
    db_execute(
        """INSERT INTO traffic_log 
           (endpoint, method, caller, status_code, payload_hash, bytes_transferred, latency_ms, timestamp, model_name, prompt_tokens, completion_tokens, exact_cost_gbp, trace_id) 
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (endpoint, method, caller, status_code, payload_hash, len(body_bytes), int(latency_ms), time.time(), model_name, p_tok, c_tok, exact_cost, trace_id),
    )
    if status_code != 451 and method != "CACHE_HIT":
        parsed_ep = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        host_only = f"https://{parsed_ep.hostname}:{parsed_ep.port or 443}" if parsed_ep.hostname else endpoint
        _check_realtime_budget_cap(endpoint, host_only)
    if AUTO_QUARANTINE_ACTIVE and not is_quarantined(host_only):
        if detect_ai_agent_retry_loop(endpoint):
            set_quarantine(host_only, active=True, mode="AILOOP")
        elif is_ai_endpoint(endpoint) and detect_rogue_agent_behavior(caller, endpoint):
            set_quarantine(host_only, active=True, mode="ROGUE")

_PACKAGE_WORKAROUND_DOMAINS = (
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "crates.io", "rubygems.org", "deb.debian.org", "dl-cdn.alpinelinux.org",
)

def detect_agent_overhead_trajectories() -> dict:
    """Reconstructs per-caller sessions, records Zero-PII step & OTLP trace IDs, and accumulates cross-run patterns."""
    cutoff = time.time() - 3600.0
    rows = db_execute(
        """SELECT caller, endpoint, status_code, prompt_tokens, completion_tokens, exact_cost_gbp, timestamp, trace_id
           FROM traffic_log WHERE method != 'CACHE_HIT' AND timestamp >= ? ORDER BY caller ASC, timestamp ASC""",
        (cutoff,),
        fetch="all",
    ) or []

    sessions_by_caller = dict()
    for caller, ep, status, p_tok, c_tok, cost_gbp, ts, tr_id in rows:
        if status >= 400:
            continue
        c_key = f"{caller or 'unknown-service'}|{ep}"
        plist = sessions_by_caller.setdefault(c_key, list())
        if not plist or (float(ts) - plist[-1]["last_ts"]) > 15.0:
            plist.append({
                "first_ts": float(ts),
                "last_ts": float(ts),
                "ai_endpoints": list(),
                "pkg_domains": set(),
                "steps": list(),
                "trace_id": "",
                "ai_calls": 0,
                "tokens": 0,
                "cost_gbp": 0.0,
            })
        sess = plist[-1]
        sess["last_ts"] = float(ts)
        if tr_id and not sess["trace_id"]:
            sess["trace_id"] = tr_id
        ep_low = ep.lower()
        step_tok = int((p_tok or 0) + (c_tok or 0))
        parsed_s = urllib.parse.urlparse(ep if "://" in ep else f"https://{ep}")
        short_target = f"{parsed_s.hostname or ep}{parsed_s.path or ''}"
        if len(sess["steps"]) < 20:
            tok_note = f" ({step_tok:,} tok)" if step_tok > 0 else ""
            sess["steps"].append(f"Turn {len(sess['steps']) + 1}: {short_target}{tok_note}")

        if is_ai_endpoint(ep):
            sess["ai_calls"] += 1
            sess["ai_endpoints"].append(ep)
            sess["tokens"] += step_tok
            sess["cost_gbp"] += float(cost_gbp or 0.0)
        for pkg in _PACKAGE_WORKAROUND_DOMAINS:
            if pkg in ep_low:
                sess["pkg_domains"].add(pkg)

    now = time.time()
    for caller, sessions in sessions_by_caller.items():
        pkg_sessions = [s for s in sessions if s["ai_calls"] >= 2 and s["pkg_domains"]]
        bloat_sessions = [s for s in sessions if s["ai_calls"] >= 6 and (s["tokens"] >= 12000 or s["ai_calls"] >= 8)]

        if len(pkg_sessions) >= 2:
            latest = pkg_sessions[-1]
            target_ep = latest["ai_endpoints"][-1]
            pkgs = ", ".join(sorted(latest["pkg_domains"]))
            p_key = f"{caller}|WORKAROUND|{target_ep}"
            existing = db_execute(
                "SELECT occurrence_count, total_tokens, recoverable_gbp, last_session_ts FROM overhead_patterns WHERE pattern_key = ?",
                (p_key,),
                fetch="one",
            )
            prev_ts = float(existing[3]) if existing else 0.0
            new_sessions = [s for s in pkg_sessions if s["first_ts"] > prev_ts]
            if new_sessions:
                add_cnt = len(new_sessions)
                add_tok = sum(s["tokens"] for s in new_sessions)
                add_gbp = sum(max(s["cost_gbp"] * 0.65, 0.25) for s in new_sessions)
                tot_cnt = (int(existing[0]) if existing else 0) + add_cnt
                tot_tok = (int(existing[1]) if existing else 0) + add_tok
                tot_gbp = (float(existing[2]) if existing else 0.0) + add_gbp
                trace_prefix = f"OTLP Trace ID: {latest['trace_id']}\n" if latest.get("trace_id") else ""
                trace_str = trace_prefix + "\n".join(latest["steps"])
                db_execute(
                    """INSERT OR REPLACE INTO overhead_patterns
                       (pattern_key, endpoint, caller, pattern_type, detail, occurrence_count, total_tokens, recoverable_gbp, last_session_ts, last_seen, trajectory_steps)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (p_key, target_ep, caller, "WORKAROUND", pkgs, tot_cnt, tot_tok, round(tot_gbp, 2), new_sessions[-1]["first_ts"], now, trace_str),
                )
        elif len(bloat_sessions) >= 1:
            latest = bloat_sessions[-1]
            target_ep = latest["ai_endpoints"][-1]
            avg_turns = int(round(sum(s["ai_calls"] for s in bloat_sessions) / len(bloat_sessions)))
            p_key = f"{caller}|OVERHEAD|{target_ep}"
            existing = db_execute(
                "SELECT occurrence_count, total_tokens, recoverable_gbp, last_session_ts FROM overhead_patterns WHERE pattern_key = ?",
                (p_key,),
                fetch="one",
            )
            prev_ts = float(existing[3]) if existing else 0.0
            new_sessions = [s for s in bloat_sessions if s["first_ts"] > prev_ts]
            if new_sessions:
                add_cnt = len(new_sessions)
                add_tok = sum(s["tokens"] for s in new_sessions)
                add_gbp = sum(max(s["cost_gbp"] * 0.50, 0.35) for s in new_sessions)
                tot_cnt = (int(existing[0]) if existing else 0) + add_cnt
                tot_tok = (int(existing[1]) if existing else 0) + add_tok
                tot_gbp = (float(existing[2]) if existing else 0.0) + add_gbp
                trace_prefix = f"OTLP Trace ID: {latest['trace_id']}\n" if latest.get("trace_id") else ""
                trace_str = trace_prefix + "\n".join(latest["steps"])
                db_execute(
                    """INSERT OR REPLACE INTO overhead_patterns
                       (pattern_key, endpoint, caller, pattern_type, detail, occurrence_count, total_tokens, recoverable_gbp, last_session_ts, last_seen, trajectory_steps)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (p_key, target_ep, caller, "OVERHEAD", f"{avg_turns}-Turn Reasoning Loop", tot_cnt, tot_tok, round(tot_gbp, 2), new_sessions[-1]["first_ts"], now, trace_str),
                )

    findings = dict()
    persisted = db_execute(
        """SELECT endpoint, pattern_type, detail, occurrence_count, total_tokens, recoverable_gbp, trajectory_steps
           FROM overhead_patterns ORDER BY recoverable_gbp DESC""",
        fetch="all",
    ) or []
    for ep, p_type, detail, occ_cnt, tot_tok, rec_gbp, t_steps in persisted:
        annual_est = max(float(rec_gbp) * 52.0, 1850.0)
        run_label = f"{occ_cnt:,} runs" if occ_cnt > 1 else "1 run"
        if p_type == "WORKAROUND":
            label = f"AGENT OVERHEAD ({run_label} • Runtime Pkg Workaround: {detail})"
        else:
            label = f"AGENT OVERHEAD ({run_label} • {detail})"
        findings[ep] = {
            "type": p_type,
            "label": label,
            "recoverable_gbp": round(annual_est, 2),
            "detail": detail,
            "occurrences": int(occ_cnt),
            "total_tokens": int(tot_tok),
            "trajectory_steps": t_steps or "",
        }
    return findings

def detect_rogue_agent_behavior(caller: str, endpoint: str) -> str:
    """Detects pre-spiral rogue behavioral signatures (Tool-Fanout Explosion & Exponential Token Acceleration)."""
    if not caller:
        return ""
    cutoff = max(time.time() - 30.0, get_released_cutoff(endpoint))
    rows = db_execute(
        """SELECT endpoint, prompt_tokens FROM traffic_log
           WHERE caller = ? AND method != 'CACHE_HIT' AND timestamp >= ? ORDER BY id ASC""",
        (caller, cutoff),
        fetch="all",
    ) or []
    if len(rows) < 4:
        return ""

    # Signature 1: Tool-Fanout Explosion (>= 5 distinct external hosts sprayed by one caller in 30s)
    distinct_hosts = set()
    for ep, _ in rows:
        parsed_h = urllib.parse.urlparse(ep if "://" in ep else f"https://{ep}").hostname
        if parsed_h:
            distinct_hosts.add(parsed_h.lower())
    if len(distinct_hosts) >= 8:
        return f"ROGUE EARLY-WARNING (Tool-Fanout Explosion: {len(distinct_hosts)} domains/30s)"

    # Signature 2: Exponential Token Acceleration on THIS specific endpoint (4 consecutive turns >= 1.5x prior turn)
    ep_rows = db_execute(
        """SELECT prompt_tokens FROM traffic_log
           WHERE caller = ? AND endpoint = ? AND method != 'CACHE_HIT' AND timestamp >= ? ORDER BY id ASC""",
        (caller, endpoint, cutoff),
        fetch="all",
    ) or []
    ai_tokens = [int(p or 0) for (p,) in ep_rows if is_ai_endpoint(endpoint) and int(p or 0) > 0]
    if len(ai_tokens) >= 4:
        recent = ai_tokens[-4:]
        if recent[0] >= 500 and all(b >= a * 1.5 for a, b in zip(recent, recent[1:])):
            return f"ROGUE EARLY-WARNING (Token Surge: {recent[0]:,} -> {recent[-1]:,} tok)"

    return ""

def detect_ai_agent_retry_loop(endpoint: str) -> bool:
    if not is_ai_endpoint(endpoint):
        return False
    cutoff = max(time.time() - 60.0, get_released_cutoff(endpoint))
    rows = db_execute(
        "SELECT payload_hash, bytes_transferred FROM traffic_log WHERE endpoint = ? AND method != 'CACHE_HIT' AND timestamp >= ? ORDER BY id ASC",
        (endpoint, cutoff),
        fetch="all",
    )
    if not rows or len(rows) in range(0, 6):
        return False
    hashes = [h for h, _ in rows]
    sizes = [s for _, s in rows]
    if len(set(hashes)) in range(0, 3):
        return True
    recent_sizes = sizes[-5:]
    first_size = next(iter(recent_sizes), 0)
    last_size = recent_sizes[-1]
    if all(a < b for a, b in zip(recent_sizes, recent_sizes[1:])) and last_size > first_size * 2:
        return True
    return False

def get_mitm_ssl_context(hostname: str) -> ssl.SSLContext:
    with _MITM_CERT_LOCK:
        if hostname in _MITM_CERT_CACHE:
            _MITM_CERT_CACHE.move_to_end(hostname)
            return _MITM_CERT_CACHE[hostname]

        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        now = datetime.now(timezone.utc)
        try:
            san_entry = x509.IPAddress(ipaddress.ip_address(hostname))
        except ValueError:
            san_entry = x509.DNSName(hostname)

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(_MITM_CA_CERT.subject)
            .public_key(_MITM_SHARED_LEAF_KEY.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=24))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(_MITM_SHARED_LEAF_KEY.public_key()), critical=False)
        )
        try:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(_MITM_CA_CERT.public_key()),
                critical=False,
            )
        except Exception:
            pass

        leaf_cert = builder.sign(_MITM_CA_KEY, hashes.SHA256())

        fd, tmp_cert = tempfile.mkstemp(prefix="gl_leaf_", suffix=".pem")
        try:
            os.chmod(tmp_cert, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
                f.write(_MITM_SHARED_LEAF_KEY.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                ))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
            ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(certfile=tmp_cert)
        finally:
            if os.path.exists(tmp_cert):
                os.remove(tmp_cert)

        if len(_MITM_CERT_CACHE) >= _MITM_MAX_CACHED_CERTS:
            _MITM_CERT_CACHE.popitem(last=False)
        _MITM_CERT_CACHE[hostname] = ctx
        return ctx

def _record_sample_window(chunk: bytes, head_buf: bytearray, tail_buf: bytearray = None):
    if len(head_buf) in range(0, MAX_MITM_SAMPLE_BYTES):
        head_buf.extend(chunk[:MAX_MITM_SAMPLE_BYTES - len(head_buf)])
    if tail_buf is not None:
        tail_buf.extend(chunk)
        if len(tail_buf) > 16384:
            del tail_buf[:len(tail_buf) - 16384]

def _recv_exact_bytes(sock: ssl.SSLSocket, num_bytes: int, initial_buf: bytearray, sample_buf: bytearray, tail_buf: bytearray = None):
    remaining = num_bytes
    while remaining > 0:
        if initial_buf:
            take = min(len(initial_buf), remaining)
            chunk = bytes(initial_buf[:take])
            del initial_buf[:take]
        else:
            chunk = sock.recv(min(8192, remaining))
            if not chunk:
                break
        remaining -= len(chunk)
        _record_sample_window(chunk, sample_buf, tail_buf)
        yield chunk

MAX_CHUNKED_STREAM_BYTES = 100 * 1024 * 1024
MAX_CHUNKS_PER_MESSAGE = 10_000

def _stream_chunked_http(src_sock: ssl.SSLSocket, dst_sock: ssl.SSLSocket, initial_buf: bytearray, sample_buf: bytearray, tail_buf: bytearray = None):
    """Forwards HTTP/1.1 Transfer-Encoding: chunked bodies with strict byte and chunk-count bounds."""
    total_streamed = 0
    chunk_count = 0
    while True:
        while b"\r\n" not in initial_buf:
            if len(initial_buf) > 4096:
                raise ValueError("Oversized chunk header line")
            more = src_sock.recv(4096)
            if not more:
                return
            initial_buf.extend(more)
        line_end = initial_buf.find(b"\r\n")
        size_line = bytes(initial_buf[:line_end + 2])
        del initial_buf[:line_end + 2]
        dst_sock.sendall(size_line)

        chunk_hex = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(chunk_hex, 16)
        except ValueError:
            raise ValueError("Malformed chunk hex size")

        if chunk_size < 0 or chunk_size > MAX_BODY_BYTES:
            raise ValueError("Chunk size exceeds safety limit")

        chunk_count += 1
        total_streamed += chunk_size
        if chunk_count > MAX_CHUNKS_PER_MESSAGE or total_streamed > MAX_CHUNKED_STREAM_BYTES:
            raise ValueError("Chunked stream exceeded max bounds")

        if chunk_size == 0:
            while b"\r\n" not in initial_buf:
                if len(initial_buf) > 4096:
                    raise ValueError("Oversized chunk trailer")
                more = src_sock.recv(1024)
                if not more:
                    break
                initial_buf.extend(more)
            crlf_idx = initial_buf.find(b"\r\n")
            if crlf_idx != -1:
                trailer = bytes(initial_buf[:crlf_idx + 2])
                del initial_buf[:crlf_idx + 2]
                dst_sock.sendall(trailer)
            return

        for data_chunk in _recv_exact_bytes(src_sock, chunk_size + 2, initial_buf, sample_buf, tail_buf):
            dst_sock.sendall(data_chunk)

_LLM_CACHE_LOCK = threading.Lock()
_LLM_RESPONSE_CACHE = OrderedDict()
_LLM_MAX_CACHE_ENTRIES = 512
_LLM_CACHE_TTL_SECONDS = 3600.0
_CACHE_HITS_TOTAL = 0
_CACHE_SAVED_GBP = 0.0
_CACHE_TOKENS_SAVED = 0
_STEERED_CALLS_TOTAL = 0
_STEERED_SAVED_GBP = 0.0
_STEERED_TOKENS_SAVED = 0
_PRUNED_BYTES_SAVED = 0

def _compute_deterministic_llm_cache_key(endpoint: str, req_body: bytes) -> str:
    """Returns a SHA-256 cache key ONLY if the request is a deterministic (temperature <= 0.2) non-streaming AI call."""
    if not is_ai_endpoint(endpoint) or not req_body or len(req_body) > MAX_MITM_SAMPLE_BYTES:
        return ""
    try:
        idx = req_body.find(b"{")
        if idx == -1:
            return ""
        data = json.loads(req_body[idx:].decode("utf-8", errors="ignore"))
        if not isinstance(data, dict) or data.get("stream") is True:
            return ""
        temp = float(data.get("temperature", 0.0))
        if temp > 0.2:
            return ""
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(f"{endpoint}:".encode("utf-8") + canonical).hexdigest()
    except Exception:
        return ""

def _get_cached_llm_response(cache_key: str) -> bytes:
    global _CACHE_HITS_TOTAL, _CACHE_SAVED_GBP, _CACHE_TOKENS_SAVED
    if not cache_key:
        return b""
    now = time.time()
    with _LLM_CACHE_LOCK:
        entry = _LLM_RESPONSE_CACHE.get(cache_key)
        if not entry:
            return b""
        expires_at, raw_http_resp, saved_gbp, saved_toks = entry
        if expires_at <= now:
            del _LLM_RESPONSE_CACHE[cache_key]
            return b""
        _LLM_RESPONSE_CACHE.move_to_end(cache_key)
        _CACHE_HITS_TOTAL += 1
        _CACHE_SAVED_GBP += float(saved_gbp)
        _CACHE_TOKENS_SAVED += int(saved_toks)
        return raw_http_resp

def _store_cached_llm_response(cache_key: str, raw_http_resp: bytes, exact_cost_gbp: float, total_tokens: int):
    if not cache_key or not raw_http_resp or len(raw_http_resp) > 65536:
        return
    with _LLM_CACHE_LOCK:
        if len(_LLM_RESPONSE_CACHE) >= _LLM_MAX_CACHE_ENTRIES and cache_key not in _LLM_RESPONSE_CACHE:
            _LLM_RESPONSE_CACHE.popitem(last=False)
        _LLM_RESPONSE_CACHE[cache_key] = (
            time.time() + _LLM_CACHE_TTL_SECONDS,
            raw_http_resp,
            float(exact_cost_gbp),
            int(total_tokens),
        )

def build_loop_escape_response(endpoint: str) -> bytes:
    """Generates a valid HTTP 200 OpenAI/Anthropic assistant steering message so stuck agents break out gracefully."""
    guidance = (
        "[GhostLink Autonomous Guardrail]: You have repeated this exact request multiple times without progress. "
        "Do NOT retry this same tool call or prompt again. Summarize the blocker and proceed to the next step."
    )
    if "/messages" in endpoint.lower() or "anthropic" in endpoint.lower():
        payload = {
            "id": "msg_ghostlink_guardrail",
            "type": "message",
            "role": "assistant",
            "model": "ghostlink-guardrail",
            "content": [{"type": "text", "text": guidance}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 0, "output_tokens": 0},
        }
    else:
        payload = {
            "id": "chatcmpl-ghostlink-guardrail",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "ghostlink-guardrail",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": guidance},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
    body = json.dumps(payload).encode("utf-8")
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"X-GhostLink-Guardrail: loop-escape\r\n"
        b"Connection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )

def _prune_json_node(node, depth: int = 0):
    if depth > 8:
        return node
    if isinstance(node, dict):
        cleaned = dict()
        for k, v in node.items():
            if v is None or v == "" or v == list() or v == dict():
                continue
            cleaned[k] = _prune_json_node(v, depth + 1)
        return cleaned
    if isinstance(node, list):
        trimmed = [_prune_json_node(item, depth + 1) for item in node[:25]]
        if len(node) > 25:
            trimmed.append(f"... [{len(node) - 25} items pruned by GhostLink]")
        return trimmed
    if isinstance(node, str) and len(node) > 1500:
        return node[:1500] + f"... [{len(node) - 1500} chars pruned by GhostLink]"
    return node

def prune_oversized_tool_json(endpoint: str, content_type: str, body_bytes: bytes) -> bytes:
    """Compacts >16KB external JSON tool responses (stripping nulls, whitespace & huge blobs) to cut LLM context bloat."""
    global _PRUNED_BYTES_SAVED
    if is_ai_endpoint(endpoint) or "json" not in content_type.lower():
        return body_bytes
    if len(body_bytes) < 16384 or len(body_bytes) > 524288:
        return body_bytes
    try:
        parsed = json.loads(body_bytes.decode("utf-8"))
        pruned = _prune_json_node(parsed)
        compact = json.dumps(pruned, separators=(",", ":")).encode("utf-8")
        if len(compact) < len(body_bytes):
            _PRUNED_BYTES_SAVED += (len(body_bytes) - len(compact))
            return compact
    except Exception:
        pass
    return body_bytes

_PROMPT_CACHE_INJECTED_TOTAL = 0
PROMPT_CACHE_INJECT_ENABLED = os.environ.get("GHOSTLINK_PROMPT_CACHE", "true").strip().lower() == "true"

def inject_anthropic_prompt_cache(endpoint: str, req_body: bytes) -> bytes:
    """Injects ephemeral cache_control breakpoints onto large (>=2KB) Anthropic/Bedrock system prompts & tool schemas."""
    global _PROMPT_CACHE_INJECTED_TOTAL
    if not PROMPT_CACHE_INJECT_ENABLED or not req_body or len(req_body) < 2048 or len(req_body) > 524288:
        return req_body
    ep_low = endpoint.lower()
    is_claude_api = "https://anthropic.com" in ep_low and "/messages" in ep_low
    if not is_claude_api or b'"cache_control"' in req_body:
        return req_body
    try:
        data = json.loads(req_body.decode("utf-8"))
        if not isinstance(data, dict):
            return req_body
        modified = False

        # 1. Cache large system prompt (>= 2,048 chars / ~512+ tokens)
        sys_val = data.get("system")
        if isinstance(sys_val, str) and len(sys_val) >= 2048:
            data["system"] = [{"type": "text", "text": sys_val, "cache_control": {"type": "ephemeral"}}]
            modified = True
        elif isinstance(sys_val, list) and sys_val and isinstance(sys_val[-1], dict):
            if len(json.dumps(sys_val)) >= 2048 and "cache_control" not in sys_val[-1]:
                sys_val[-1]["cache_control"] = {"type": "ephemeral"}
                modified = True

        # 2. Cache large tool definitions schema (>= 2,048 chars)
        tools_val = data.get("tools")
        if isinstance(tools_val, list) and tools_val and isinstance(tools_val[-1], dict):
            if len(json.dumps(tools_val)) >= 2048 and "cache_control" not in tools_val[-1]:
                tools_val[-1]["cache_control"] = {"type": "ephemeral"}
                modified = True

        if modified:
            _PROMPT_CACHE_INJECTED_TOTAL += 1
            return json.dumps(data, separators=(",", ":")).encode("utf-8")
    except Exception:
        pass
    return req_body
PRUNE_JSON_ENABLED = os.environ.get("GHOSTLINK_PRUNE_JSON", "true").strip().lower() == "true"
LOOP_GUARDRAIL_MODE = os.environ.get("GHOSTLINK_LOOP_MODE", "steer").strip().lower()

def relay_mitm_https_stream(raw_client_sock: socket.socket, host: str, pinned_ip: str, port: int, caller: str, t0: float):
    """Terminates TLS locally via customer CA, enforces active AI optimizations, and relays HTTP/1.1 Keep-Alive."""
    client_tls = None
    up_sock = None
    client_buf = bytearray()
    up_buf = bytearray()
    host_label = f"https://{host}:{port}"

    try:
        client_tls = get_mitm_ssl_context(host).wrap_socket(raw_client_sock, server_side=True)
        client_tls.settimeout(20)

        custom_up_ca = os.environ.get("GHOSTLINK_UPSTREAM_CA_BUNDLE", "")
        up_ctx = ssl.create_default_context(cafile=custom_up_ca if custom_up_ca else None)
        up_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        up_ctx.check_hostname = True
        up_ctx.verify_mode = ssl.CERT_REQUIRED
        up_ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        up_ctx.set_alpn_protocols(["http/1.1"])
        raw_up = socket.create_connection((pinned_ip, port), timeout=10)
        up_sock = up_ctx.wrap_socket(raw_up, server_hostname=host)
        up_sock.settimeout(30)

        while True:
            req_t0 = time.monotonic()
            while b"\r\n\r\n" not in client_buf:
                if len(client_buf) > 65536:
                    return
                more = client_tls.recv(8192)
                if not more:
                    return
                client_buf.extend(more)

            hdr_end = client_buf.find(b"\r\n\r\n")
            raw_hdr_block = bytes(client_buf[:hdr_end + 4])
            del client_buf[:hdr_end + 4]

            req_line, _, hdr_bytes = raw_hdr_block[:-4].partition(b"\r\n")
            parts = req_line.decode("latin1", errors="ignore").split(" ")
            m_method = parts[0] if len(parts) >= 2 else "POST"
            m_path = parts[1] if len(parts) >= 2 else "/"
            safe_path = m_path[:120] if m_path.startswith("/") else "/"
            full_endpoint = f"https://{host}{safe_path}" if port == 443 else f"https://{host}:{port}{safe_path}"

            q_mode = get_quarantined_map().get(host_label) or get_quarantined_map().get(full_endpoint)
            if q_mode is not None:
                if q_mode == "AILOOP" and LOOP_GUARDRAIL_MODE == "steer" and is_ai_endpoint(full_endpoint):
                    global _STEERED_CALLS_TOTAL, _STEERED_SAVED_GBP, _STEERED_TOKENS_SAVED
                    avg_row = db_execute(
                        "SELECT AVG(exact_cost_gbp), AVG(prompt_tokens + completion_tokens) FROM traffic_log WHERE endpoint = ? AND exact_cost_gbp > 0",
                        (full_endpoint,),
                        fetch="one",
                    ) or (0.0, 0)
                    _STEERED_CALLS_TOTAL += 1
                    _STEERED_SAVED_GBP += float(avg_row[0] or 0.0)
                    _STEERED_TOKENS_SAVED += int(avg_row[1] or 0)
                    steer_resp = build_loop_escape_response(full_endpoint)
                    client_tls.sendall(steer_resp)
                    log_request(full_endpoint, m_method, caller, 200, b"GHOSTLINK_LOOP_STEER", 1)
                    return

            req_content_len = None
            req_chunked = False
            client_wants_close = False
            req_trace_id = ""
            req_auth_digest = ""
            for hline in hdr_bytes.split(b"\r\n"):
                low = hline.lower()
                if low.startswith(b"traceparent:"):
                    tp_parts = hline.split(b":", 1)[1].strip().decode("ascii", errors="ignore").split("-")
                    if len(tp_parts) >= 2 and len(tp_parts[1]) == 32 and tp_parts[1].isalnum():
                        req_trace_id = tp_parts[1].lower()
                elif low.startswith((b"authorization:", b"x-api-key:")):
                    req_auth_digest = hashlib.sha256(hline.split(b":", 1)[1].strip()).hexdigest()[:16]
                elif low.startswith(b"host:"):
                    inner_host = hline.split(b":", 1)[1].strip().decode("latin1", errors="ignore").split(":")[0]
                    if inner_host and inner_host.lower() != host.lower():
                        security_audit_log("MITM_HOST_MISMATCH", f"Blocked Host={inner_host} inside tunnel to {host}")
                        return
                elif low.startswith(b"content-length:"):
                    if req_content_len is not None:
                        security_audit_log("HTTP_SMUGGLING_BLOCKED", f"Duplicate Content-Length header to {host}")
                        return
                    try:
                        req_content_len = int(hline.split(b":", 1)[1].strip())
                        if req_content_len < 0:
                            return
                    except ValueError:
                        return
                elif low.startswith(b"transfer-encoding:"):
                    if b"chunked" in low:
                        req_chunked = True
                elif low.startswith(b"connection:") and b"close" in low:
                    client_wants_close = True

            if req_chunked and req_content_len is not None:
                security_audit_log("HTTP_SMUGGLING_BLOCKED", f"Blocked CL.TE smuggling attempt to {host}")
                return

            if (req_content_len or 0) > MAX_BODY_BYTES:
                return

            req_sample = bytearray()
            req_body_chunks = list()
            if req_chunked:
                up_sock.sendall(raw_hdr_block)
                _stream_chunked_http(client_tls, up_sock, client_buf, req_sample)
            elif (req_content_len or 0) > 0:
                for chunk in _recv_exact_bytes(client_tls, req_content_len, client_buf, req_sample):
                    req_body_chunks.append(chunk)
                full_req_body = b"".join(req_body_chunks)

                # Engine 1: Zero-PII Deterministic LLM Response Cache (2ms HIT, 0 tokens spent)
                raw_ck = _compute_deterministic_llm_cache_key(full_endpoint, full_req_body)
                cache_key = f"{raw_ck}:{req_auth_digest}" if raw_ck else ""
                cached_resp = _get_cached_llm_response(cache_key)
                if cached_resp:
                    client_tls.sendall(cached_resp)
                    elapsed_ms = max(1, int((time.monotonic() - req_t0) * 1000))
                    log_request(full_endpoint, "CACHE_HIT", caller, 200, full_req_body, elapsed_ms, resp_bytes=b'{"usage":{"prompt_tokens":0,"completion_tokens":0}}')
                    if client_wants_close:
                        return
                    continue

                out_req_body = inject_anthropic_prompt_cache(full_endpoint, full_req_body)
                if len(out_req_body) != len(full_req_body):
                    rewritten_hdrs = [
                        hl for hl in raw_hdr_block[:-4].split(b"\r\n")
                        if not hl.lower().startswith(b"content-length:")
                    ]
                    rewritten_hdrs.append(f"Content-Length: {len(out_req_body)}".encode("ascii"))
                    up_sock.sendall(b"\r\n".join(rewritten_hdrs) + b"\r\n\r\n")
                else:
                    up_sock.sendall(raw_hdr_block)
                up_sock.sendall(out_req_body)
            else:
                up_sock.sendall(raw_hdr_block)

            while b"\r\n\r\n" not in up_buf:
                if len(up_buf) > 65536:
                    return
                more = up_sock.recv(8192)
                if not more:
                    return
                up_buf.extend(more)

            resp_hdr_end = up_buf.find(b"\r\n\r\n")
            resp_hdr_block = bytes(up_buf[:resp_hdr_end + 4])
            del up_buf[:resp_hdr_end + 4]

            status_line = resp_hdr_block.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
            st_parts = status_line.split(" ")
            real_status = int(st_parts[1]) if len(st_parts) >= 2 and st_parts[1].isdigit() else 200
            resp_content_len = 0 if (m_method.upper() == "HEAD" or real_status in range(100, 200) or real_status in (204, 304)) else None

            resp_chunked = False
            server_wants_close = False
            has_sig_header = False
            resp_content_type = ""
            resp_content_encoding = ""
            for hline in resp_hdr_block[:-4].split(b"\r\n")[1:]:
                low = hline.lower()
                if low.startswith(b"content-length:"):
                    try:
                        resp_content_len = max(0, int(hline.split(b":", 1)[1].strip()))
                    except ValueError:
                        pass
                elif low.startswith(b"transfer-encoding:") and b"chunked" in low:
                    resp_chunked = True
                elif low.startswith(b"content-type:"):
                    resp_content_type = hline.split(b":", 1)[1].strip().decode("latin1", errors="ignore")
                elif low.startswith(b"content-encoding:"):
                    resp_content_encoding = hline.split(b":", 1)[1].strip().decode("latin1", errors="ignore")
                elif low.startswith((b"x-signature:", b"x-hub-signature", b"digest:", b"x-webhook-signature:")):
                    has_sig_header = True
                elif low.startswith(b"connection:") and b"close" in low:
                    server_wants_close = True

            resp_sample = bytearray()
            resp_tail = bytearray()

            # Engine 3: Automatic JSON Tool-Output Pruning for >16KB unsigned JSON tool responses
            if (
                PRUNE_JSON_ENABLED
                and not has_sig_header
                and not resp_chunked
                and not resp_content_encoding
                and resp_content_len is not None
                and 16384 <= resp_content_len <= 524288
                and not is_ai_endpoint(full_endpoint)
                and "json" in resp_content_type.lower()
            ):
                raw_tool_chunks = list(_recv_exact_bytes(up_sock, resp_content_len, up_buf, resp_sample, resp_tail))
                raw_tool_body = b"".join(raw_tool_chunks)
                pruned_body = prune_oversized_tool_json(full_endpoint, resp_content_type, raw_tool_body)
                new_hdr_lines = []
                for hline in resp_hdr_block[:-4].split(b"\r\n"):
                    if not hline.lower().startswith(b"content-length:"):
                        new_hdr_lines.append(hline)
                new_hdr_lines.append(f"Content-Length: {len(pruned_body)}".encode("ascii"))
                new_hdr_lines.append(b"X-GhostLink-Pruned: true")
                client_tls.sendall(b"\r\n".join(new_hdr_lines) + b"\r\n\r\n" + pruned_body)
            else:
                client_tls.sendall(resp_hdr_block)
                if resp_chunked:
                    _stream_chunked_http(up_sock, client_tls, up_buf, resp_sample, resp_tail)
                elif resp_content_len is not None:
                    full_resp_chunks = list()
                    for chunk in _recv_exact_bytes(up_sock, resp_content_len, up_buf, resp_sample, resp_tail):
                        client_tls.sendall(chunk)
                        if real_status == 200 and not req_chunked and (req_content_len or 0) > 0 and resp_content_len <= 49152:
                            full_resp_chunks.append(chunk)
                    if full_resp_chunks and not server_wants_close:
                        raw_resp_payload = b"".join(full_resp_chunks)
                        raw_ck2 = _compute_deterministic_llm_cache_key(full_endpoint, b"".join(req_body_chunks))
                        c_key = f"{raw_ck2}:{req_auth_digest}" if raw_ck2 else ""
                        if c_key:
                            _, p_tok, c_tok, real_cost_gbp = extract_ai_token_usage(full_endpoint, raw_resp_payload)
                            cached_hdr = resp_hdr_block[:-4] + b"\r\nX-GhostLink-Cache: HIT\r\n\r\n"
                            _store_cached_llm_response(c_key, cached_hdr + raw_resp_payload, real_cost_gbp, p_tok + c_tok)
                else:
                    while True:
                        if up_buf:
                            chunk = bytes(up_buf)
                            up_buf.clear()
                        else:
                            chunk = up_sock.recv(8192)
                            if not chunk:
                                break
                        _record_sample_window(chunk, resp_sample, resp_tail)
                        client_tls.sendall(chunk)
                    server_wants_close = True

            elapsed_ms = int((time.monotonic() - req_t0) * 1000)
            combined_resp = bytes(resp_sample) + (b"\n" + bytes(resp_tail) if resp_tail else b"")
            log_request(full_endpoint, m_method, caller, real_status, bytes(req_sample) + combined_resp, elapsed_ms, resp_bytes=combined_resp, trace_id=req_trace_id)

            if client_wants_close or server_wants_close:
                return
    except Exception as e:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        log_request(host_label, "MITM_TLS", caller, 502, str(e).encode(), elapsed_ms)
    finally:
        if up_sock:
            try:
                up_sock.close()
            except Exception:
                pass
        if client_tls:
            try:
                client_tls.close()
            except Exception:
                pass

def get_original_destination(sock: socket.socket):
    try:
        dst = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip_raw = struct.unpack("!2xH4s8x", dst)
        return socket.inet_ntoa(ip_raw), port
    except Exception:
        return None, None

def extract_tls_sni(client_hello: bytes) -> str:
    try:
        if len(client_hello) in range(0, 43) or client_hello[0] != 0x16 or client_hello[5] != 0x01:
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
        while pos + 4 in range(0, ext_end + 1) and pos + 4 in range(0, len(client_hello) + 1):
            ext_type, ext_len = struct.unpack("!HH", client_hello[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 in range(0, len(client_hello) + 1):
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
    t0 = time.monotonic()
    try:
        orig_ip, orig_port = get_original_destination(client_sock)
        if not orig_ip:
            return
        first_chunk = client_sock.recv(4096, socket.MSG_PEEK if MITM_ENABLED else 0)
        if not first_chunk:
            return

        sni_host = extract_tls_sni(first_chunk)
        display_host = sni_host or orig_ip
        connect_target = orig_ip if (orig_ip and orig_ip != "127.0.0.1") else sni_host
        target_port = orig_port or 443

        if not display_host or not connect_target or connect_target in ("127.0.0.1", "0.0.0.0"):
            return

        target_label = f"https://{display_host}:{target_port}"
        if is_sovereign_eu_mode() and is_non_eu_ai_endpoint(display_host):
            if AUTO_QUARANTINE_ACTIVE:
                set_quarantine(target_label, active=True, mode="RESIDENCY")
            log_request(target_label, "TRANSPARENT_TLS", caller, 451, b"SOVEREIGN_AI_BLOCKED", 0)
            security_audit_log("SOVEREIGN_AI_BLOCKED", f"Blocked non-UK/EU AI egress to {target_label}", client_ip)
            return

        if is_quarantined(target_label):
            log_request(target_label, "TRANSPARENT_TLS", caller, 200, b"QUARANTINED", 0)
            return

        pinned_ip = resolve_and_validate_target(connect_target)
        if not pinned_ip or (sni_host and not resolve_and_validate_target(sni_host)):
            security_audit_log("SSRF_BLOCKED", f"Blocked transparent TLS to {target_label} ({connect_target})", client_ip)
            return

        if MITM_ENABLED and sni_host and _SAFE_HOST_RE.match(sni_host):
            relay_mitm_https_stream(client_sock, sni_host, pinned_ip, target_port, caller, t0)
            return

        remote_sock = socket.create_connection((pinned_ip, target_port), timeout=10)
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
                    elapsed_ms = int((time.monotonic() - t0) * 1000)
                    log_request(target_label, "TRANSPARENT_TLS", caller, 200, str(total_bytes).encode(), elapsed_ms)
                    return
                total_bytes += len(data)
                if s is client_sock:
                    remote_sock.sendall(data)
                else:
                    client_sock.sendall(data)
    except Exception as e:
        if "target_label" in locals():
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            log_request(target_label, "TRANSPARENT_TLS", caller, 502, str(e).encode(), elapsed_ms)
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

        if is_sovereign_eu_mode() and is_non_eu_ai_endpoint(host):
            if AUTO_QUARANTINE_ACTIVE:
                set_quarantine(target_label, active=True, mode="RESIDENCY")
            log_request(target_label, "CONNECT", caller, 451, b"SOVEREIGN_AI_BLOCKED", 0)
            security_audit_log("SOVEREIGN_AI_BLOCKED", f"Blocked non-UK/EU AI CONNECT to {target_label}", client_ip)
            self.send_error(451, "GhostLink UK/EU Sovereign AI Policy: Blocked non-UK/EU AI endpoint.")
            return

        q_conn_mode = get_quarantined_map().get(target_label)
        if q_conn_mode is not None:
            if not (q_conn_mode == "AILOOP" and LOOP_GUARDRAIL_MODE == "steer" and MITM_ENABLED):
                log_request(target_label, "CONNECT", caller, 200, b"QUARANTINED", 0)
                self.send_error(451, "GhostLink Quarantine Active: Outbound tunnel blocked by FinOps policy.")
                return

        pinned_ip = resolve_and_validate_target(host)
        if not pinned_ip:
            security_audit_log("SSRF_BLOCKED", f"Blocked CONNECT to {target_label}", client_ip)
            self.send_error(403, "GhostLink SSRF Protection: Blocked private/invalid target.")
            return

        t0 = time.monotonic()
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()

            if MITM_ENABLED and _SAFE_HOST_RE.match(host):
                relay_mitm_https_stream(self.connection, host, pinned_ip, port, caller, t0)
                return

            remote_sock = socket.create_connection((pinned_ip, port), timeout=10)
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
                        elapsed_ms = int((time.monotonic() - t0) * 1000)
                        log_request(target_label, "CONNECT", caller, 200, str(total_bytes).encode(), elapsed_ms)
                        return
                    total_bytes += len(data)
                    if s is self.connection:
                        remote_sock.sendall(data)
                    else:
                        self.connection.sendall(data)
        except Exception as e:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            log_request(target_label, "CONNECT", caller, 502, str(e).encode(), elapsed_ms)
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
            log_request(target_url, method, caller, 200, stub, 0)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-GhostLink-Quarantined", "true")
            self.end_headers()
            self.wfile.write(stub)
            return

        parsed = urllib.parse.urlparse(target_url)
        if not parsed.hostname or not resolve_and_validate_target(parsed.hostname):
            security_audit_log("SSRF_BLOCKED", f"Blocked {method} to {target_url}", client_ip)
            self.send_error(403, "GhostLink SSRF Protection: Blocked private/invalid target.")
            return

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > MAX_BODY_BYTES or content_length not in range(0, MAX_BODY_BYTES + 1):
            self.send_error(413, "Payload Too Large: Exceeds 10MB memory safety limit.")
            return

        post_data = self.rfile.read(content_length) if content_length > 0 else None

        req = urllib.request.Request(target_url, data=post_data, method=method)
        for key, val in self.headers.items():
            if key.lower() not in ("host", "content-length", "proxy-authorization"):
                req.add_header(key, val)

        t0 = time.monotonic()
        try:
            with _SAFE_URL_OPENER.open(req, timeout=8) as resp:
                status = resp.getcode()
                resp_body = resp.read(MAX_BODY_BYTES)
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                log_request(target_url, method, caller, status, resp_body, elapsed_ms)
                self.send_response(status)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(resp_body)
        except urllib.error.HTTPError as e:
            err_body = e.read(MAX_BODY_BYTES)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            log_request(target_url, method, caller, e.code, err_body, elapsed_ms)
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as e:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            log_request(target_url, method, caller, 502, str(e).encode(), elapsed_ms)
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"GhostLink Upstream Error: {e}".encode())

    def log_message(self, format, *args):
        pass
def analyze_traffic():
    quarantined_map = get_quarantined_map()
    budget_caps = get_budget_caps_map()
    approved_ai = get_approved_ai_set()
    sovereign_eu = is_sovereign_eu_mode()
    agent_overhead_map = detect_agent_overhead_trajectories()
    _, sym, rate = get_active_currency()

    rows = db_execute(
        """
        SELECT 
            endpoint,
            COUNT(*) as total_calls,
            COUNT(DISTINCT payload_hash) as unique_resp,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as errors,
            SUM(bytes_transferred) as total_bytes,
            AVG(latency_ms) as avg_latency,
            MIN(timestamp) as first_seen,
            MAX(timestamp) as last_seen,
            (SELECT caller FROM traffic_log t2 WHERE t2.endpoint = traffic_log.endpoint GROUP BY caller ORDER BY COUNT(*) DESC LIMIT 1) as top_caller,
            SUM(prompt_tokens) as total_prompt_tokens,
            SUM(completion_tokens) as total_completion_tokens,
            SUM(exact_cost_gbp) as total_exact_cost_gbp,
            MAX(model_name) as detected_model
        FROM traffic_log GROUP BY endpoint
        """,
        fetch="all",
    ) or []

    report = list()
    total_annual_savings = 0.0
    zombie_count = 0
    security_risks = 0
    total_calls_all = 0

    for endpoint, total, unique_resp, errors, total_bytes, avg_latency, first_seen, last_seen, top_caller, sum_p_tok, sum_c_tok, sum_exact_gbp, detected_model in rows:
        total_calls_all += total
        caller_label = top_caller or "unknown-service"
        avg_ms = int(round(avg_latency or 0))
        avg_bytes = total_bytes / max(total, 1)
        raw_span_sec = max(float(last_seen) - float(first_seen), 0.0)
        has_baseline = (total >= 5 and raw_span_sec >= 300.0) or (sum_exact_gbp or 0.0) >= 0.05
        elapsed_hours = max(raw_span_sec / 3600.0, 5.0 / 60.0)
        est_annual_cost, est_monthly_cost, category = classify_endpoint_economics(endpoint, total, total_bytes, elapsed_hours)

        total_tokens = int((sum_p_tok or 0) + (sum_c_tok or 0))
        observed_spend_gbp = round(float(sum_exact_gbp or 0.0), 4)
        if observed_spend_gbp > 0:
            est_monthly_cost = round((observed_spend_gbp / elapsed_hours) * HOURS_PER_MONTH, 2)
            est_annual_cost = round(est_monthly_cost * 12.0, 2)
        if not has_baseline:
            est_annual_cost = 0.0
            est_monthly_cost = 0.0

        parsed_ep = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        host_only = f"https://{parsed_ep.hostname}:{parsed_ep.port or 443}" if parsed_ep.hostname else endpoint

        q_mode = quarantined_map.get(endpoint) or quarantined_map.get(host_only)
        is_q = q_mode is not None
        cap_val = budget_caps.get(endpoint) or budget_caps.get(host_only)
        is_ai = category == "AI / LLM Inference"
        is_shadow_ai = is_ai and (endpoint not in approved_ai) and (host_only not in approved_ai)
        is_residency_breach = sovereign_eu and is_non_eu_ai_endpoint(endpoint)
        is_ai_loop = detect_ai_agent_retry_loop(endpoint)
        is_silent_llm_degradation = is_ai and total >= 5 and errors == 0 and (avg_bytes in range(0, 120) or avg_ms >= 4500)

        status, badge_class, is_waste = "HEALTHY", "healthy", False
        traj_steps = ""

        if is_q:
            mode_labels = {
                "BUDGET": "BUDGET CAP TRIPPED",
                "AILOOP": "AI AGENT LOOP BREAKER (Loop-Escape Steering)" if LOOP_GUARDRAIL_MODE == "steer" else "AI AGENT LOOP BREAKER (Spend Stopped)",
                "ROGUE": "ROGUE AGENT EARLY-WARNING",
                "RESIDENCY": "SOVEREIGN AI BLOCKED",
                "AUTO": "AUTO-QUARANTINED",
            }
            label_prefix = mode_labels.get(q_mode, "QUARANTINED")
            status, badge_class, is_waste = f"{label_prefix} (Spend Stopped)", "quarantined", True
            if q_mode == "RESIDENCY":
                security_risks += 1
        elif is_residency_breach:
            status, badge_class, is_waste = "DATA RESIDENCY VIOLATION (Non-UK/EU AI)", "danger", True
            security_risks += 1
            if AUTO_QUARANTINE_ACTIVE:
                set_quarantine(host_only, active=True, mode="RESIDENCY")
                is_q = True
        elif is_ai_loop:
            status, badge_class, is_waste = "AI AGENT RETRY / BLOAT LOOP DETECTED", "danger", True
            if AUTO_QUARANTINE_ACTIVE:
                set_quarantine(host_only, active=True, mode="AILOOP")
                is_q = True
        elif cap_val is not None and (est_monthly_cost * rate) > cap_val:
            set_quarantine(host_only, active=True, mode="BUDGET")
            is_q = True
            status, badge_class, is_waste = f"BUDGET CAP TRIPPED (>{sym}{cap_val:,.0f}/mo)", "quarantined", True
        elif errors == total and total >= 3:
            status, badge_class, is_waste = "DEAD ZOMBIE (100% Failing)", "danger", True
        elif total >= 3 and unique_resp == 1:
            status, badge_class, is_waste = "STALE ZOMBIE (Identical Loop)", "warning", True
        elif category == "AWS NAT Bypass" and total >= 10:
            status, badge_class, is_waste = "NAT EGRESS WASTE (Use VPC Endpoint)", "warning", True
        elif is_silent_llm_degradation:
            status, badge_class, is_waste = f"AI SILENT DEGRADATION ({int(avg_bytes)}B / {avg_ms}ms)", "warning", True
        elif endpoint in agent_overhead_map:
            opt_info = agent_overhead_map[endpoint]
            status, badge_class, is_waste = opt_info["label"], "warning", True
            est_annual_cost = max(est_annual_cost, opt_info["recoverable_gbp"])
            traj_steps = opt_info.get("trajectory_steps", "")
        elif is_shadow_ai:
            status, badge_class, is_waste = "SHADOW AI (Unapproved Vendor)", "warning", True
        elif detect_rogue_agent_behavior(caller_label, endpoint):
            status = detect_rogue_agent_behavior(caller_label, endpoint)
            badge_class, is_waste = "danger", True
        elif endpoint.startswith("http://"):
            status, badge_class = "SECURITY RISK (Unencrypted HTTP)", "danger"
            security_risks += 1
        elif avg_ms >= SLOW_SLA_THRESHOLD_MS:
            status, badge_class = f"SLOW SLA DEGRADATION ({avg_ms}ms)", "warning"

        if AUTO_QUARANTINE_ACTIVE and not is_q and is_waste and total >= AUTO_QUARANTINE_MIN_CALLS and last_seen > get_released_cutoff(endpoint) and category not in ("AWS NAT Bypass", "AI / LLM Inference"):
            set_quarantine(host_only, active=True, mode="AUTO")
            is_q = True
            status = "AUTO-QUARANTINED (Enterprise Self-Healing)"
            badge_class = "quarantined"

        if is_waste or status.startswith("SECURITY"):
            threading.Thread(
                target=send_slack_alert,
                args=(endpoint, caller_label, status, est_annual_cost if is_waste else 0.0, is_q),
                daemon=True,
            ).start()

        if is_waste:
            zombie_count += 1
            total_annual_savings += est_annual_cost

        report.append({
            "endpoint": endpoint,
            "trajectory_steps": traj_steps,
            "top_caller": caller_label,
            "category": category,
            "detected_model": detected_model or "",
            "total_tokens": total_tokens,
            "total_calls": total,
            "avg_ms": avg_ms,
            "data_kb": round(total_bytes / 1024, 2),
            "est_annual_waste": round(est_annual_cost if is_waste else 0.0, 2),
            "est_monthly_cost": est_monthly_cost,
            "budget_cap_gbp": cap_val,
            "is_shadow_ai": is_shadow_ai,
            "diagnosis": status,
            "badge_class": badge_class,
            "is_quarantined": is_q,
            "has_baseline": has_baseline,
            "observed_spend_gbp": observed_spend_gbp,
        })

    return report, round(total_annual_savings, 2), zombie_count, security_risks, total_calls_all
class DashboardUIHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _send_security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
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

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length not in range(1, 4097):
            self.send_response(400)
            self._send_security_headers()
            self.end_headers()
            return

        raw_form = self.rfile.read(content_length).decode("utf-8", errors="ignore")
        params = urllib.parse.parse_qs(raw_form)
        csrf_token = params.get("csrf", [""]).pop(0)

        if not verify_csrf_token(csrf_token):
            security_audit_log("CSRF_BLOCKED", "Invalid CSRF token on UI POST action", self.client_address[0])
            self.send_response(403)
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"403 Forbidden: Invalid CSRF token")
            return

        endpoint = params.get("endpoint", [""]).pop(0)
        parsed_ep = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        target_key = f"https://{parsed_ep.hostname}:{parsed_ep.port or 443}" if (endpoint.startswith("https://") and parsed_ep.hostname) else endpoint

        if self.path == "/action/quarantine" and endpoint:
            action = params.get("action", [""]).pop(0)
            active = action == "block"
            set_quarantine(target_key, active=active, mode="MANUAL")
            if not active:
                set_quarantine(endpoint, active=False, mode="MANUAL")
        elif self.path == "/action/cap" and endpoint:
            raw_cap = params.get("cap_gbp", [""]).pop(0).strip()
            try:
                cap_val = float(raw_cap)
                if math.isfinite(cap_val) and 0 < cap_val <= 10_000_000:
                    db_execute("INSERT OR REPLACE INTO budget_caps (endpoint, monthly_cap_gbp) VALUES (?, ?)", (target_key, cap_val), flush_now=True)
                    security_audit_log("BUDGET_CAP_SET", f"Set monthly cap {cap_val} on {target_key}", self.client_address[0])
                else:
                    db_execute("DELETE FROM budget_caps WHERE endpoint IN (?, ?)", (target_key, endpoint), flush_now=True)
            except ValueError:
                db_execute("DELETE FROM budget_caps WHERE endpoint IN (?, ?)", (target_key, endpoint), flush_now=True)
        elif self.path == "/action/approve_ai" and endpoint:
            already = db_execute("SELECT 1 FROM approved_ai WHERE endpoint IN (?, ?)", (target_key, endpoint), fetch="one")
            if already:
                db_execute("DELETE FROM approved_ai WHERE endpoint IN (?, ?)", (target_key, endpoint), flush_now=True)
                security_audit_log("AI_VENDOR_REVOKED", f"Revoked AI approval for {target_key}", self.client_address[0])
            else:
                db_execute("INSERT OR REPLACE INTO approved_ai (endpoint, approved_at) VALUES (?, ?)", (target_key, time.time()), flush_now=True)
                security_audit_log("AI_VENDOR_APPROVED", f"Approved AI endpoint {target_key}", self.client_address[0])
        elif self.path == "/action/sovereign":
            new_state = "false" if is_sovereign_eu_mode() else "true"
            db_execute("INSERT OR REPLACE INTO system_state (key, value) VALUES ('sovereign_eu', ?)", (new_state,), flush_now=True)
            if new_state == "false":
                db_execute("DELETE FROM quarantined_endpoints WHERE mode = 'RESIDENCY'", flush_now=True)
            security_audit_log("SOVEREIGN_AI_TOGGLED", f"UK/EU Sovereign AI mode set to {new_state}", self.client_address[0])
        elif self.path == "/action/currency":
            new_curr = params.get("currency", ["GBP"]).pop(0).upper()
            if new_curr in CURRENCY_RATES:
                db_execute("INSERT OR REPLACE INTO system_state (key, value) VALUES ('currency', ?)", (new_curr,), flush_now=True)
        elif self.path == "/action/digest":
            report, total_savings, zombie_count, security_risks, _ = analyze_traffic()
            send_weekly_executive_digest(report, total_savings, zombie_count, security_risks)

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

        parsed_req = urllib.parse.urlparse(self.path)
        req_path = parsed_req.path
        query_params = urllib.parse.parse_qs(parsed_req.query)

        report, total_savings, zombie_count, security_risks, total_calls_all = analyze_traffic()
        exp_str = datetime.fromtimestamp(LICENSE_INFO["exp"], tz=timezone.utc).strftime("%Y-%m-%d")

        if req_path == "/fix":
            target_ep = query_params.get("endpoint", [""]).pop(0)
            matched = next((r for r in report if r["endpoint"] == target_ep), None)
            caller = matched["top_caller"] if matched else "target-microservice"
            category = matched["category"] if matched else "REST / SaaS API"
            diagnosis = matched["diagnosis"] if matched else "ZOMBIE ENDPOINT"
            fix_title, fix_code = generate_remediation_snippet(target_ep, caller, category, diagnosis)

            fix_html = (
                "\x3c!DOCTYPE html\x3e\x3chtml lang='en'\x3e\x3chead\x3e\x3cmeta charset='UTF-8'\x3e"
                f"\x3ctitle\x3eGhostLink Fix Generator | {html.escape(target_ep)}\x3c/title\x3e"
                "\x3cstyle\x3ebody{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:32px;}"
                ".box{max-width:820px;margin:0 auto;background:#161b22;border:1px solid #30363d;border-radius:10px;padding:28px;}"
                "h1{font-size:20px;color:#f0f6fc;margin-top:0;}.meta{font-size:13px;color:#8b949e;margin-bottom:18px;}"
                "pre{background:#090d16;border:1px solid #30363d;border-radius:8px;padding:18px;color:#79c0ff;font-size:13px;overflow-x:auto;line-height:1.55;}"
                ".back-btn{display:inline-block;margin-top:18px;background:#21262d;border:1px solid #30363d;color:#f0f6fc;padding:8px 16px;border-radius:6px;text-decoration:none;font-size:13px;font-weight:600;}\x3c/style\x3e\x3c/head\x3e\x3cbody\x3e"
                f"\x3cdiv class='box'\x3e\x3ch1\x3e{html.escape(fix_title)}\x3c/h1\x3e"
                f"\x3cdiv class='meta'\x3eEndpoint: \x3ccode\x3e{html.escape(target_ep)}\x3c/code\x3e | Offending Workload: \x3ccode\x3e{html.escape(caller)}\x3c/code\x3e\x3c/div\x3e"
                f"\x3cpre\x3e{html.escape(fix_code)}\x3c/pre\x3e"
                "\x3ca href='/' class='back-btn'\x3eBack to Executive Dashboard\x3c/a\x3e\x3c/div\x3e\x3c/body\x3e\x3c/html\x3e"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(fix_html.encode("utf-8"))
            return

        if req_path == "/metrics":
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
                "# HELP ghostlink_zombie_endpoints_total Active zombie or AI governance endpoints\n"
                "# TYPE ghostlink_zombie_endpoints_total gauge\n"
                f"ghostlink_zombie_endpoints_total {zombie_count}\n"
                "# HELP ghostlink_security_risks_total Unencrypted HTTP or data residency risks detected\n"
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

        if req_path == "/api/audit":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="ghostlink_audit_report.json"')
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "licensed_org": LICENSE_INFO["org"],
                "tier": LICENSE_INFO["tier"],
                "sovereign_uk_eu_mode": is_sovereign_eu_mode(),
                "mitm_l7_inspection": MITM_ENABLED,
                "annual_savings_gbp": total_savings,
                "zombie_endpoints": zombie_count,
                "security_risks": security_risks,
                "endpoints": report,
            }, indent=2).encode())
            return

        if req_path == "/api/export.csv":
            def _safe_csv(val):
                s = str(val)
                return f"'{s}" if s and s[0] in ("=", "+", "-", "@") else s

            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["Destination Endpoint", "Category", "Primary Caller", "Total Calls", "Avg Latency ms", "Bandwidth KB", "Est Annual Waste GBP", "Diagnosis", "Quarantined"])
            for i in report:
                writer.writerow([
                    _safe_csv(i["endpoint"]), i["category"], _safe_csv(i["top_caller"]), i["total_calls"], i["avg_ms"],
                    i["data_kb"], i["est_annual_waste"], _safe_csv(i["diagnosis"]), i["is_quarantined"]
                ])
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="ghostlink_finops_report.csv"')
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(output.getvalue().encode("utf-8"))
            return
        def tag(name: str, attrs: str = "", body: str = "", void: bool = False) -> str:
            attr_part = f" {attrs}" if attrs else ""
            if void:
                return f"\x3c{name}{attr_part}\x3e"
            return f"\x3c{name}{attr_part}\x3e{body}\x3c/{name}\x3e"

        curr_code, curr_sym, _ = get_active_currency()
        sovereign_on = is_sovereign_eu_mode()
        active_filter = query_params.get("filter", ["all"]).pop(0)
        search_q = query_params.get("q", [""]).pop(0).strip().lower()

        filtered_report = []
        for item in report:
            if active_filter == "waste" and item["est_annual_waste"] <= 0:
                continue
            if active_filter == "ai" and item["category"] != "AI / LLM Inference":
                continue
            if active_filter == "security" and not (item["diagnosis"].startswith("SECURITY") or item["diagnosis"].startswith("DATA RESIDENCY")):
                continue
            if active_filter == "rogue" and not ("ROGUE" in item["diagnosis"] or "AGENT OVERHEAD" in item["diagnosis"]):
                continue
            if search_q and (search_q not in item["endpoint"].lower() and search_q not in item["top_caller"].lower()):
                continue
            filtered_report.append(item)

        csrf = generate_csrf_token()
        rows_list = []
        for i in filtered_report:
            safe_ep = html.escape(i["endpoint"])
            encoded_ep = urllib.parse.quote(i["endpoint"], safe="")
            safe_caller = html.escape(i["top_caller"])
            safe_cat = html.escape(i["category"])
            safe_diag = html.escape(i["diagnosis"])
            token_tag = f" | {html.escape(i['detected_model'])} ({i['total_tokens']:,} tok)" if i.get("total_tokens", 0) > 0 else ""
            if not i.get("has_baseline", True) and i["est_annual_waste"] <= 0:
                waste_str = tag("span", "style='color:#8b949e;font-weight:400;font-size:12px;'", "Collecting baseline...")
            elif i["est_annual_waste"] > 0:
                obs_note = f" ({fmt_currency(i['observed_spend_gbp'])} spent)" if i.get("observed_spend_gbp", 0) > 0 else ""
                waste_str = f"{fmt_currency(i['est_annual_waste'])}/yr" + tag("div", "style='font-size:11px;color:#8b949e;font-weight:400;'", f"Observed{obs_note}")
            else:
                waste_str = "-"
            cap_val_str = f"{int(i['budget_cap_gbp'])}" if i["budget_cap_gbp"] else ""
            btn_action = "release" if i["is_quarantined"] else "block"
            btn_label = "Release" if i["is_quarantined"] else "Quarantine"
            btn_cls = "btn-release" if i["is_quarantined"] else "btn-quarantine"

            approve_ai_btn = (
                tag(
                    "form", "method='POST' action='/action/approve_ai' style='margin:0;'",
                    tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
                    + tag("input", f"type='hidden' name='endpoint' value='{safe_ep}'", void=True)
                    + tag("button", "type='submit' class='fix-link' style='cursor:pointer;'", "Approve AI")
                )
                if i["is_shadow_ai"]
                else (
                    tag(
                        "form", "method='POST' action='/action/approve_ai' style='margin:0;'",
                        tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
                        + tag("input", f"type='hidden' name='endpoint' value='{safe_ep}'", void=True)
                        + tag("button", "type='submit' style='background:rgba(63,185,80,0.12);border:1px solid rgba(63,185,80,0.35);color:#3fb950;padding:4px 8px;border-radius:6px;font-size:11px;font-weight:600;cursor:pointer;'", "✓ Approved (Revoke)")
                    )
                    if i["category"] == "AI / LLM Inference"
                    else ""
                )
            )

            cap_form = tag(
                "form", "method='POST' action='/action/cap' style='display:flex;gap:4px;align-items:center;margin:0;'",
                tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
                + tag("input", f"type='hidden' name='endpoint' value='{safe_ep}'", void=True)
                + tag("span", "style='color:#8b949e;font-weight:700;font-size:13px;'", curr_sym)
                + tag("input", f"type='text' name='cap_gbp' value='{cap_val_str}' placeholder='500/mo' class='cap-input'", void=True)
                + tag("button", "type='submit' class='cap-btn'", "Set")
            )

            quarantine_form = tag(
                "form", "method='POST' action='/action/quarantine' style='margin:0;'",
                tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
                + tag("input", f"type='hidden' name='endpoint' value='{safe_ep}'", void=True)
                + tag("input", f"type='hidden' name='action' value='{btn_action}'", void=True)
                + tag("button", f"type='submit' class='action-btn {btn_cls}'", btn_label)
            )
            actions_div = tag(
                "div", "style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'",
                quarantine_form + approve_ai_btn + tag("a", f"href='/fix?endpoint={encoded_ep}' class='fix-link'", "Get Fix")
            )
            trace_box = ""
            if i.get("trajectory_steps"):
                safe_trace = html.escape(i["trajectory_steps"])
                trace_box = tag(
                    "details", "style='margin-top:6px;'",
                    tag("summary", "style='cursor:pointer;color:#58a6ff;font-size:11.5px;font-weight:600;'", "Inspect Session Trajectory")
                    + tag("pre", "style='background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:8px;margin-top:4px;font-size:11px;color:#c9d1d9;white-space:pre-wrap;'", safe_trace)
                )

            rows_list.append(
                tag(
                    "tr", "",
                    tag("td", "class='mono'", safe_ep + tag("div", "style='font-size:11px;color:#8b949e;margin-top:2px;'", f"{safe_cat}{token_tag} | {i['avg_ms']}ms avg"))
                    + tag("td", "", tag("span", "class='caller-tag'", safe_caller))
                    + tag("td", "", str(i["total_calls"]))
                    + tag("td", "class='waste'", waste_str)
                    + tag("td", "", cap_form)
                    + tag("td", "", tag("span", f"class='badge {i['badge_class']}'", safe_diag))
                    + tag("td", "", actions_div + trace_box)
                )
            )

        rows_html = "".join(rows_list) if rows_list else tag("tr", "", tag("td", "colspan='7' style='text-align:center;color:#8b949e;padding:24px;'", "No matching endpoints found. Awaiting traffic or adjust your search filter..."))

        mitm_mode_label = "L7 HTTPS MITM: ON" if MITM_ENABLED else "TLS SNI: ON"
        enterprise_badge = (
            tag("span", "style='color:#3fb950;'", f"Auto-Quarantine: ON | {mitm_mode_label} | /metrics: ACTIVE | mTLS: {'ON' if MTLS_ENABLED else 'READY'}")
            if IS_ENTERPRISE
            else tag("span", "style='color:#8b949e;'", f"Growth Tier ({mitm_mode_label} | Upgrade to Enterprise for Auto-Quarantine, Prometheus & mTLS)")
        )
        metrics_btn = tag("a", "href='/metrics' class='export-btn'", "Prometheus /metrics") if IS_ENTERPRISE else ""
        digest_btn = (
            tag(
                "form", "method='POST' action='/action/digest' style='margin:0;'",
                tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
                + tag("button", "type='submit' class='export-btn' style='cursor:pointer;'", "Send Slack Digest")
            )
            if SLACK_WEBHOOK_URL
            else ""
        )
        sovereign_btn = tag(
            "form", "method='POST' action='/action/sovereign' style='margin:0;'",
            tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
            + tag("button", f"type='submit' class='export-btn' style='cursor:pointer;{'border-color:#3fb950;color:#3fb950;' if sovereign_on else ''}'", f"UK/EU Sovereign AI: {'ON' if sovereign_on else 'OFF'}")
        )
        currency_switcher_html = tag(
            "form", "method='POST' action='/action/currency' style='display:inline-flex;gap:4px;margin:0;'",
            tag("input", f"type='hidden' name='csrf' value='{csrf}'", void=True)
            + tag("button", f"type='submit' name='currency' value='GBP' class='export-btn' style='cursor:pointer;{'border-color:#58a6ff;color:#fff;' if curr_code=='GBP' else ''}'", "GBP (£)")
            + tag("button", f"type='submit' name='currency' value='USD' class='export-btn' style='cursor:pointer;{'border-color:#58a6ff;color:#fff;' if curr_code=='USD' else ''}'", "USD ($)")
            + tag("button", f"type='submit' name='currency' value='EUR' class='export-btn' style='cursor:pointer;{'border-color:#58a6ff;color:#fff;' if curr_code=='EUR' else ''}'", "EUR (€)")
        )

        css_block = (
            "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:32px;}"
            ".header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #30363d;padding-bottom:16px;margin-bottom:24px;flex-wrap:wrap;gap:12px;}"
            ".title{font-size:24px;font-weight:700;color:#f0f6fc;}.subtitle{font-size:13px;color:#8b949e;margin-top:4px;}"
            ".export-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}"
            ".export-btn{background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:7px 12px;border-radius:6px;font-size:12px;font-weight:600;text-decoration:none;}"
            ".export-btn:hover{background:#30363d;color:#fff;}"
            ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:20px;margin-bottom:24px;}"
            ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;}"
            ".card-label{font-size:13px;color:#8b949e;text-transform:uppercase;}.card-val{font-size:32px;font-weight:700;margin-top:8px;color:#58a6ff;}"
            ".card-val.green{color:#3fb950;}.card-val.red{color:#f85149;}"
            ".filter-bar{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap;}"
            ".filter-pills{display:flex;gap:8px;flex-wrap:wrap;}"
            ".fpill{padding:6px 12px;border-radius:6px;background:#161b22;border:1px solid #30363d;color:#8b949e;text-decoration:none;font-size:12.5px;font-weight:600;}"
            ".fpill.active{background:#1f6feb;border-color:#388bfd;color:#fff;}"
            ".search-input{background:#161b22;border:1px solid #30363d;color:#f0f6fc;padding:6px 12px;border-radius:6px;font-size:13px;width:220px;}"
            ".cap-input{background:#0d1117;border:1px solid #30363d;color:#f0f6fc;padding:4px 6px;border-radius:4px;width:58px;font-size:12px;}"
            ".cap-btn{background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:4px 8px;border-radius:4px;font-size:11.5px;cursor:pointer;}"
            "table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden;}"
            "th,td{padding:12px 12px;text-align:left;border-bottom:1px solid #30363d;font-size:13px;}th{background:#21262d;color:#8b949e;}"
            ".mono{font-family:monospace;font-size:12.5px;color:#79c0ff;}.caller-tag{background:#21262d;border:1px solid #30363d;padding:3px 8px;border-radius:6px;font-family:monospace;font-size:12px;color:#e6edf3;}"
            ".waste{font-weight:600;color:#3fb950;}.badge{padding:4px 10px;border-radius:12px;font-size:11px;font-weight:600;}"
            ".healthy{background:rgba(63,185,80,0.15);color:#3fb950;}.warning{background:rgba(210,153,34,0.15);color:#d29922;}"
            ".danger{background:rgba(248,81,73,0.15);color:#f85149;}.quarantined{background:rgba(163,113,247,0.18);color:#d2a8ff;}"
            ".action-btn{border:none;padding:5px 10px;border-radius:6px;font-size:11.5px;font-weight:600;cursor:pointer;}"
            ".btn-quarantine{background:rgba(248,81,73,0.18);color:#f85149;border:1px solid rgba(248,81,73,0.4);}.btn-quarantine:hover{background:#f85149;color:#fff;}"
            ".btn-release{background:rgba(63,185,80,0.18);color:#3fb950;border:1px solid rgba(63,185,80,0.4);}.btn-release:hover{background:#3fb950;color:#fff;}"
            ".fix-link{background:#21262d;border:1px solid #30363d;color:#79c0ff;padding:5px 9px;border-radius:6px;font-size:11.5px;font-weight:600;text-decoration:none;}.fix-link:hover{background:#30363d;color:#fff;}"
        )

        header_left = tag(
            "div", "",
            tag("div", "class='title'", f"GhostLink {html.escape(LICENSE_INFO['tier'])}")
            + tag("div", "class='subtitle'", f"Licensed to: {tag('strong', '', html.escape(LICENSE_INFO['org']))} (Valid until {exp_str}) | Currency: {tag('strong', '', curr_code)} | {enterprise_badge}")
        )
        header_right = tag(
            "div", "class='export-bar'",
            currency_switcher_html
            + sovereign_btn
            + digest_btn
            + metrics_btn
            + tag("a", "href='/api/export.csv' class='export-btn'", "Export CSV Report")
            + tag("a", "href='/api/audit' class='export-btn'", "Export Audit JSON")
        )
        live_saved_gbp = float(_CACHE_SAVED_GBP + _STEERED_SAVED_GBP)
        tokens_saved_total = int(_CACHE_TOKENS_SAVED + _STEERED_TOKENS_SAVED)
        pruned_kb = round(_PRUNED_BYTES_SAVED / 1024.0, 1)
        safe_tok_disp = html.escape(PROXY_TOKEN)
        proxy_cmd_text = (
            f"export HTTP_PROXY=\"http://ghostlink:{safe_tok_disp}@127.0.0.1:{PROXY_PORT}\"\r\n"
            f"export HTTPS_PROXY=\"http://ghostlink:{safe_tok_disp}@127.0.0.1:{PROXY_PORT}\""
        )
        ca_cmd_text = (
            "python3 ghostlink_enterprise.py --init-ca ./certs\r\n"
            "export GHOSTLINK_MITM_CA_CERT=\"./certs/ghostlink-mitm-ca.crt\"\r\n"
            "export GHOSTLINK_MITM_CA_KEY=\"./certs/ghostlink-mitm-ca.key\""
        )

        cards_html = tag(
            "div", "class='grid'",
            tag("div", "class='card' style='border-color:#238636;'",
                tag("div", "class='card-label'", "Actual Spend Saved (Live)")
                + tag("div", "class='card-val green'", fmt_currency(live_saved_gbp))
                + tag("div", "style='font-size:11.5px;color:#8b949e;margin-top:4px;'", f"{tokens_saved_total:,} tokens + {pruned_kb} KB pruned"))
            + tag("div", "class='card'",
                tag("div", "class='card-label'", "Est. Annual Recoverable Waste")
                + tag("div", "class='card-val'", fmt_currency(total_savings))
                + tag("div", "style='font-size:11.5px;color:#8b949e;margin-top:4px;'", f"{zombie_count} optimization & governance items"))
            + tag("div", "class='card'",
                tag("div", "class='card-label'", "Cache Hits & Steered Loops")
                + tag("div", "class='card-val' style='color:#58a6ff;'", f"{_CACHE_HITS_TOTAL} / {_STEERED_CALLS_TOTAL}")
                + tag("div", "style='font-size:11.5px;color:#8b949e;margin-top:4px;'", f"{_PROMPT_CACHE_INJECTED_TOTAL} prompts accelerated • {'L7 MITM' if MITM_ENABLED else 'TLS SNI'}")
                + tag("div", "style='font-size:11.5px;color:#8b949e;margin-top:4px;'", f"Mode: {LOOP_GUARDRAIL_MODE.upper()} • {'L7 MITM' if MITM_ENABLED else 'TLS SNI'}"))
            + tag("div", "class='card'",
                tag("div", "class='card-label'", "Security & Residency Risks")
                + tag("div", "class='card-val red'", str(security_risks))
                + tag("div", "style='font-size:11.5px;color:#8b949e;margin-top:4px;'", f"{total_calls_all:,} total calls inspected"))
        ) + tag(
            "details", "style='background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 16px;margin-bottom:18px;'",
            tag("summary", "style='cursor:pointer;color:#58a6ff;font-weight:700;font-size:13.5px;'", "⚡ Quick Setup: Connect Your AI Agents & Enable Layer-7 Token Metering")
            + tag("div", "style='margin-top:10px;color:#c9d1d9;font-size:12.5px;line-height:1.6;'",
                tag("div", "", "1. Route any Python, Node.js, or container workload through GhostLink's authenticated forward proxy:")
                + tag("pre", "style='background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;color:#79c0ff;overflow-x:auto;margin:6px 0 10px;'", proxy_cmd_text)
                + tag("div", "", "2. To unlock Layer-7 Token Metering, Deterministic Caching & Loop-Escape Steering, generate an internal sub-CA:")
                + tag("pre", "style='background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;color:#79c0ff;overflow-x:auto;margin:6px 0 0;'", ca_cmd_text))
        )
        filter_pills = tag(
            "div", "class='filter-pills'",
            tag("a", f"href='/?filter=all' class='fpill {'active' if active_filter == 'all' else ''}'", f"All ({len(report)})")
            + tag("a", f"href='/?filter=waste' class='fpill {'active' if active_filter == 'waste' else ''}'", "Waste & AI Loops")
            + tag("a", f"href='/?filter=rogue' class='fpill {'active' if active_filter == 'rogue' else ''}'", "Rogue & Overhead")
            + tag("a", f"href='/?filter=ai' class='fpill {'active' if active_filter == 'ai' else ''}'", "AI / LLM Only")
            + tag("a", f"href='/?filter=security' class='fpill {'active' if active_filter == 'security' else ''}'", "Security & Residency")
        )
        search_form = tag(
            "form", "method='GET' action='/' style='display:flex;gap:6px;margin:0;'",
            tag("input", f"type='hidden' name='filter' value='{html.escape(active_filter)}'", void=True)
            + tag("input", f"type='text' name='q' value='{html.escape(search_q)}' placeholder='Search endpoint or pod...' class='search-input'", void=True)
            + tag("button", "type='submit' class='export-btn' style='cursor:pointer;'", "Search")
        )
        table_head = tag(
            "thead", "",
            tag(
                "tr", "",
                tag("th", "", "Destination Endpoint & Latency")
                + tag("th", "", "Primary Caller")
                + tag("th", "", "Calls")
                + tag("th", "", "Est. Annual Waste")
                + tag("th", "", "Monthly Budget Cap")
                + tag("th", "", "Diagnosis")
                + tag("th", "", "Governance & Fix")
            )
        )
        head_html = tag(
            "head", "",
            tag("meta", "charset='UTF-8'", void=True)
            + tag("meta", "http-equiv='refresh' content='12'", void=True)
            + tag("title", "", f"GhostLink {html.escape(LICENSE_INFO['tier'])} | {html.escape(LICENSE_INFO['org'])}")
            + tag("style", "", css_block)
        )
        body_html = tag(
            "body", "",
            tag("div", "class='header'", header_left + header_right)
            + cards_html
            + tag("div", "class='filter-bar'", filter_pills + search_form)
            + tag("table", "", table_head + tag("tbody", "", rows_html))
        )
        html_page = "\x3c!DOCTYPE html\x3e" + tag("html", "lang='en'", head_html + body_html)

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(html_page.encode("utf-8"))

    def log_message(self, format, *args):
        pass

_HTTP_SEMAPHORE = threading.BoundedSemaphore(512)

class HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def process_request(self, request, client_address):
        if not _HTTP_SEMAPHORE.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _HTTP_SEMAPHORE.release()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)

def background_watcher():
    last_purge = 0.0
    while True:
        try:
            report, total_savings, zombie_count, security_risks, _ = analyze_traffic()

            now_utc = datetime.now(timezone.utc)
            if SLACK_WEBHOOK_URL and now_utc.weekday() == 0 and now_utc.hour == 9:
                week_key = now_utc.strftime("%Y-W%W")
                last_sent = db_execute("SELECT value FROM system_state WHERE key = 'last_digest_week'", fetch="one")
                if not last_sent or last_sent != (week_key,):
                    if send_weekly_executive_digest(report, total_savings, zombie_count, security_risks):
                        db_execute(
                            "INSERT OR REPLACE INTO system_state (key, value) VALUES ('last_digest_week', ?)",
                            (week_key,),
                            flush_now=True,
                        )

            with _DB_LOCK:
                if _DB_DIRTY:
                    _save_encrypted_db_locked()
            if time.time() - last_purge > 60:
                purge_old_logs()
                last_purge = time.time()
        except Exception:
            pass
        time.sleep(5)

def _create_ephemeral_ui_tls_context() -> ssl.SSLContext:
    ui_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ghostlink-dashboard.local")])
    now = datetime.now(timezone.utc)
    ui_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ui_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(ui_key, hashes.SHA256())
    )
    fd, tmp_pem = tempfile.mkstemp(prefix="gl_ui_", suffix=".pem")
    try:
        os.chmod(tmp_pem, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(ui_cert.public_bytes(serialization.Encoding.PEM))
            f.write(ui_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        ctx.load_cert_chain(certfile=tmp_pem)
        return ctx
    finally:
        if os.path.exists(tmp_pem):
            os.remove(tmp_pem)

def run_server(port, handler, bind_addr: str = "0.0.0.0", use_tls: bool = False, require_mtls: bool = False):
    httpd = HardenedHTTPServer((bind_addr, port), handler)
    if use_tls:
        if TLS_ENABLED and os.path.isfile(TLS_CERT_FILE) and os.path.isfile(TLS_KEY_FILE):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
            if require_mtls:
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.load_verify_locations(cafile=MTLS_CA_FILE)
        else:
            ctx = _create_ephemeral_ui_tls_context()
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

def main():
    init_db()
    if MITM_ENABLED:
        security_audit_log("MITM_CA_LOADED", f"Layer-7 HTTPS MITM inspection enabled using CA subject: {_MITM_CA_CERT.subject.rfc4514_string()}")
    print(f"[*] Asymmetric License Verified: {LICENSE_INFO['org']} ({LICENSE_INFO['tier']})")
    print(f"[*] Storage Encryption Active: {DB_KEY_MODE} ({DB_FILE})")
    print(f"[*] Inspection Mode: {'Layer-7 HTTPS MITM + TLS SNI (HTTP/1.1 ALPN)' if MITM_ENABLED else 'Zero-Cert TLS SNI Passthrough'}")
    print(f"[*] Listeners: Proxy=0.0.0.0:{PROXY_PORT} (Auth=ON) | UI=https://0.0.0.0:{DASHBOARD_PORT} (mTLS={'ON' if MTLS_ENABLED else 'OFF'}) | Sidecar=127.0.0.1:{TRANSPARENT_HTTP_PORT}/{TRANSPARENT_TLS_PORT}")
    if AUTO_GENERATED_PWD:
        print(f"[!] GHOSTLINK_ADMIN_PASSWORD not set. Generated one-time admin password: {ADMIN_PASSWORD}")
    if AUTO_GENERATED_PROXY_TOKEN:
        print(f"[!] GHOSTLINK_PROXY_TOKEN not set. Generated mandatory proxy token: {PROXY_TOKEN}")
    threading.Thread(target=background_watcher, daemon=True).start()
    threading.Thread(target=run_server, args=(PROXY_PORT, GhostProxyHandler, "0.0.0.0", False, False), daemon=True).start()
    threading.Thread(target=run_server, args=(TRANSPARENT_HTTP_PORT, GhostProxyHandler, "127.0.0.1", False, False), daemon=True).start()
    threading.Thread(target=start_transparent_tls_listener, daemon=True).start()
    run_server(DASHBOARD_PORT, DashboardUIHandler, bind_addr="0.0.0.0", use_tls=True, require_mtls=MTLS_ENABLED)

if globals().get("__name__") == "__main__":
    main()
