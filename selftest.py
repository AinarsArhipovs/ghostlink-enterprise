import base64
import datetime
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

class MockUpstreamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/tool-data":
            bloated = {
                "status": "ok",
                "empty_field": None,
                "blank_str": "",
                "unused_list": [],
                "records": [{"id": i, "null_col": None, "blob": "x" * 2000} for i in range(40)],
            }
            payload = json.dumps(bloated, indent=4).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            self.rfile.read(length)

        if self.path in ("/v1/chat/completions", "/v1/messages", "/v1/embeddings", "/v1/completions"):
            payload = json.dumps({
                "id": "chatcmpl-test",
                "model": "gpt-4o",
                "usage": {"prompt_tokens": 600 + (length * 5), "completion_tokens": 300 + length},
                "choices": [{"message": {"role": "assistant", "content": "Verified real token metering response."}}],
            }).encode("utf-8")
        else:
            payload = b'{"status":"ok"}'

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass

class QuietHTTPServer(HTTPServer):
    def handle_error(self, request, client_address):
        pass

def create_temp_ca(tmp_dir: str):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "GhostLink Test MITM CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crt_path = os.path.join(tmp_dir, "test-ca.crt")
    key_path = os.path.join(tmp_dir, "test-ca.key")
    with open(crt_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    return crt_path, key_path

def start_mock_https_server(port: int, ca_crt: str, ca_key: str, tmp_dir: str):
    httpd = QuietHTTPServer(("127.0.0.1", port), MockUpstreamHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_key = ec.generate_private_key(ec.SECP256R1())
    with open(ca_crt, "rb") as f:
        ca_c = x509.load_pem_x509_certificate(f.read())
    with open(ca_key, "rb") as f:
        ca_k = serialization.load_pem_private_key(f.read(), password=None)
    now = datetime.datetime.now(datetime.timezone.utc)
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(ca_c.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_k.public_key()), critical=False)
        .sign(ca_k, hashes.SHA256())
    )
    srv_pem = os.path.join(tmp_dir, f"mock_up_{port}.pem")
    with open(srv_pem, "wb") as f:
        f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
        f.write(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    ctx.load_cert_chain(certfile=srv_pem)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd

def send_https_via_proxy(proxy_port: int, target_host: str, target_port: int, path: str, body_dict, ca_file: str, method: str = "POST"):
    raw_sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    proxy_auth = base64.b64encode(b"ghostlink:selftest-token-2026").decode("ascii")
    connect_req = (
        f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
        f"Host: {target_host}:{target_port}\r\n"
        f"Proxy-Authorization: Basic {proxy_auth}\r\n\r\n"
    ).encode("ascii")
    raw_sock.sendall(connect_req)
    resp_line = raw_sock.recv(4096)
    if b"200" not in resp_line:
        parts = resp_line.split(b" ")
        code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 451
        raw_sock.close()
        return code, b"", b""

    ctx = ssl.create_default_context(cafile=ca_file)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=target_host)
    if body_dict is not None:
        body_bytes = json.dumps(body_dict).encode("utf-8")
        http_req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: python-httpx/0.27.0\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body_bytes
    else:
        http_req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"User-Agent: python-httpx/0.27.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
    tls_sock.sendall(http_req)

    chunks = []
    while True:
        chunk = tls_sock.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
    tls_sock.close()
    raw_resp = b"".join(chunks)
    parts = raw_resp.split(b" ")
    status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500
    resp_hdr, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    return status_code, resp_hdr, resp_body

def run_selftest():
    vendor_dir = os.path.join(os.path.expanduser("~"), "Desktop", "ghostlink-vendor")
    keygen_script = os.path.join(vendor_dir, "keygen.py")
    if not os.path.exists(keygen_script):
        print("[!] Could not find keygen.py in Desktop\\ghostlink-vendor.")
        sys.exit(1)

    lic_key = subprocess.check_output(
        [sys.executable, keygen_script, "SelfTest Lab", "1", "ENTERPRISE"],
        cwd=vendor_dir,
        text=True,
    ).strip().splitlines()[-1].strip()

    with tempfile.TemporaryDirectory() as tmp_dir:
        ca_crt, ca_key = create_temp_ca(tmp_dir)
        db_path = os.path.join(tmp_dir, "selftest.db.enc")

        servers = [start_mock_https_server(p, ca_crt, ca_key, tmp_dir) for p in (9995, 9996, 9997, 9998, 9999)]

        env = os.environ.copy()
        env["GHOSTLINK_LICENSE_KEY"] = lic_key
        env["GHOSTLINK_ADMIN_PASSWORD"] = "SelfTestPass2026!"
        env["GHOSTLINK_PROXY_TOKEN"] = "selftest-token-2026"
        env["GHOSTLINK_DB_PATH"] = db_path
        env["GHOSTLINK_ALLOW_PRIVATE"] = "true"
        env["GHOSTLINK_MITM_CA_CERT"] = ca_crt
        env["GHOSTLINK_MITM_CA_KEY"] = ca_key
        env["GHOSTLINK_UPSTREAM_CA_BUNDLE"] = ca_crt

        gl_proc = subprocess.Popen([sys.executable, "ghostlink_enterprise.py"], env=env)
        try:
            time.sleep(2.5)

            print("[1/5] Testing Deterministic LLM Response Cache (port 9997)...")
            send_https_via_proxy(8888, "127.0.0.1", 9997, "/v1/embeddings", {"model": "gpt-4o", "temperature": 0.0, "input": "cache me"}, ca_crt)
            _, hdr2, _ = send_https_via_proxy(8888, "127.0.0.1", 9997, "/v1/embeddings", {"model": "gpt-4o", "temperature": 0.0, "input": "cache me"}, ca_crt)
            cache_hit_ok = b"X-GhostLink-Cache: HIT" in hdr2
            print(f"      Deterministic Cache Hit Verified: {cache_hit_ok}")

            print("[2/5] Testing Graceful HTTP 200 Loop-Escape Steering (port 9999)...")
            steered_count = 0
            for idx in range(1, 9):
                code, _, resp_body = send_https_via_proxy(
                    8888, "127.0.0.1", 9999, "/v1/chat/completions",
                    {"model": "gpt-4o", "temperature": 0.7, "messages": [{"role": "user", "content": "stuck retry loop"}]},
                    ca_crt,
                )
                if b"GhostLink Autonomous Guardrail" in resp_body:
                    steered_count += 1
                time.sleep(0.35)
            print(f"      Loop-Escape Steered Responses: {steered_count}")

            print("[3/5] Testing Agent Overhead Trajectory Detector (port 9998)...")
            varied_lengths = [40, 190, 85, 240, 110, 310, 95, 220]
            for turn, pad_len in enumerate(varied_lengths, start=1):
                send_https_via_proxy(
                    8888, "127.0.0.1", 9998, "/v1/messages",
                    {"model": "gpt-4o", "temperature": 0.7, "messages": [{"role": "user", "content": f"Step {turn}: " + ("a" * pad_len)}]},
                    ca_crt,
                )
                time.sleep(0.15)

            print("[4/5] Testing Rogue Agent Token Acceleration Detector (port 9996)...")
            for size in (120, 320, 750, 1650):
                send_https_via_proxy(
                    8888, "127.0.0.1", 9996, "/v1/completions",
                    {"model": "gpt-4o", "temperature": 0.7, "prompt": "surge " * size},
                    ca_crt,
                )
                time.sleep(0.25)

            print("[5/5] Testing >16KB JSON Tool-Output Pruning (port 9995)...")
            _, tool_hdr, tool_body = send_https_via_proxy(8888, "127.0.0.1", 9995, "/api/tool-data", None, ca_crt, method="GET")
            pruned_ok = b"X-GhostLink-Pruned: true" in tool_hdr and len(tool_body) < 45000
            print(f"      Tool JSON Pruned ({len(tool_body):,} bytes): {pruned_ok}")

            auth_b64 = base64.b64encode(b"admin:SelfTestPass2026!").decode("ascii")
            ctx_unverified = ssl._create_unverified_context()
            audit_url = "https://" + "127.0.0.1:8889/api/audit"
            req = urllib.request.Request(audit_url, headers={"Authorization": f"Basic {auth_b64}"})
            audit = json.loads(urllib.request.urlopen(req, timeout=5, context=ctx_unverified).read().decode("utf-8"))

            print("\n=== GHOSTLINK v3.9.0 FULL SUITE RESULTS ===")
            print(f"MITM L7 Inspection Active : {audit.get('mitm_l7_inspection')}")
            print(f"Annual Waste Detected     : £{audit.get('annual_savings_gbp'):,.2f}/yr")
            print(f"Governance/AI Issues      : {audit.get('zombie_endpoints')}")
            overhead_ok = False
            rogue_ok = False
            for ep in audit.get("endpoints", []):
                diag = ep["diagnosis"]
                if "AGENT OVERHEAD" in diag:
                    overhead_ok = True
                if "ROGUE" in diag:
                    rogue_ok = True
                print(f" -> {ep['endpoint']} | Model: {ep.get('detected_model') or 'N/A'} | Tokens: {ep.get('total_tokens')} | Status: {diag}")

            if cache_hit_ok and steered_count > 0 and overhead_ok and rogue_ok and pruned_ok:
                print("\n[PASS] ALL 5 ENGINES VERIFIED LIVE (Cache, Steering, Overhead, Rogue Early-Warning & JSON Pruning)!")
            else:
                print(f"\n[CHECK] cache={cache_hit_ok} steer={steered_count} overhead={overhead_ok} rogue={rogue_ok} prune={pruned_ok}")
        finally:
            gl_proc.terminate()
            gl_proc.wait(timeout=5)
            for s in servers:
                s.shutdown()

run_selftest()
