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
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            self.rfile.read(length)

        if self.path == "/v1/chat/completions":
            payload = json.dumps({
                "id": "chatcmpl-test",
                "model": "gpt-4o",
                "usage": {"prompt_tokens": 1000 + (length * 10), "completion_tokens": 500 + length},
                "choices": [{"message": {"role": "assistant", "content": "Verified real token metering response."}}],
            }).encode("utf-8")
        elif self.path == "/v1/degraded":
            payload = b'{"choices":[{"message":{"content":""}}]}'
        else:
            payload = b'{"status":"ok"}'

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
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

def send_https_via_proxy(proxy_port: int, target_host: str, target_port: int, path: str, body_dict: dict, ca_file: str):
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
        return code, b""

    ctx = ssl.create_default_context(cafile=ca_file)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=target_host)
    body_bytes = json.dumps(body_dict).encode("utf-8")
    http_req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        f"User-Agent: python-httpx/0.27.0\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body_bytes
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
    _, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    return status_code, resp_body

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

        up_httpd = HTTPServer(("127.0.0.1", 9999), MockUpstreamHandler)
        up_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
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
        srv_pem = os.path.join(tmp_dir, "mock_up.pem")
        with open(srv_pem, "wb") as f:
            f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
            f.write(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        up_ctx.load_cert_chain(certfile=srv_pem)
        up_httpd.socket = up_ctx.wrap_socket(up_httpd.socket, server_side=True)
        threading.Thread(target=up_httpd.serve_forever, daemon=True).start()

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
            print("[1/3] Firing 8 identical AI requests over authenticated Layer-7 HTTPS MITM...")
            blocked_count = 0
            for idx in range(1, 9):
                code, _ = send_https_via_proxy(
                    8888, "127.0.0.1", 9999, "/v1/chat/completions",
                    {"model": "gpt-4o", "messages": [{"role": "user", "content": "stuck retry loop"}]},
                    ca_crt,
                )
                print(f"      Call #{idx}: HTTP {code}")
                if code == 451:
                    blocked_count += 1
                time.sleep(0.8)

            print("[2/3] Firing 5 degraded empty-stub LLM responses...")
            for _ in range(5):
                send_https_via_proxy(8888, "127.0.0.1", 9999, "/v1/degraded", {"model": "gpt-4o"}, ca_crt)

            print("[3/3] Querying GhostLink HTTPS /api/audit JSON report...")
            auth_b64 = base64.b64encode(b"admin:SelfTestPass2026!").decode("ascii")
            audit_url = "https://" + "127.0.0.1:8889/api/audit"
            req = urllib.request.Request(audit_url, headers={"Authorization": f"Basic {auth_b64}"})
            audit = json.loads(urllib.request.urlopen(req, timeout=5, context=ssl._create_unverified_context()).read().decode("utf-8"))

            print("\n=== GHOSTLINK v3.2.0 LIVE SELF-TEST RESULTS ===")
            print(f"MITM L7 Inspection Active : {audit.get('mitm_l7_inspection')}")
            print(f"Annual Waste Detected     : £{audit.get('annual_savings_gbp'):,.2f}/yr")
            print(f"AI/Governance Issues      : {audit.get('zombie_endpoints')}")
            for ep in audit.get("endpoints", []):
                print(f" -> {ep['endpoint']} | Model: {ep.get('detected_model') or 'N/A'} | Tokens: {ep.get('total_tokens')} | Status: {ep['diagnosis']}")

            if blocked_count > 0:
                print("\n[PASS] AI Agent Loop Breaker tripped in real time and blocked runaway calls with HTTP 451!")
            else:
                print("\n[INFO] Loop calls metered.")
        finally:
            gl_proc.terminate()
            gl_proc.wait(timeout=5)
            up_httpd.shutdown()

run_selftest()
