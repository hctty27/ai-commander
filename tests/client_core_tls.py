"""Actual loopback HTTPS/WSS client-core trust checks, no device or relay."""
import base64
import hashlib
import http.server
import os
import pathlib
import ssl
import subprocess
import tempfile
import threading

from tls_fixture import ca, leaf

BIN = pathlib.Path(__file__).resolve().parents[1] / "target/debug/examples/client_core_tls_probe"
if os.name == "nt":
    BIN = BIN.with_suffix(".exe")
BODY = b"synthetic client TLS proof"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            material = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(material.encode("ascii")).digest()).decode("ascii")
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", str(len(BODY)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(BODY)
        self.close_connection = True


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


with tempfile.TemporaryDirectory(prefix="aic-client-core-") as td:
    root = pathlib.Path(td)
    trusted, ca_key = ca(root, "synthetic-ca")
    wrong, _ = ca(root, "synthetic-wrong-ca")
    cert, key = leaf(root, trusted, ca_key, "synthetic-ip-only", san="IP:127.0.0.1")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server_port = server.server_address[1]
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    # A final-component file symlink must be refused on both Unix and Windows,
    # not merely a directory. Absence of symlink privilege fails this fixture:
    # it is not counted as verified when a native runner cannot create one.
    linked = root / "linked.pem"
    os.symlink(trusted, linked, target_is_directory=False)
    assert linked.is_symlink()
    malformed = root / "malformed.pem"
    malformed.write_text("this is not a PEM certificate")
    empty = root / "empty.pem"
    empty.write_bytes(b"")
    oversize = root / "oversize.pem"
    oversize.write_bytes(b"x" * (1024 * 1024 + 1))

    def test(mode, host, anchor, success, label):
        env = {**os.environ}
        env.pop("AIC_TLS_CA", None)
        if anchor is not None:
            env["AIC_TLS_CA"] = str(anchor)
        result = subprocess.run([str(BIN), mode, f"{mode}://{host}:{server_port}/"],
                                env=env, capture_output=True, text=True, timeout=10)
        if not success:
            check(mode + " " + label, result.returncode != 0 and BODY.decode() not in result.stdout)
        else:
            check(mode + " " + label, result.returncode == 0 and BODY.decode() in result.stdout)
        # Distinguish actual verifier rejection from connection failure (e.g.
        # localhost resolver selecting an unavailable IPv6 listener).
        error = result.stderr.lower()
        if label == "wrong hostname rejected":
            check(mode + " native verifier reported hostname mismatch",
                  "notvalidforname" in error or "not valid for name" in error)
        if label in ("wrong CA rejected", "untrusted synthetic CA rejected by default"):
            check(mode + " native verifier reported untrusted issuer",
                  "unknownissuer" in error or "unknown issuer" in error)
        if anchor == linked and os.name == "nt":
            check(mode + " explicitly rejected final-component reparse point",
                  "reparse point" in result.stderr)

    try:
        for mode in ("https", "wss"):
            test(mode, "127.0.0.1", trusted, True, "trusted CA accepted")
            test(mode, "127.0.0.1", wrong, False, "wrong CA rejected")
            test(mode, "localhost", trusted, False, "wrong hostname rejected")
            test(mode, "127.0.0.1", None, False, "untrusted synthetic CA rejected by default")
            for path, label in ((linked, "CA symlink rejected"), (malformed, "malformed CA rejected"),
                                (empty, "empty CA rejected"), (oversize, "oversized CA rejected"),
                                (root, "CA directory rejected"), (root / "missing.pem", "missing CA rejected")):
                test(mode, "127.0.0.1", path, False, label)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
