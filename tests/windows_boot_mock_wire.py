"""STRICTLY TEST MOCK of device wire protocol over isolated loopback HTTP.
Does not import or implement the real relay. Never use outside synthetic CI.
"""
import argparse
import base64
import hashlib
import http.server
import json
import pathlib
import ntpath
import secrets
import struct
import sys
import threading
import time
import uuid


parser = argparse.ArgumentParser()
parser.add_argument("root", type=pathlib.Path)
parser.add_argument("hold", type=pathlib.Path, nargs="?")
parser.add_argument("--shared-formula-fixture", type=pathlib.Path)
arguments = parser.parse_args()
root = arguments.root
hold = arguments.hold
shared_fixture = (
    json.loads(arguments.shared_formula_fixture.read_text(encoding="utf-8"))
    if arguments.shared_formula_fixture else None
)
root.mkdir(parents=True, exist_ok=True)
token = secrets.token_urlsafe(32)
device_id = str(uuid.uuid4())
device_code = secrets.token_urlsafe(32)
expected_challenge = None
stats = {"start": 0, "poll": 0, "ws": 0, "read": 0, "escape": 0, "usage": 0, "shutdown": 0, "revoke": 0, "errors": 0, "metadata": 0, "shared_formulas": 0, "shared_formula_invalid": 0}
guard = threading.Lock()

def count(key):
    with guard:
        stats[key] += 1
        (root / "stats.json").write_text(json.dumps(stats), encoding="utf-8")

class FixtureError(Exception):
    pass

def require(condition, label):
    if not condition:
        raise FixtureError(label)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def out(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def body(self):
        size = int(self.headers["Content-Length"])
        require(0 < size <= 4096, "bounded synthetic request")
        return json.loads(self.rfile.read(size))

    def auth(self):
        require(secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token),
                "synthetic device bearer mismatch")

    def do_POST(self):
        global expected_challenge
        try:
            v = self.body()
            if self.path == "/device/start":
                require(v["name"] == "synthetic-windows-foreground" and len(v["code_challenge"]) == 43, "pair start")
                require(stats["start"] == 0, "unexpected new pairing")
                expected_challenge = v["code_challenge"]
                count("start")
                self.out(200, {"user_code": "SYNTHETIC", "device_code": device_code})
            elif self.path == "/device/poll":
                challenge = base64.urlsafe_b64encode(hashlib.sha256(v["code_verifier"].encode()).digest()).decode().rstrip("=")
                require(v["device_code"] == device_code and challenge == expected_challenge, "pair verifier")
                count("poll")
                self.out(200, {"device_id": device_id, "device_token": token})
            elif self.path == "/device/self-revoke":
                self.auth()
                require(v["device_id"] == device_id, "wrong self-revoke device")
                uuid.UUID(v["request_id"])
                count("revoke")
                # The first receipt is well-formed but deliberately mismatched.
                request_id = str(uuid.uuid4()) if stats["revoke"] == 1 else v["request_id"]
                self.out(200, {"device_id": device_id, "request_id": request_id, "revoked": True})
            else:
                raise ValueError("unexpected mock endpoint")
        except Exception as exc:
            count("errors")
            print("MOCK POST rejected:", type(exc).__name__, str(exc) if isinstance(exc, FixtureError) else "", flush=True)
            self.out(400, {"error": "mock request rejected"})

    def frame(self, opcode, payload):
        n = len(payload)
        require(n < 65536, "fixture output frame bound")
        header = bytes([0x80 | opcode, n]) if n < 126 else bytes([0x80 | opcode, 126]) + struct.pack("!H", n)
        self.wfile.write(header + payload)
        self.wfile.flush()

    def recv(self):
        head = self.rfile.read(2)
        require(len(head) == 2 and head[0] & 0x80 and head[0] & 15 == 1 and head[1] & 0x80, "expected masked text frame")
        n = head[1] & 127
        if n == 126:
            n = struct.unpack("!H", self.rfile.read(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self.rfile.read(8))[0]
        require(0 < n <= 2 * 1024 * 1024, "bounded reply")
        mask = self.rfile.read(4)
        payload = self.rfile.read(n)
        require(len(mask) == 4 and len(payload) == n, "complete reply")
        return json.loads(bytes(v ^ mask[i % 4] for i, v in enumerate(payload)))

    def job_call(self, tool, args):
        ident = str(uuid.uuid4())
        self.frame(1, json.dumps({"id": ident, "tool": tool, "args": args}).encode())
        reply = self.recv()
        require(reply["id"] == ident, "reply ID")
        return reply["result"]

    def do_GET(self):
        try:
            require(self.path == "/agent" and self.headers.get("Upgrade", "").lower() == "websocket", "mock websocket route")
            self.auth()
            require(stats["poll"] == 1, "no confirmed mock pairing")
            material = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(material.encode("ascii")).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.connection.settimeout(15)
            count("ws")
            self.frame(1, json.dumps({"status": "ready", "device_id": device_id}).encode())
            if hold is not None and stats["ws"] == 1:
                # Owned synthetic fixture barrier, only for the installed
                # remote lifetime proof. Default direct-foreground test unchanged.
                hold.with_suffix(".ready").write_text("mock ready", encoding="utf-8")
                deadline = time.monotonic() + 30
                while not hold.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                require(hold.exists(), "mock lifetime barrier deadline")
            if hold is not None and stats["ws"] == 2:
                # Keep actual demand-start task running until admin helper has
                # observed Scheduler Running and parent verifies removal refusal.
                ready = hold.with_suffix(".boot-ready")
                release = hold.with_suffix(".boot-release")
                ready.write_text("paired background task ready", encoding="utf-8")
                deadline = time.monotonic() + 30
                while not release.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                require(release.exists(), "persistent demand-start barrier deadline")
            result = self.job_call("read_file", {"path": "fixture.txt"})
            require(not result.get("isError") and "SYNTHETIC WINDOWS FOREGROUND" in result["content"][0]["text"], "real agent fixture read")
            count("read")
            result = self.job_call("read_file", {"path": "../outside.txt"})
            require(result.get("isError") is True and "OUTSIDE SENTINEL" not in str(result), "real agent outside path rejection")
            count("escape")
            result = self.job_call("get_file_info", {"path": "."})
            require(not result.get("isError"), "real native directory metadata")
            info = result["content"][0]["text"].splitlines()
            require("size: 0" in info and "isDirectory: true" in info and "isFile: false" in info and "permissions: 666" in info, "exact original Windows directory size/permissions")
            count("metadata")
            print("PASS native directory metadata: size 0, permission 666, directory true", flush=True)
            result = self.job_call("get_file_info", {"path": "fixture.txt"})
            require(not result.get("isError"), "real native regular file metadata")
            info = result["content"][0]["text"].splitlines()
            require(f"size: {len(b'SYNTHETIC WINDOWS FOREGROUND')}" in info and "isDirectory: false" in info and "isFile: true" in info, "actual regular file size remains exact")
            count("metadata")
            print("PASS native regular file metadata: actual byte length and file type", flush=True)
            if shared_fixture is not None:
                # Real native foreground agent reads exactly the same
                # synthetic OOXML bytes under both supported suffixes.
                for name in ("shared-fixture.xlsx", "shared-fixture.xlsm", "unicode-shared.xlsx"):
                    for i, (args, expected) in enumerate(zip(shared_fixture["cases"], shared_fixture["original"])):
                        response = self.job_call("read_file", {"path": name, **args})
                        require(not response.get("isError"), "native shared formula read")
                        text = response["content"][0]["text"]
                        actual_path = text.split(" from ", 1)[1].split("]", 1)[0]
                        require(ntpath.basename(actual_path) == name, "native shared formula filename")
                        require(text.replace(actual_path, "<FILE>", 1) == expected,
                                "native shared formula cache/response " + name + " case " + str(i))
                        count("shared_formulas")
                        print("PASS native shared formula original exact " + name + " case " + str(i), flush=True)
                invalid = self.job_call("read_file", {"path":"invalid-shared.xlsx","sheet":"Shared Rect","range":"B2:D4"})
                require(invalid.get("isError") is True and "shared formula" in invalid["content"][0]["text"],
                        "native shared formula invalid membership refusal")
                count("shared_formula_invalid")
                print("PASS native shared formula invalid membership refusal", flush=True)
            result = self.job_call("get_usage_stats", {})
            data = json.loads(result["content"][0]["text"])
            require(data["byTool"]["read_file"]["total"] >= 2, "actual history usage")
            count("usage")
            result = self.job_call("shutdown", {})
            require(not result.get("isError"), "shutdown acknowledgement")
            count("shutdown")
            self.frame(8, struct.pack("!H", 4002))
            self.close_connection = True
        except Exception as exc:
            count("errors")
            print("MOCK WebSocket rejected:", type(exc).__name__, str(exc) if isinstance(exc, FixtureError) else "", flush=True)
            self.close_connection = True

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
# Test-only cleartext loopback avoids changing machine certificate trust.
(root / "ready.json").write_text(json.dumps({"origin": f"http://127.0.0.1:{server.server_address[1]}/"}), encoding="utf-8")
print("MOCK Ready: loopback HTTP only (not real relay)", flush=True)
server.serve_forever()
