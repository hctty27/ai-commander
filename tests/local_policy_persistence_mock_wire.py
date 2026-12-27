"""STRICTLY TEST MOCK of device wire protocol over loopback TLS.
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
import ssl
import struct
import sys
import threading
import time
import uuid

from tls_fixture import ca, leaf

parser = argparse.ArgumentParser()
parser.add_argument("root", type=pathlib.Path)
parser.add_argument("fixture", type=pathlib.Path)
arguments = parser.parse_args()
root = arguments.root
fixture = arguments.fixture
first, second, third, outside = (fixture / name for name in ("first", "second", "third", "outside"))
state = fixture / "install" / "state"
root.mkdir(parents=True, exist_ok=True)
trusted, ca_key = ca(root, "foreground-synthetic-ca")
cert, key = leaf(root, trusted, ca_key, "foreground-synthetic-leaf")
token = secrets.token_urlsafe(32)
device_id = str(uuid.uuid4())
device_code = secrets.token_urlsafe(32)
expected_challenge = None
stats = {"start": 0, "poll": 0, "ws": 0, "scope_checks": 0, "resume_checks": 0, "shutdown": 0, "revoke": 0, "errors": 0}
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
                require(v["name"] == "synthetic-local-policy-runtime" and len(v["code_challenge"]) == 43, "pair start")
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
            def checked(tool, args, label, success=True, contains=(), excludes=()):
                result = self.job_call(tool, args)
                require((result.get("isError") is not True) == success, label)
                result_text = "\n".join(item.get("text", "") for item in result.get("content", []) if item.get("type") == "text")
                require(all(x in result_text for x in contains), label + " expected text")
                require(all(x not in result_text for x in excludes), label + " unexpected text")
                count("scope_checks" if stats["ws"] == 1 else "resume_checks")
                print("PASS " + label, flush=True)
                return result
            if stats["ws"] == 1:
                checked("read_file", {"path":"fixture.txt"}, "primary relative read", contains=("PRIMARY SENTINEL",))
                checked("read_file", {"path":str(second/"fixture.txt")}, "secondary absolute read", contains=("SECONDARY SENTINEL",))
                checked("read_file", {"path":str(third/"fixture.txt")}, "read-only third root read", contains=("THIRD SENTINEL",))
                checked("list_directory", {"path":str(second),"depth":1}, "secondary listing", contains=("fixture.txt",))
                checked("get_file_info", {"path":str(second/"fixture.txt")}, "secondary native file metadata", contains=("isFile: true",))
                checked("read_multiple_files", {"paths":["fixture.txt",str(second/"fixture.txt"),str(third/"fixture.txt"),str(outside/"fixture.txt")]}, "mixed root batch and outside refusal", contains=("PRIMARY SENTINEL","SECONDARY SENTINEL","THIRD SENTINEL","Error"), excludes=("OUTSIDE SENTINEL",))
                config = checked("get_config", {}, "actual local scope config")["structuredContent"]["config"]
                require(len(config["allowedDirectories"]) == 3, "three effective roots")
                require([entry["writable"] for entry in config["fileRootPermissions"]] == [True, True, False], "per-root writable policy")
                require(config["localPolicyPersistence"] == "protected local launch configuration", "installed policy persistence")
                checked("set_config_value", {"key":"allowedDirectories","value":[]}, "remote policy widening denied", False)
                checked("set_config_value", {"key":"fileReadLineLimit","value":1}, "shared preference update")
                checked("read_file", {"path":str(second/"fixture.txt")}, "secondary shared read limit", contains=("SECONDARY SENTINEL",), excludes=("SECOND LINE",))
                checked("read_file", {"path":"fixture.txt"}, "primary shared read limit", contains=("PRIMARY SENTINEL",), excludes=("SECOND LINE",))
                checked("write_file", {"path":str(second/"mutable.txt"),"mode":"append","content":" plus"}, "secondary ordinary append")
                checked("write_file", {"path":str(second/"new.txt"),"mode":"rewrite","content":"NEW"}, "secondary ordinary create")
                checked("write_file", {"path":"primary.txt","mode":"rewrite","content":"PRIMARY WRITE"}, "primary relative write")
                for path,label in [(third/"denied.txt","read-only root write denied"),(outside/"denied.txt","outside write denied"),(state/"credential.json","credential write denied"),(second/"IMAGE.PNG","uppercase image denied"),(second/"REPORT.PDF","uppercase pdf denied"),(second/"BOOK.XLSX","uppercase spreadsheet denied"),(second/"DOC.DOCX","uppercase document denied")]:
                    checked("write_file", {"path":str(path),"mode":"rewrite","content":"DO NOT WRITE"}, label, False)
                checked("read_file", {"path":str(state/"credential.json")}, "protected credential read denied", False)
                checked("read_file", {"path":"../outside/fixture.txt"}, "relative traversal denied", False)
                checked("move_file", {"source":str(second/"mutable.txt"),"destination":"moved.txt"}, "secondary move denied", False)
                checked("edit_block", {"file_path":str(second/"mutable.txt"),"old_string":"old","new_string":"bad"}, "secondary edit denied", False)
                checked("create_directory", {"path":str(second/"new-dir")}, "secondary mkdir denied", False)
                checked("start_search", {"path":str(second),"pattern":"fixture","searchType":"files"}, "secondary search denied", False)
                checked("write_pdf", {"path":str(second/"ignored.pdf"),"outputPath":"wrong.pdf","content":"must not write"}, "secondary ignored source with primary output denied", False)
                checked("write_pdf", {"path":"wrong.pdf","content":"must not write","options":{"basedir":str(second)}}, "secondary nested PDF basedir denied", False)
                checked("edit_block", {"file_path":"primary.txt","old_string":"PRIMARY WRITE","new_string":"WRONG","options":{"outputPath":str(second/"wrong.txt")}}, "secondary nested edit output denied", False)
                checked("start_process", {"command":"echo not-approved"}, "existing exact command policy denied", False)
            elif stats["ws"] == 2:
                checked("read_file", {"path":"fixture.txt"}, "installed resume primary read", contains=("PRIMARY SENTINEL",))
                checked("read_file", {"path":str(second/"fixture.txt")}, "installed resume secondary read", contains=("SECONDARY SENTINEL",))
                checked("read_file", {"path":str(third/"fixture.txt")}, "installed resume read-only root", contains=("THIRD SENTINEL",))
                checked("write_file", {"path":str(second/"resumed.txt"),"mode":"rewrite","content":"RESUMED"}, "installed resume secondary write")
                checked("write_file", {"path":str(third/"denied.txt"),"mode":"rewrite","content":"bad"}, "installed resume read-only write denied", False)
                checked("read_file", {"path":str(outside/"fixture.txt")}, "installed resume outside denied", False)
                config = checked("get_config", {}, "installed resume persistent config")["structuredContent"]["config"]
                require(len(config["allowedDirectories"]) == 3 and config["localPolicyPersistence"] == "protected local launch configuration", "installed resume same explicit scope")
                require([entry["writable"] for entry in config["fileRootPermissions"]] == [True, True, False], "installed resume per-root policy")
            else:
                raise FixtureError("unexpected extra connection")
            result = self.job_call("shutdown", {})
            require(not result.get("isError"), "shutdown acknowledgement")
            count("shutdown")
            self.frame(8, struct.pack("!H", 4002))
            self.close_connection = True
        except Exception as exc:
            count("errors")
            print("MOCK WebSocket rejected:", type(exc).__name__, str(exc) if isinstance(exc, FixtureError) else "", flush=True)
            # A fixture assertion is terminal, not a transport retry. The
            # exact errors==0 verdict still fails the proof if this is used.
            try:
                self.frame(8, struct.pack("!H", 1008))
            except OSError:
                pass
            self.close_connection = True

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
(root / "ready.json").write_text(json.dumps({"origin": f"https://127.0.0.1:{server.server_address[1]}/", "ca": str(trusted)}), encoding="utf-8")
print("MOCK Ready: loopback TLS only (not real relay)", flush=True)
server.serve_forever()
