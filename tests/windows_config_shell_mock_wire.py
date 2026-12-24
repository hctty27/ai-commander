"""STRICTLY TEST MOCK of device wire protocol over loopback TLS.
Does not import or implement the real relay. Never use outside synthetic CI.
"""
import base64
import hashlib
import http.server
import json
import pathlib
import re
import secrets
import ssl
import struct
import sys
import threading
import time
import uuid

from tls_fixture import ca, leaf

root = pathlib.Path(sys.argv[1])
hold = pathlib.Path(sys.argv[2]) if len(sys.argv) == 3 else None
root.mkdir(parents=True, exist_ok=True)
trusted, ca_key = ca(root, "foreground-synthetic-ca")
cert, key = leaf(root, trusted, ca_key, "foreground-synthetic-leaf")
token = secrets.token_urlsafe(32)
device_id = str(uuid.uuid4())
device_code = secrets.token_urlsafe(32)
expected_challenge = None
stats = {"start": 0, "poll": 0, "ws": 0, "read": 0, "escape": 0, "usage": 0, "shutdown": 0, "revoke": 0, "errors": 0, "metadata": 0, "config": 0, "start_owned": 0, "denied": 0, "preference": 0}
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
        ready = False
        try:
            require(self.path == "/agent" and self.headers.get("Upgrade", "").lower() == "websocket", "mock websocket route")
            self.auth()
            require(stats["poll"] == 1, "no confirmed mock pairing")
            require(stats["ws"] == 0, "single diagnostic session only; no repeated approved start")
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
            ready = True
            if hold is not None and stats["ws"] == 1:
                # Owned synthetic fixture barrier, only for the installed
                # remote lifetime proof. Default direct-foreground test unchanged.
                hold.with_suffix(".ready").write_text("mock ready", encoding="utf-8")
                deadline = time.monotonic() + 30
                while not hold.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                require(hold.exists(), "mock lifetime barrier deadline")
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

            def check_config():
                result = self.job_call("get_config", {})
                require(not result.get("isError"), "get_config success")
                structured = result["structuredContent"]
                config = structured["config"]
                require(config["defaultShell"] == "powershell.exe" and
                        config["systemInfo"]["defaultShell"] == "powershell.exe" and
                        config["systemInfo"]["platformName"] == "Windows" and
                        config["systemInfo"]["isWindows"] is True and
                        structured["uiHints"]["availableShells"] == ["powershell.exe"],
                        "truthful Windows shell and UI hints")
                entry = next(e for e in structured["entries"] if e["key"] == "defaultShell")
                require(entry["value"] == "powershell.exe" and entry["editable"] is False,
                        "default shell remains local policy")
                require(json.loads(result["content"][0]["text"].split("Current configuration:\n",1)[1]) == config,
                        "actual text and structured config match")
                require(config["fileWriteEnabled"] is False and config["processAllowlistEnabled"] is True,
                        "unchanged local opt-in policy")
                count("config")
                print("PASS actual native get_config defaultShell, systemInfo, uiHints, read-only entry and text agree", flush=True)
            check_config()
            denied = self.job_call("set_config_value", {"key":"defaultShell","value":"cmd.exe"})
            require(denied.get("isError") is True, "remote default shell remains read-only")
            count("denied")
            updated = self.job_call("set_config_value", {"key":"fileReadLineLimit","value":1000})
            require(not updated.get("isError") and
                    json.loads(updated["content"][0]["text"].split("Updated configuration:\n",1)[1])["defaultShell"] == "powershell.exe",
                    "successful ordinary preference update contains actual shell")
            count("preference")
            check_config()
            command = "Write-Output 'AIC_CONFIG_SHELL_OK'"
            denied = self.job_call("start_process", {"command":"Write-Output 'AIC_NOT_APPROVED'"})
            require(denied.get("isError") is True, "unapproved exact command refused")
            count("denied")
            denied = self.job_call("start_process", {"command":command,"shell":"cmd.exe"})
            require(denied.get("isError") is True, "unsupported explicit shell refused")
            count("denied")
            def evidence(label, value):
                # Fixed synthetic command and response only, never auth headers or tokens.
                print("OBS " + label + " " + re.sub(r"[A-Za-z0-9_-]{40,}", "[redacted]", json.dumps(value, ensure_ascii=True)), flush=True)
            started = self.job_call("start_process", {"command":command,"timeout_ms":3000})
            evidence("exact synthetic implicit start", started)
            require(not started.get("isError") and started["structuredContent"]["shell"] == "powershell.exe",
                    "implicit start uses advertised actual shell")
            pid = started["structuredContent"]["pid"]
            require(isinstance(pid,int) and pid>0, "owned process ID")
            initial_marker = "AIC_CONFIG_SHELL_OK" in started["content"][0]["text"]
            retained_marker = False
            exit_code = None
            output = None
            polls = 0
            deadline = time.monotonic()+8
            while time.monotonic()<deadline:
                output = self.job_call("read_process_output", {"pid":pid,"offset":-10,"length":10,"timeout_ms":100})
                polls += 1
                if polls == 1:
                    evidence("first raw read_process_output", output)
                text = output["content"][0]["text"]
                if not output.get("isError"):
                    retained_marker |= "AIC_CONFIG_SHELL_OK" in text
                    match = re.search(r"exit code (\d+)", text)
                    if match:
                        exit_code = int(match.group(1))
                    if exit_code is not None and (exit_code != 0 or retained_marker):
                        break
                time.sleep(0.05)
            evidence("last raw read_process_output", output)
            print(json.dumps({"observation":"actual terminal acceptance","polls":polls,"initial_marker":initial_marker,"retained_marker":retained_marker,"exit_code":exit_code}),flush=True)
            require(retained_marker and exit_code == 0,
                    "implicit native owned PowerShell did not finish with exact retained marker and actual exit zero")
            count("start_owned")
            print("PASS actual implicit native PowerShell command completed exit code 0; unsupported shell and unapproved command refused",flush=True)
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
            # Do not re-run a failed start on a reconnect. Ask the actual
            # agent to shut down and clean its owned session, then close.
            if ready:
                try:
                    result = self.job_call("shutdown", {})
                    print("OBS failed acceptance actual shutdown acknowledged=" + str(not result.get("isError")),flush=True)
                    if not result.get("isError"):
                        count("shutdown")
                    self.frame(8, struct.pack("!H", 4002))
                except Exception as shutdown_error:
                    print("OBS failed acceptance shutdown unavailable: " + type(shutdown_error).__name__,flush=True)
            self.close_connection = True

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
(root / "ready.json").write_text(json.dumps({"origin": f"https://127.0.0.1:{server.server_address[1]}/", "ca": str(trusted)}), encoding="utf-8")
print("MOCK Ready: loopback TLS only (not real relay)", flush=True)
server.serve_forever()
