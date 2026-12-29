"""Disposable Windows CI only: actual signed one-platform Agent handoff fixture.

The fixture injects an ephemeral publisher, fixed loopback HTTPS origin and
inert handoff into an exported (not tracked) Agent. No replacement executable
is run: actual native install/tray lifecycle is tested separately.
"""
import base64
import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import zipfile


def openssl(*args):
    return subprocess.check_output(["openssl", *map(str,args)])


def pin(data):
    return {"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}


def one(text,old,new):
    assert text.count(old)==1,old
    return text.replace(old,new)


def stage(root):
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert root.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve()) and not (root/".git").exists()
    version="v0.3.11";sequence=6291467
    names=("agent.exe","agent-tray.exe","windows-boot-task.ps1","windows-os-user-boot-task.ps1","windows-device-install.md","LICENSE","PREVIEW-NOTES.md","BUILD-INFO.txt")
    files={name:name.encode() for name in names}
    files["SHA256SUMS"]="".join(hashlib.sha256(data).hexdigest()+" *"+name+"\n" for name,data in files.items()).encode()
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name,data in files.items():z.writestr(name,data)
    archive=stream.getvalue()
    manifest_path=root/"public"/"install"/version/"manifest"/"windows"
    package_path=root/"public"/"install"/version/"packages"/f"ai-commander-{version}-windows-x64-agent.zip"
    manifest_path.parent.mkdir(parents=True)
    package_path.parent.mkdir(parents=True)
    package_path.write_bytes(archive)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        secret=Path(tmp)/"key";openssl("genpkey","-algorithm","ED25519","-out",secret)
        public=openssl("pkey","-in",secret,"-pubout","-outform","DER")[-32:]
        t=int(time.time())
        payload=json.dumps({"manifest_version":1,"publisher_key_id":hashlib.sha256(public).hexdigest(),"version":version,"sequence":sequence,
            "published_at":t-10,"expires_at":t+3600,"artifacts":[{"platform":"windows","arch":"x86_64","archive":pin(archive),
            "agent":pin(files["agent.exe"]),"tray":pin(files["agent-tray.exe"]),"boot_helper":pin(files["windows-os-user-boot-task.ps1"])}]},
            separators=(",",":")).encode()
        msg=Path(tmp)/"message";msg.write_bytes(b"AI-COMMANDER/official-release-manifest/v1\0"+payload)
        signature=openssl("pkeyutl","-sign","-rawin","-inkey",secret,"-in",msg)
        encode=lambda v:base64.urlsafe_b64encode(v).rstrip(b"=").decode()
        manifest_path.write_text(json.dumps({"payload":encode(payload),"signature":encode(signature)}))
    (root/"offer.json").write_text(json.dumps({"version":version,"sequence":sequence,"platform":"windows",
        "manifest_sha256":hashlib.sha256(payload).hexdigest(),"archive_sha256":hashlib.sha256(archive).hexdigest()}))
    openssl("req","-newkey","rsa:2048","-nodes","-x509","-days","1","-subj","/CN=localhost",
            "-addext","subjectAltName=DNS:localhost","-addext","basicConstraints=critical,CA:FALSE",
            "-keyout",root/"tls-key.pem","-out",root/"tls-cert.pem")
    path=root/"agent/src/web_update.rs";raw=path.read_text()
    raw=one(raw,"""const POLICY: Option<Policy> = Some(Policy {
    key: PUBLISHER_PUBLIC_KEY,
    sequence_floor: durable_sequence_floor,
    handoff: stage_verified_handoff,
});""","""const POLICY: Option<Policy> = Some(Policy {
    key: EPHEMERAL_PUBLIC_KEY,
    sequence_floor: |_,_| Some(1),
    handoff: |local,pair,permit,release,archive| {
        ensure!(std::env::consts::OS=="windows" && archive.agent==b"agent.exe" && archive.tray.as_deref()==Some(b"agent-tray.exe") && archive.boot_helper.as_deref()==Some(b"windows-os-user-boot-task.ps1"), "wrong Windows package");
        ensure!(permit.intent().device_id==pair.device_id() && release.sequence()==6291467,"wrong exact grant");
        let output=local.cwd().parent().unwrap().join("component-handoff");
        ensure!(!output.exists(),"duplicate handoff");
        std::fs::write(output,permit.intent().request_id.to_string())?;
        Ok(())
    },
});""".replace("EPHEMERAL_PUBLIC_KEY",str(list(public))))
    raw=one(raw,'local.relay_origin() != OFFICIAL_ORIGIN','!local.relay_origin().starts_with("http://127.0.0.1:")')
    raw=one(raw,'{OFFICIAL_ORIGIN}{path}','https://localhost:18444{path}')
    raw=one(raw,'.https_only(true)','.https_only(true).no_proxy().add_root_certificate(reqwest::Certificate::from_pem(include_bytes!("../../tls-cert.pem"))?)')
    path.write_text(raw)


def serve(root):
    # Only two public fixture URLs are ever accepted, with no cookies,
    # credentials, redirects, arbitrary paths or query parameters.
    paths={
        "/install/v0.3.11/manifest/windows":root/"public/install/v0.3.11/manifest/windows",
        "/install/v0.3.11/packages/ai-commander-v0.3.11-windows-x64-agent.zip":root/"public/install/v0.3.11/packages/ai-commander-v0.3.11-windows-x64-agent.zip",
    }
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in paths or self.headers.get("Authorization") or self.headers.get("Cookie"):
                self.send_error(404);return
            body=paths[self.path].read_bytes()
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
            with (root/"downloads.txt").open("a",encoding="utf-8") as log:log.write(self.path+"\n")
        def log_message(self,*args):pass
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(root/"tls-cert.pem"),str(root/"tls-key.pem"))
    server=http.server.ThreadingHTTPServer(("127.0.0.1",18444),Handler)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    (root/"https-ready").write_text("ready")
    server.serve_forever()


if __name__=="__main__":
    assert len(sys.argv)==3 and sys.argv[1] in ("stage","serve")
    root=Path(sys.argv[2]).resolve()
    (stage if sys.argv[1]=="stage" else serve)(root)
