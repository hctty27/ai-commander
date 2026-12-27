import hashlib, http.client, json, os, pathlib, secrets, socket, subprocess, sys, time
ROOT=pathlib.Path.cwd()
sha=lambda x: hashlib.sha256(x).hexdigest()
def check(value,label):
    assert value,label
    print("PASS",label,flush=True)
# Device release archive hashes are pinned by the independent package proof.
# This host must embed exactly those scripts and all previous immutable routes.
# Anonymous public-asset equality is a separate mandatory gate before live.
raw_linux=(ROOT/"scripts/install-remote-linux-v0.2.2.sh").read_bytes()
raw_windows=(ROOT/"scripts/install-remote-windows-v0.2.2.ps1").read_bytes()
check(sha(raw_linux)=="d29a024622760cf5f1c62b4898a271154ca7bf2197dfd2078a6641778bb81fc9","exact pinned raw Linux v0.2.2 script")
check(sha(raw_windows)=="34cb377bb6b9f6e3198dfafaebf64be0e83d2bcd9a9d53df3b6f27585c0c244d","exact pinned raw Windows v0.2.2 script")
for pin in [
 b"version=v0.2.2",
 b"archive_sha=23ad5b372c6d0d97f24812feafde8682dfeb97bbbc66057a1f6f724a2915415c",
 b"agent_sha=f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52",
 b"native_scope=4",b"native_activation=1",b"native_background=1",b"native_linux_root=1"]:
    check(raw_linux.count(pin)==1,"exact approved Linux pin "+pin.split(b"=")[0].decode())
for pin in [
 b"Source='5037e9666329ebcdab5c7eeacf1aabb5396ebec3'",
 b"ArchiveLength=4933777",
 b"ArchiveSha='4bfc0dabd173a51a3132161345eb6bd2192978303a616ee96fcb46ccf62f6785'",
 b"AgentLength=10930688",
 b"AgentSha='3cc20d732b4ffe1550b40b574af0bad9bbb7770d36d10abd6d5a9fa5cb956e48'",
 b"TrayLength=906752",
 b"TraySha='4d9fc1631765d940f63f261c348ef620b31e7e2f3875fce987c4cf4e64be0c2d'",
 b"OsUserBootHelperSha='3fd1f4e3bf36e2baf3fb8e89649c97ed2b9e605bdc455ce3ae0b94a50884904d'",
 b"ActiveForeground=$true",b"TrayLifecycle=$true",b"BootLifecycle=$true",b"OsUserUpgrade=$true"]:
    check(raw_windows.count(pin)==1,"exact approved Windows pin "+pin.split(b"=")[0].decode())
with socket.socket() as s:
    s.bind(("127.0.0.1",0));port=s.getsockname()[1]
env={k:v for k,v in os.environ.items() if not k.startswith("AIC_")}
env["AIC_TEST_OWNER_TOKEN"]=secrets.token_urlsafe(40)
with open(os.environ["RUNNER_TEMP"]+"/activation-server.log","wb") as log:
    process=subprocess.Popen([sys.argv[1],f"127.0.0.1:{port}"],env=env,stdout=log,stderr=log)
    def request(path,method="GET",headers=None,body=None):
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
        try:
            c.request(method,path,body=body,headers=headers or {})
            r=c.getresponse()
            return r.status,{k.lower():v for k,v in r.getheaders()},r.read()
        finally:c.close()
    try:
        for i in range(100):
            if process.poll() is not None:raise RuntimeError("server exited")
            try:
                if request("/")[0]==200:break
            except OSError:pass
            time.sleep(.1)
        else:raise RuntimeError("server readiness timeout")
        for route,path,digest,wrapper,head in [
            ("v0.1.0-preview.1/linux.sh","install-remote-linux.sh","cbd10d02462fee4c736ab88bbf733b61717c6b8e8c20a6767f8099c3439ed360","raw",False),
            ("v0.1.0-preview.1/windows.ps1","install-remote-windows.ps1","dde4b5f8bbfffb9087c1111fb033b86faaeaf49ad9a98522ab232bb5c680d367","raw",False),
            ("v0.1.0/linux.sh","install-remote-linux-v0.1.0.sh","d549f467e80b5adc271e751f22e70da3e48a93aea352e06460e624ead8d7f4c8","raw",True),
            ("v0.1.0/windows.ps1","install-remote-windows-v0.1.0.ps1","bffba6008a6949a7b59b24994a450a061e39ed81220829611516000ebda2b9aa","normal",True),
            ("v0.2.0/linux.sh","install-remote-linux-v0.2.0.sh","936ef1244132b1870204790262e34d9da7111d4811902afb6823cefd44cbe0c3","raw",True),
            ("v0.2.0/windows.ps1","install-remote-windows-v0.2.0.ps1","078f7494e312848b2463423e85f8416fb52cc48e45efc2e1fa0f140de1512151","normal",True),
            ("linux.sh","install-remote-linux-v0.2.2.sh","d29a024622760cf5f1c62b4898a271154ca7bf2197dfd2078a6641778bb81fc9","raw",True),
            ("v0.2.2/linux.sh","install-remote-linux-v0.2.2.sh","d29a024622760cf5f1c62b4898a271154ca7bf2197dfd2078a6641778bb81fc9","raw",True),
            ("v0.2.1/windows.ps1","install-remote-windows-v0.2.1.ps1","2de176c56905834d8359f5ad1a0673dcab88f9c1a85ad0468efa60b89223eeb5","normal",True),
            ("windows.ps1","install-remote-windows-v0.2.2.ps1","55a54e5988fbef00b5aaec57dcee7854c8df60ad5f353f933b9cb2b7dd68dcf3","normal",True),
            ("v0.2.2/windows.ps1","install-remote-windows-v0.2.2.ps1","55a54e5988fbef00b5aaec57dcee7854c8df60ad5f353f933b9cb2b7dd68dcf3","normal",True),
            ("v0.2.1/windows-repair.ps1","install-remote-windows-v0.2.1.ps1","b3c9d4f1ded0fe52ee77b1fabe221b85eb766f90aaf88522b254fa9d3d1b8670","repair",True),
            ("windows-repair.ps1","install-remote-windows-v0.2.2.ps1","47f144f8daba4bb0a8500778541b724d6c68810b6cc26a5127a8a7e97210a1a1","repair",True),
            ("v0.2.2/windows-repair.ps1","install-remote-windows-v0.2.2.ps1","47f144f8daba4bb0a8500778541b724d6c68810b6cc26a5127a8a7e97210a1a1","repair",True)]:
            expected=(ROOT/"scripts"/path).read_bytes()
            if wrapper=="normal":expected=b"& {\n"+expected+b"\n}\n"
            if wrapper=="repair":expected=b"& {\n"+expected+b"\n} -RepairStartup\n"
            status,h,body=request("/install/"+route)
            check(status==200 and body==expected and sha(body)==digest,"exact HTTP route "+route)
            check(h["content-type"]=="text/plain; charset=utf-8" and h["cache-control"]=="no-store" and h["x-content-type-options"]=="nosniff" and not ({"set-cookie","location","access-control-allow-origin"}&h.keys()),"installer headers "+route)
            check(request("/install/"+route,"POST")[0]==405,"installer POST denied "+route)
            if head:check(request("/install/"+route,"HEAD")[0]==405,"installer HEAD denied "+route)
            print("HOST_ROUTE",route,len(body),sha(body))
        for asset in ("dashboard.js","dashboard.css"):
            for encoding,suffix in (("identity",""),("gzip",".gz"),("br",".br")):
                expected=(ROOT/"web"/(asset+suffix)).read_bytes()
                status,h,body=request("/assets/"+asset,headers={"Accept-Encoding":encoding})
                check(status==200 and body==expected and h.get("etag")=='"'+sha(body)+'"' and h.get("content-encoding","identity")==encoding and "accept-encoding" in h.get("vary","").lower(),"exact served "+asset+" "+encoding)
                check(request("/assets/"+asset,headers={"Accept-Encoding":encoding,"If-None-Match":h["etag"]})[0]==304,"conditional ETag "+asset+" "+encoding)
                print("HOST_ASSET",asset,encoding,len(body),sha(body))
        for route,path,mime in [
            ("commander-icon.svg","assets/ai-commander.svg","image/svg+xml"),
            ("theme-init.js","web/theme-init.js","text/javascript; charset=utf-8")]:
            status,h,body=request("/assets/"+route)
            check(status==200 and body==(ROOT/path).read_bytes() and h.get("content-type")==mime and h.get("cache-control")=="no-store" and h.get("x-content-type-options")=="nosniff" and "content-security-policy" in h and not ({"set-cookie","location","access-control-allow-origin"}&h.keys()),"exact public brand/theme asset "+route)
            check(request("/assets/"+route,"POST")[0]==405,"brand/theme POST refused "+route)
            print("HOST_ASSET",route,"identity",len(body),sha(body))
        status,h,body=request("/")
        check(status==200 and body==(ROOT/"web/index.html").read_bytes() and b'assets/commander-icon.svg' in body and body.index(b'/assets/theme-init.js')<body.index(b'/assets/dashboard.css'),"exact dashboard HTML and early theme entry")
        print("HOST_ASSET","index.html","identity",len(body),sha(body))
        js=(ROOT/"web/dashboard.js").read_bytes()
        check(b"v0.2.2" in js and b"https://ai-commander.hcsi.cc/install/linux.sh" in js and b"https://ai-commander.hcsi.cc/install/windows.ps1" in js,"dashboard exact approved v0.2.2 commands")
        for path in ("/devices","/audit","/review/pending","/install/unknown/linux.sh","/install/v0.2.1/linux.sh","/install/linux.sh/extra","/install/windows-repair.ps1/extra","/install/v0.2.2/linux.sh/extra","/install/v0.2.2/windows.ps1/extra","/install/v0.2.2/windows-repair.ps1/extra","/mcp","/i/l","/i/w"):
            check(request(path)[0]==401,"unauthenticated denied "+path)
        for path in ("/device/approve","/device/verify"):
            check(request(path,"POST",{"Content-Type":"application/json"},b'{"user_code":"TEST"}')[0]==401,"unauthenticated denied "+path)
        # The test-owner fixture can authenticate its existing management
        # scope, but cannot enroll a full root or ordinary OAuth-bound device
        # without the signed owner/OAuth issuer and persistent authorization.
        owner={"Authorization":"Bearer "+env["AIC_TEST_OWNER_TOKEN"]}
        check(request("/devices",headers=owner)[0]==200 and json.loads(request("/devices",headers=owner)[2])==[],"authenticated test owner list remains private and empty")
        for mode in ("full_current_account_v1","full_linux_root_v1"):
            payload=json.dumps({"name":"host-proof","code_challenge":"A"*43,"requested_access":mode}).encode()
            hs={"Content-Type":"application/json"}
            check(request("/device/start","POST",hs,payload)[0]==503,"full pairing requires signed owner and persistent issuer "+mode)
        status,h,body=request("/admin/session")
        session=json.loads(body)
        check(status==200 and session["authenticated"] is False and "csrf" not in session,"owner session remains unauthenticated")
    finally:
        process.terminate()
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:process.kill();process.wait()
