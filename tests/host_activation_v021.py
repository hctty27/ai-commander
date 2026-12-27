import hashlib, http.client, json, os, pathlib, secrets, socket, subprocess, sys, time
ROOT=pathlib.Path.cwd()
sha=lambda x: hashlib.sha256(x).hexdigest()
def check(value,label):
    assert value,label
    print("PASS",label,flush=True)
# The v0.2.1 Windows release is published separately. This host build can
# run offline with respect to that release, but the exact approved package
# pins must already be present in the source. Public archive equality is a
# separate mandatory pre-deployment gate, not claimed by this test.
raw_windows=(ROOT/"scripts/install-remote-windows-v0.2.1.ps1").read_bytes()
check(sha(raw_windows)=="5ae5fb7cfdf22170c320ecfa5b4e3eb97613b0e89ee846e69d30020dec4922ea","exact pinned raw Windows v0.2.1 script")
for pin in [
 b"Source='e80b8d880de9a531598e7e0272b1f40383990464'",
 b"ArchiveLength=4833928",
 b"ArchiveSha='d1a93c3591087f236c30d1daca42eb980d48389714db3225005f2e84ec75edf3'",
 b"AgentLength=10830336",
 b"AgentSha='a12864c4caba00a299c555576c0da2023d987ed7455acc08cd6359f8d800d866'",
 b"TrayLength=859648",
 b"TraySha='0172bef1d5448930a3f4b99d01fc71c5b1f639cf8492f9e9959d6d2d3c65507b'",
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
            ("linux.sh","install-remote-linux-v0.2.0.sh","936ef1244132b1870204790262e34d9da7111d4811902afb6823cefd44cbe0c3","raw",True),
            ("v0.2.1/windows.ps1","install-remote-windows-v0.2.1.ps1","2de176c56905834d8359f5ad1a0673dcab88f9c1a85ad0468efa60b89223eeb5","normal",True),
            ("windows.ps1","install-remote-windows-v0.2.1.ps1","2de176c56905834d8359f5ad1a0673dcab88f9c1a85ad0468efa60b89223eeb5","normal",True),
            ("v0.2.1/windows-repair.ps1","install-remote-windows-v0.2.1.ps1","b3c9d4f1ded0fe52ee77b1fabe221b85eb766f90aaf88522b254fa9d3d1b8670","repair",True),
            ("windows-repair.ps1","install-remote-windows-v0.2.1.ps1","b3c9d4f1ded0fe52ee77b1fabe221b85eb766f90aaf88522b254fa9d3d1b8670","repair",True)]:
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
        status,h,body=request("/")
        check(status==200 and body==(ROOT/"web/index.html").read_bytes(),"exact dashboard HTML")
        print("HOST_ASSET","index.html","identity",len(body),sha(body))
        js=(ROOT/"web/dashboard.js").read_bytes()
        check(b"v0.2.0" in js and b"v0.2.1" in js and b"https://ai-commander.hcsi.cc/install/linux.sh" in js and b"https://ai-commander.hcsi.cc/install/windows.ps1" in js,"dashboard separate Windows v0.2.1 and Linux v0.2.0 commands")
        for path in ("/devices","/audit","/review/pending","/install/unknown/linux.sh","/install/v0.2.1/linux.sh","/install/linux.sh/extra","/install/windows-repair.ps1/extra","/mcp","/i/l","/i/w"):
            check(request(path)[0]==401,"unauthenticated denied "+path)
        for path in ("/device/approve","/device/verify"):
            check(request(path,"POST",{"Content-Type":"application/json"},b'{"user_code":"TEST"}')[0]==401,"unauthenticated denied "+path)
        status,h,body=request("/admin/session")
        session=json.loads(body)
        check(status==200 and session["authenticated"] is False and "csrf" not in session,"owner session remains unauthenticated")
    finally:
        process.terminate()
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:process.kill();process.wait()
