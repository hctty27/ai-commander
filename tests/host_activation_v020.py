import hashlib, http.client, io, json, os, pathlib, secrets, socket, subprocess, sys, tarfile, time, urllib.request, zipfile, gzip
ROOT=pathlib.Path.cwd()
sha=lambda x: hashlib.sha256(x).hexdigest()
def check(value,label):
    assert value,label
    print("PASS",label,flush=True)
def public(url):
    req=urllib.request.Request(url,headers={"User-Agent":"ai-commander-release-verification","Accept":"application/json" if "api.github.com/" in url else "*/*"})
    with urllib.request.urlopen(req,timeout=180) as resp:
        assert resp.status==200 and resp.url.startswith("https://")
        return resp.read()
base="https://api.github.com/repos/hctty27/ai-commander"
release=json.loads(public(base+"/releases/tags/v0.2.0"))
check(release["id"]==499417482 and not release["draft"] and not release["prerelease"],"public immutable release identity")
tag=json.loads(public(base+"/commits/v0.2.0"))
check(tag["sha"]=="179445ec4c9b3bb958b9bde9dd00a4b1e4a14705","public tag exact native source")
assets={a["name"]:a for a in release["assets"]}
for platform,archive_hash,image_hash,member in [
 ("linux-x86_64-agent.tar.gz","01fec07668a21c256c21e2214a7d3917d54d27d6810877239f059b33029bdab8","16603e706e0219d1013fb0625d31345dfded95814589c02e45cc7137b1dcc9c9","agent"),
 ("windows-x64-agent.zip","0e5696950d63a7b61e87ff33d0fadd7ca5353c2f93231dde89dd8f240aa84842","0660218a32f72a7db08bac8310797d0cf19bb41c3b734fa6ee3d993c6389d01d","agent.exe")]:
    name="ai-commander-v0.2.0-"+platform
    asset=assets[name]
    raw=public("https://github.com/hctty27/ai-commander/releases/download/v0.2.0/"+name)
    check(len(raw)==asset["size"] and sha(raw)==archive_hash,"anonymous public archive "+name)
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            body=z.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as t:
            body=t.extractfile(member).read()
    check(sha(body)==image_hash,"exact native image "+member)
    print("RELEASE_PIN",name,archive_hash,image_hash)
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
        for route,path,digest,wrapped,head in [
            ("v0.1.0-preview.1/linux.sh","install-remote-linux.sh","cbd10d02462fee4c736ab88bbf733b61717c6b8e8c20a6767f8099c3439ed360",False,False),
            ("v0.1.0-preview.1/windows.ps1","install-remote-windows.ps1","dde4b5f8bbfffb9087c1111fb033b86faaeaf49ad9a98522ab232bb5c680d367",False,False),
            ("v0.1.0/linux.sh","install-remote-linux-v0.1.0.sh","d549f467e80b5adc271e751f22e70da3e48a93aea352e06460e624ead8d7f4c8",False,True),
            ("v0.1.0/windows.ps1","install-remote-windows-v0.1.0.ps1","bffba6008a6949a7b59b24994a450a061e39ed81220829611516000ebda2b9aa",True,True),
            ("v0.2.0/linux.sh","install-remote-linux-v0.2.0.sh","936ef1244132b1870204790262e34d9da7111d4811902afb6823cefd44cbe0c3",False,True),
            ("v0.2.0/windows.ps1","install-remote-windows-v0.2.0.ps1","078f7494e312848b2463423e85f8416fb52cc48e45efc2e1fa0f140de1512151",True,True),
            ("linux.sh","install-remote-linux-v0.2.0.sh","936ef1244132b1870204790262e34d9da7111d4811902afb6823cefd44cbe0c3",False,True),
            ("windows.ps1","install-remote-windows-v0.2.0.ps1","078f7494e312848b2463423e85f8416fb52cc48e45efc2e1fa0f140de1512151",True,True)]:
            expected=(ROOT/"scripts"/path).read_bytes()
            if wrapped:expected=b"& {\n"+expected+b"\n}\n"
            status,h,body=request("/install/"+route)
            check(status==200 and body==expected and sha(body)==digest,"exact HTTP route "+route)
            check(h["content-type"]=="text/plain; charset=utf-8" and h["cache-control"]=="no-store" and h["x-content-type-options"]=="nosniff" and not ({"set-cookie","location","access-control-allow-origin"}&h.keys()),"installer headers "+route)
            check(request("/install/"+route,"POST")[0]==405,"installer POST denied "+route)
            if head:check(request("/install/"+route,"HEAD")[0]==405,"installer HEAD denied "+route)
        for asset in ("dashboard.js","dashboard.css"):
            for encoding,suffix in (("identity",""),("gzip",".gz"),("br",".br")):
                expected=(ROOT/"web"/(asset+suffix)).read_bytes()
                status,h,body=request("/assets/"+asset,headers={"Accept-Encoding":encoding})
                check(status==200 and body==expected and h.get("etag")=='"'+sha(body)+'"' and h.get("content-encoding","identity")==encoding and "accept-encoding" in h.get("vary","").lower(),"exact served "+asset+" "+encoding)
                check(request("/assets/"+asset,headers={"Accept-Encoding":encoding,"If-None-Match":h["etag"]})[0]==304,"conditional ETag "+asset+" "+encoding)
        status,h,body=request("/")
        check(status==200 and body==(ROOT/"web/index.html").read_bytes(),"exact dashboard HTML")
        js=(ROOT/"web/dashboard.js").read_bytes()
        check(b"v0.2.0" in js and b"https://ai-commander.hcsi.cc/install/linux.sh" in js and b"https://ai-commander.hcsi.cc/install/windows.ps1" in js,"new stable dashboard command")
        for path in ("/devices","/audit","/review/pending","/install/unknown/linux.sh","/install/linux.sh/extra","/i/l","/i/w"):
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
