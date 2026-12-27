"""Native non-root installed local policy proof against synthetic loopback WSS."""
import hashlib,json,os,pathlib,shlex,shutil,subprocess,sys,tempfile,time
assert os.geteuid()!=0,"native non-root runner required"
source = pathlib.Path(sys.argv[1]).resolve()
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory(prefix="aic-persistent-policy-") as tmp:
    root=pathlib.Path(tmp)
    for name in ("bin","first","second","third","outside","mock"): (root/name).mkdir()
    agent=root/"bin"/"agent"; shutil.copy2(source,agent)
    newer=root/"bin"/"agent-next"; shutil.copy2(source,newer)
    with newer.open("ab") as f: f.write(b"\nAIC SYNTHETIC VERIFIED ARTIFACT TRAILER\n")
    old_sha,new_sha=digest(agent),digest(newer); assert old_sha!=new_sha
    for name,marker in (("first","PRIMARY"),("second","SECONDARY"),("third","THIRD"),("outside","OUTSIDE")):
        (root/name/"fixture.txt").write_text(marker+" SENTINEL\nSECOND LINE\n",encoding="utf-8")
    mutable=root/"second"/"mutable.txt"; mutable.write_bytes(b"old"); mutable.chmod(0o640)
    before_stat=mutable.stat()
    prefix=root/"install"; installed=prefix/"agent"; launch=prefix/"launch.json"; credential=prefix/"state"/"credential.json"
    with (root/"mock.log").open("w",encoding="utf-8") as log:
        mock=subprocess.Popen([sys.executable,str(pathlib.Path(__file__).with_name("local_policy_persistence_mock_wire.py")),str(root/"mock"),str(root)],stdout=log,stderr=subprocess.STDOUT)
        try:
            ready=root/"mock"/"ready.json"; deadline=time.monotonic()+25
            while not ready.exists() and time.monotonic()<deadline:
                assert mock.poll() is None; time.sleep(.2)
            info=json.loads(ready.read_text()); env=dict(os.environ,AIC_TLS_CA=info["ca"])
            def run(args,ok=True,expected=None):
                result=subprocess.run([str(x) for x in args],env=env,capture_output=True,text=True,timeout=90)
                assert (result.returncode==0)==ok, f"unexpected native exit {result.returncode}: {expected}"
                out=result.stdout+"\n"+result.stderr
                if expected: assert expected in out,expected
                return result.stdout
            def install_args(binary,sha,where,extra=()):
                return [binary,"install","--prefix",where,"--sha256",sha,"--relay",info["origin"],"--root",root/"first","--name","synthetic-local-policy-runtime","--allow-write",*extra]
            grants=["--allow-root-write",root/"second","--allow-root-read",root/"third"]
            invalid=root/"invalid"
            run(install_args(agent,old_sha,invalid,["--allow-root-read",root/"first"]),False,"overlap")
            assert not invalid.exists()
            print("PASS invalid scope no installation prefix or enabled agent")
            legacy=root/"legacy"
            run(install_args(agent,old_sha,legacy),expected="Verified agent installed")
            v1={"version":1,"relay":info["origin"],"root":str(root/"first"),"name":"synthetic-local-policy-runtime","sha256":old_sha,"allow_write":True,"allow_remote_https":False,"commands":[]}
            assert (legacy/"launch.json").read_bytes()==json.dumps(v1,ensure_ascii=False,indent=2).encode()
            run([agent,"uninstall","--prefix",legacy])
            print("PASS actual published historic v1 launch bytes identical")
            run(install_args(agent,old_sha,prefix,grants),expected="Verified agent installed")
            original_bytes=launch.read_bytes(); original=json.loads(original_bytes)
            assert original=={**v1,"version":2,"additional_roots":[{"path":str(root/"second"),"writable":True},{"path":str(root/"third"),"writable":False}]}
            assert launch.stat().st_mode & 0o077 == 0 and not credential.exists()
            run([installed,"remote","--resume-only","--prefix",prefix],False,"existing valid device credential")
            assert not credential.exists() and not (root/"mock"/"stats.json").exists()
            print("PASS v2 resume before pair denied without network")
            output=run([installed,"remote"],expected="Device ready"); assert "Pairing code:" in output
            before=digest(credential); after_stat=mutable.stat()
            assert mutable.read_bytes()==b"old plus" and (after_stat.st_uid,after_stat.st_gid,after_stat.st_mode&0o777)==(before_stat.st_uid,before_stat.st_gid,before_stat.st_mode&0o777)
            assert (root/"first"/"primary.txt").read_bytes()==b"PRIMARY WRITE"
            print("PASS native Linux installed scope and exact owner/mode append")
            # Synthetic journal-only crash state in this fresh private fixture.
            journal=prefix/".upgrade.json"; journal.write_text(json.dumps({"old":original,"new_sha256":new_sha}),encoding="utf-8"); journal.chmod(0o600)
            run([installed,"remote","--resume-only","--prefix",prefix],False,"interrupted upgrade")
            run([agent,"upgrade","--prefix",prefix,"--sha256",old_sha],False,"same verified artifact")
            assert launch.read_bytes()==original_bytes and digest(installed)==old_sha and digest(credential)==before and journal.exists()
            run([newer,"upgrade","--prefix",prefix,"--sha256",new_sha,"--from-sha256",old_sha],expected="Local authorization and state retained")
            expected={**original,"sha256":new_sha}
            assert json.loads(launch.read_bytes())==expected and digest(installed)==new_sha and digest(credential)==before and not journal.exists()
            print("PASS journal-only recovery, wrong checksum refused and v2 upgrade preserves policy")
            unit=run([installed,"service","--system","--prefix",prefix])
            action=shlex.split(next(line.split("=",1)[1] for line in unit.splitlines() if line.startswith("ExecStart=")))
            assert action==[str(installed),"remote","--resume-only","--prefix",str(prefix)] and "User="+str(os.geteuid()) in unit
            assert "Pairing code:" not in run(action,expected="Device ready")
            assert digest(credential)==before and (root/"second"/"resumed.txt").read_bytes()==b"RESUMED"
            print("PASS actual native generated resume-only action unchanged credential persistent grants")
            missing=root/"second-missing"; (root/"second").rename(missing)
            run(action,False); run([installed,"service","--system","--prefix",prefix],False)
            run([installed,"remote","--logout","--prefix",prefix],False,"remote logout receipt mismatch")
            assert digest(credential)==before
            run([installed,"remote","--logout","--prefix",prefix],expected="saved credential removed")
            assert not credential.exists()
            missing.rename(root/"second")
            run(action,False,"existing valid device credential")
            print("PASS missing extra root fails resume, exact confirmed logout remains possible; no re-pair")
            run([newer,"uninstall","--prefix",prefix]); assert not installed.exists() and launch.exists()
            run(install_args(newer,new_sha,prefix,["--reinstall"]),False,"exactly the same")
            assert json.loads(launch.read_bytes())==expected and not installed.exists()
            run(install_args(newer,new_sha,prefix,grants+["--reinstall"]),expected="Verified agent installed")
            assert digest(installed)==new_sha and json.loads(launch.read_bytes())==expected
            print("PASS v2 identical reinstall only; different scope refused")
            stats=json.loads((root/"mock"/"stats.json").read_text())
            assert stats=={"start":1,"poll":1,"ws":2,"scope_checks":31,"resume_checks":7,"shutdown":2,"revoke":2,"errors":0},stats
            print("PASS native installed Linux v2 exact WSS lifecycle counts",stats)
        finally:
            mock.terminate()
            try: mock.wait(timeout=10)
            except subprocess.TimeoutExpired: mock.kill(); mock.wait(timeout=10)
            log.flush(); print((root/"mock.log").read_text(encoding="utf-8"))
