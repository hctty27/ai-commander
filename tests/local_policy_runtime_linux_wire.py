"""Real Linux non-root agent against the same synthetic TLS/WSS fixture."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

assert os.geteuid() != 0, "native non-root runner required"
agent = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="aic-policy-wire-") as tmp:
    root = pathlib.Path(tmp)
    for name in ("bin", "first", "second", "third", "outside", "mock"):
        (root/name).mkdir()
    target = root/"bin"/"agent"
    shutil.copy2(agent, target)
    for name, marker in (("first","PRIMARY"),("second","SECONDARY"),("third","THIRD"),("outside","OUTSIDE")):
        (root/name/"fixture.txt").write_text(marker+" SENTINEL\nSECOND LINE\n",encoding="utf-8")
    mutable = root/"second"/"mutable.txt"
    mutable.write_bytes(b"old")
    mutable.chmod(0o640)
    before_stat = mutable.stat()
    mode = before_stat.st_mode & 0o777
    with (root/"mock.log").open("w",encoding="utf-8") as log:
        mock = subprocess.Popen([sys.executable,str(pathlib.Path(__file__).with_name("local_policy_runtime_mock_wire.py")),str(root/"mock"),str(root)],stdout=log,stderr=subprocess.STDOUT)
        try:
            ready = root/"mock"/"ready.json"
            deadline = time.monotonic()+25
            while not ready.exists() and time.monotonic()<deadline:
                assert mock.poll() is None, "mock exited early"
                time.sleep(.2)
            info = json.loads(ready.read_text())
            env = dict(os.environ,AIC_TLS_CA=info["ca"])
            base = [str(target),info["origin"],str(root/"first"),"synthetic-local-policy-runtime","--state-dir",str(root/"state"),"--allow-write"]
            def launch(args):
                result = subprocess.run(args,env=env,capture_output=True,text=True,timeout=90)
                # Do not log pairing/credential values from any diagnostic.
                assert result.returncode == 0, f"agent exit {result.returncode}"
                assert "Device ready" in result.stdout
                return result.stdout
            first = launch(base+["--allow-root-write",str(root/"second"),"--allow-root-read",str(root/"third")])
            assert "Pairing code:" in first
            credential = root/"state"/"credential.json"
            before = hashlib.sha256(credential.read_bytes()).digest()
            assert credential.stat().st_mode & 0o077 == 0
            after_stat = mutable.stat()
            assert mutable.read_bytes() == b"old plus" and after_stat.st_mode & 0o777 == mode
            assert (after_stat.st_uid, after_stat.st_gid) == (before_stat.st_uid, before_stat.st_gid)
            print("PASS actual Linux non-root append retained owner/mode and bytes")
            assert "Pairing code:" not in launch(base)
            assert before == hashlib.sha256(credential.read_bytes()).digest()
            print("PASS actual Linux unchanged credential and no re-pair")
            assert (root/"first"/"primary.txt").read_bytes()==b"PRIMARY WRITE"
            assert (root/"second"/"new.txt").read_bytes()==b"NEW"
            for name in ("denied.txt","IMAGE.PNG","REPORT.PDF","BOOK.XLSX","DOC.DOCX","wrong.txt","new-dir"):
                assert not (root/"second"/name).exists()
            assert not (root/"first"/"wrong.pdf").exists() and not (root/"first"/"moved.txt").exists()
            assert not (root/"third"/"denied.txt").exists() and not (root/"outside"/"denied.txt").exists()
            stats = json.loads((root/"mock"/"stats.json").read_text())
            assert stats == {"start":1,"poll":1,"ws":2,"scope_checks":31,"legacy_checks":4,"shutdown":2,"revoke":0,"errors":0},stats
            print("PASS native Linux actual WSS exact scope and restart counts",stats)
        finally:
            mock.terminate()
            try: mock.wait(timeout=10)
            except subprocess.TimeoutExpired:
                mock.kill()
                mock.wait(timeout=10)
            log.flush()
            print((root/"mock.log").read_text(encoding="utf-8"))
