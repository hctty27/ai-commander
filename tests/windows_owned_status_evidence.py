"""Read only fixed synthetic stage records; business gate remains separate."""
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
s=p.read_text(encoding="utf-16" if p.read_bytes().startswith(b"\xff\xfe") else "utf-8-sig",errors="replace")
records={"MODULE":[],"STATUS":[],"BEFORE_JOB_STOP":[]}
for line in s.splitlines():
    for stage in records:
        tag="AIC_TERMINAL_"+stage+" "
        if tag in line:
            raw=line.split(tag,1)[1]
            try: records[stage].append(json.JSONDecoder().raw_decode(raw)[0])
            except ValueError: raise AssertionError("invalid fixed diagnostic JSON") from None
# Separate the real mock verdict from diagnostic completeness. Never convert
# a failed original fixture into successful business acceptance.
business="PASS" if "PASS single-session actual WSS terminal acceptance and exact synthetic cleanup" in s else "FAIL_OR_NOT_VERIFIED"
assert "actual standard-account diagnostic executable matches compiled SHA256" in s
assert len(records["MODULE"])==1,records["MODULE"]
assert records["MODULE"][0]=={"matches_trusted_system_modules":True,"trusted_modules_is_dir":True,"trusted_exe_is_file":True}
status=records["STATUS"]
assert 1<=len(status)<=80,len(status)
assert all(isinstance(r["root_signaled"],bool) and isinstance(r["job_active"],int) and
           isinstance(r["pending_write"],bool) and isinstance(r["readers"],int) and
           len(r["reader_end"])==2 and len(r["raw_bytes"])==2 for r in status)
assert all(r["root_exit"] is None if not r["root_signaled"] else isinstance(r["root_exit"],int) for r in status)
if business!="PASS":
    assert any(r["stage"]=="before_explicit_stop" for r in status), "missing pre-cleanup state"
    assert records["BEFORE_JOB_STOP"], "missing owned stop boundary"
    assert any(r["stage"]=="session_end" for r in status), "missing confirmed cleanup"
summary={"business":business,"diagnostic":"COLLECTED","samples":records}
pathlib.Path(sys.argv[2]).write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
print("DIAGNOSTIC VERDICT",json.dumps(summary,separators=(",",":")))
