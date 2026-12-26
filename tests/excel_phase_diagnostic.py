#!/usr/bin/env python3
"""Synthetic exact-stage43 internal phase diagnostic, NOT production timing.
Actual locked native relay and frozen original are oracles; only the separate
optimized Rust test binary has cfg(test) clocks, never the worker.
"""
import argparse, json, os, pathlib, subprocess, tempfile
from excel_mcp_performance import Original, fixture, pairs, sha, warm_excel, normalize
from excel_direct_diagnostic import CountedRelay
from excel_read_archive_reuse import guard_fixture, snapshot
from performance_benchmark import percentiles
import statistics

def main():
    assert os.geteuid() != 0
    p = argparse.ArgumentParser()
    for arg in ("bin", "upstream", "test-bin", "out"):
        p.add_argument("--"+arg, type=pathlib.Path, required=True)
    a = p.parse_args()
    bins, upstream, binary, out = (v.resolve() for v in (a.bin, a.upstream, a.test_bin, a.out))
    assert subprocess.check_output(["git","-C",str(upstream),"rev-parse","HEAD"],text=True).strip() == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
    with tempfile.TemporaryDirectory(prefix="aic-excel-phase-lab-") as td:
        lab = pathlib.Path(td).resolve()
        root = lab/"allowed"
        fixture(root, upstream, lab)
        guards = guard_fixture(root, lab)
        initial = snapshot(list(root.iterdir())+[guards["outside"]])
        cases = []
        engines = []
        try:
            native = CountedRelay(root,bins,lab/"native-home")
            engines.append(native)
            original = Original(root,upstream,lab/"original-home")
            engines.append(original)
            warm_excel(root,original,native)
            for name,(tool,args) in pairs(root).items():
                if tool != "read_file":
                    continue
                expected = native.call(tool,args)
                frozen = original.call(tool,args)
                assert normalize(expected,tool,{}, {}) == normalize(frozen,tool,{}, {}),name
                assert not expected.get("isError"),name
                cases.append({"name":name,"args":args,"expected":expected,"measure":True})
                print("PASS actual stable worker matches frozen original",name,flush=True)
            assert len(cases)==12
            shapes = [
                ("bad-workbook-root",{"sheet":"No such sheet","range":"?"},"invalid workbook root"),
                ("duplicate-part",{"sheet":"No such sheet","range":"?"},"text outside XML root"),
                ("unsafe-part",{"sheet":"No such sheet","range":"?"},"unsafe ZIP entry name"),
                ("bad-rel-root",{"sheet":"No such sheet","range":"?"},'Sheet "No such sheet" not found'),
                ("bad-rel-root",{"sheet":"Data 1","range":"?"},"invalid workbook relationships"),
                ("bad-first-sheet",{"sheet":"No such sheet","range":"?"},'Sheet "No such sheet" not found'),
                ("bad-first-sheet",{"sheet":"Data 1","range":"?"},"invalid worksheet root"),
                ("ordered-invalid",{"sheet":"Data 3","range":"?"},"worksheet physical extent exceeds preview cell limit"),
                ("late-duplicate-cell",{"sheet":"Data 5","range":"?"},"mislocated or duplicate worksheet cell"),
                ("late-large-xml",{"sheet":"Data 5","range":"?"},"invalid or oversized DOCX XML"),
                ("bad-styles-root",{"sheet":"Data 1","range":"?"},"invalid Excel cell"),
                ("bad-styles-root",{"sheet":"Data 1","offset":999999},None),
                ("bad-styles-root",{"sheet":"Data 1"},"invalid Excel styles root"),
                ("late-root",{"sheet":"Data 1","offset":999999},None),
                ("late-root",{"sheet":"Data 5","offset":999999},"invalid worksheet root"),
                ("empty-workbook",{},None),
            ]
            for i,(name,opts,marker) in enumerate(shapes):
                args={"path":str(guards[name]),**opts}
                raw=native.call("read_file",args)
                text=raw["content"][0]["text"]
                if marker is not None:
                    assert raw.get("isError") and marker in text,(name,opts,raw)
                else:
                    assert not raw.get("isError"),(name,opts,raw)
                cases.append({"name":f"shape-{i}-{name}","args":args,"expected":raw,"measure":False})
            # Additional actual prior refusals never enter the in-memory test
            # when the worker rejects file identity, path or byte length.
            extra={"link-part":"unsupported symlink or encrypted DOCX part",
                   "expanded-limit":"expanded DOCX exceeds limit",
                   "entry-limit":"DOCX contains too many ZIP entries",
                   "invalid":"invalid Zip archive: Could not find EOCD",
                   "outside":"path outside allowedDirectories:",
                   "alias":"a path led outside of the filesystem",
                   "dangling":"No such file or directory",
                   "fifo":"requires a regular file",
                   "oversized":"file exceeds bounded read size"}
            for name,marker in extra.items():
                args={"path":str(guards[name])}
                raw=native.call("read_file",args)
                assert raw.get("isError") and marker in raw["content"][0]["text"],(name,raw)
                assert "SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN" not in json.dumps(raw)
                if name in ("link-part","expanded-limit","entry-limit","invalid"):
                    cases.append({"name":"guard-"+name,"args":args,"expected":raw,"measure":False})
                print("PASS actual native guard",name,flush=True)
        finally:
            for engine in reversed(engines): engine.close()
        manifest=lab/"manifest.json"
        manifest.write_text(json.dumps({"cases":cases},ensure_ascii=False))
        proc=subprocess.run([str(binary),"--exact","excel_read::phase_diagnostic::phase_diagnostic","--ignored","--nocapture","--test-threads=1"],
            env={**os.environ,"AIC_EXCEL_PHASE_MANIFEST":str(manifest)},text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
        lines=proc.stdout.splitlines()
        for line in lines:
            if not line.startswith("EXCEL_PHASE_DIAGNOSTIC "):
                print(line,flush=True)
        assert proc.returncode==0 and "1 passed" in proc.stdout
        reports=[json.loads(line.split(" ",1)[1]) for line in lines if line.startswith("EXCEL_PHASE_DIAGNOSTIC ")]
        assert len(reports)==1 and len(reports[0])==12
        data=reports[0]; summary={}
        for name,rows in data.items():
            assert len(rows)==24
            phases=[dict(row["phases_ns"]) for row in rows]
            for row,phase in zip(rows,phases):
                assert all(v>=0 for v in phase.values()) and sum(phase.values())<=row["profiled_wall_ns"]
            summary[name]={"plain_wall_ns":percentiles([r["plain_wall_ns"] for r in rows]),
                "profiled_wall_ns":percentiles([r["profiled_wall_ns"] for r in rows]),
                "paired_median_profiled_over_plain":statistics.median(r["profiled_wall_ns"]/r["plain_wall_ns"] for r in rows),
                "phase_ns":{k:percentiles([ph[k] for ph in phases]) for k in phases[0]},
                "median_layout_share_profiled":statistics.median(ph["layout"]/r["profiled_wall_ns"] for ph,r in zip(phases,rows))}
            print("EXCEL_PHASE_SUMMARY",name,json.dumps(summary[name]),flush=True)
        assert initial==snapshot(list(root.iterdir())+[guards["outside"]])
        print("PASS all fixture identity, bytes, mode, mtime unchanged",flush=True)
        out.write_text(json.dumps({"scope":"internal optimized cfg(test) timing; not production worker speed","samples":24,
            "agent_sha256":sha(bins/"agent"),"server_sha256":sha(bins/"server"),"test_bin_sha256":sha(binary),"summary":summary,"raw":data},indent=2))
if __name__=="__main__": main()
