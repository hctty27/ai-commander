#!/usr/bin/env python3
"""Three-way direct XLSX regression, frozen original + pre-date Rust + candidate."""
import argparse
import base64
import collections
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import statistics
import subprocess
import tempfile
import zipfile
from performance_benchmark import Direct,CLOCK,group_rss,metadata,percentiles,require

HERE=pathlib.Path(__file__).resolve().parent
ROWS=500
SAMPLES=24
MODES=("rust_before","rust_candidate","rust_optimized","upstream_handlers")
COLS=[chr(ord("A")+i) for i in range(24)]
DATE_RE=re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")

def date_value(serial):
    # Actual ExcelJS semantics for integral-day or exact quarter-day values.
    return (datetime.datetime(1899,12,30)+datetime.timedelta(days=serial)).isoformat(timespec="milliseconds")+"Z"

def make_book(root):
    root.mkdir()
    template=json.loads((HERE/"excel_date_fixture.json").read_text())[0]
    require(template["date1904"] is False,"expected 1900 epoch fixture")
    data=base64.b64decode(template["initial"])
    p=root/"mixed-large.xlsx"
    expected_mixed=[]
    expected_plain=[]
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(p,"w") as dst:
        for member in src.infolist():
            body=src.read(member)
            if member.filename in ("xl/worksheets/sheet1.xml","xl/worksheets/sheet2.xml"):
                xml=body.decode()
                rows=[]
                template_row=re.search(r"<row\b.*?</row>",xml).group()
                for r in range(1,ROWS+1):
                    if member.filename.endswith("sheet1.xml"):
                        x=re.sub(r'r="([A-Z]+)1"',lambda m:f'r="{m[1]}{r}"',template_row)
                        x=x.replace('r="1"',f'r="{r}"',1)
                        expected=list(template["read"][0])
                        if r>1:
                            serial=45000+r
                            elapsed=r/4
                            replacements=(
                                (f'<c r="A{r}" s="1"><v>1.5</v></c>',
                                 f'<c r="A{r}" s="1"><v>{elapsed}</v></c>'),
                                (f'<c r="G{r}" s="6"><v>1</v></c>',
                                 f'<c r="G{r}" s="6"><v>{serial}</v></c>'),
                                (f'<c r="S{r}"><v>0</v></c>',
                                 f'<c r="S{r}"><v>{r*17}</v></c>'),
                                (f'<c r="X{r}" s="6" t="b"><v>1</v></c>',
                                 f'<c r="X{r}" s="6" t="b"><v>{r%2}</v></c>'),
                            )
                            for old,new in replacements:
                                require(old in x,"synthetic mixed replacement absent")
                                x=x.replace(old,new,1)
                            expected[0]=date_value(elapsed)
                            expected[6]=date_value(serial)
                            expected[18]=r*17
                            expected[23]=bool(r%2)
                        expected_mixed.append(expected)
                        rows.append(x)
                    else:
                        cells=[]
                        expected=[]
                        for j,c in enumerate(COLS):
                            if j%8==0:
                                cells.append(f'<c r="{c}{r}" t="s"><v>1</v></c>')
                                expected.append("unchanged")
                            elif j%8==1:
                                cells.append(f'<c r="{c}{r}" t="b"><v>{r%2}</v></c>')
                                expected.append(bool(r%2))
                            elif j%8==2:
                                cells.append(f'<c r="{c}{r}"><v>{r*8+j}.5</v></c>')
                                expected.append(r*8+j+.5)
                            else:
                                cells.append(f'<c r="{c}{r}"><v>{r*23+j}</v></c>')
                                expected.append(r*23+j)
                        expected_plain.append(expected)
                        rows.append(f'<row r="{r}" spans="1:24">{"".join(cells)}</row>')
                xml=re.sub(r'<dimension ref="[^"]+"',f'<dimension ref="A1:X{ROWS}"',xml,count=1)
                xml,n=re.subn(r"<sheetData>.*?</sheetData>",lambda _: "<sheetData>"+"".join(rows)+"</sheetData>",xml,count=1)
                require(n==1,"sheetData replacement absent")
                body=xml.encode()
                require(len(body)<1024*1024,"worksheet exceeds shared XML bound")
            dst.writestr(member,body)
    require(p.stat().st_size<1024*1024,"XLSX exceeds shared byte bound")
    p.chmod(0o640)
    return p,expected_mixed,expected_plain

def exact_value(a,b):
    if isinstance(a,bool) or isinstance(b,bool): return type(a) is type(b) and a==b
    if isinstance(a,(int,float)) and isinstance(b,(int,float)): return a==b
    return type(a) is type(b) and a==b

def validate(result, expected, mode, label):
    require(not result.get("isError"),"tool error: "+str(result)[:500])
    items=result.get("content")
    require(isinstance(items,list) and len(items)==1 and items[0].get("type")=="text","unexpected response shape")
    head,sep,body=items[0]["text"].rpartition("\n\n")
    require(sep and head.startswith("[Sheet: "), "missing public sheet read header")
    rows=json.loads(body)
    require(len(rows)==len(expected),"row count mismatch")
    diffs=collections.Counter()
    for i,(actual,oracle) in enumerate(zip(rows,expected)):
        require(len(actual)==len(oracle),"column count mismatch")
        for j,(got,want) in enumerate(zip(actual,oracle)):
            if exact_value(got,want): continue
            # Pre-date Rust can differ only on original date-formatted cells.
            # Non-date values (numeric/text/bool) must remain exact.
            known=(mode=="rust_before" and label!="plain_full" and
                   isinstance(want,str) and DATE_RE.fullmatch(want) and
                   (type(got) in (int,float) or
                    isinstance(got,str) and (DATE_RE.fullmatch(got) or got=="[object Object]")))
            require(known,f"unexpected cell difference {label} {mode} row {i+1} col {COLS[j]}: {got!r} != {want!r}")
            kind="numeric-serial" if type(got) in (int,float) else "formula-zero-object" if got=="[object Object]" else "different-ISO"
            diffs[(COLS[j],kind)]+=1
    return head, [{"column":col,"difference":kind,"count":n} for (col,kind),n in sorted(diffs.items())]

def rss_summary(data):
    return {"median_mib":round(statistics.median(data)/1024,3),"max_sample_mib":round(max(data)/1024,3)}

def main():
    ap=argparse.ArgumentParser()
    for name in ("upstream","bin-dir","compare-bin-dir","candidate-bin-dir","output"):
        ap.add_argument("--"+name,required=True,type=pathlib.Path)
    a=ap.parse_args()
    os.umask(0o077)
    require(os.geteuid()!=0,"unprivileged runner required")
    links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links)==1 and re.match(r"^\d+: lo:",links[0]),"isolated loopback namespace required")
    os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4])
    a.output.mkdir(parents=True,exist_ok=True)
    m=metadata()
    info={k:m[k] for k in ("kernel","machine","cpu_model","affinity","node","rust_target","cache")}
    info.update({"rows_per_sheet":ROWS,"columns_per_sheet":len(COLS),"measurement":"direct device Executor and frozen upstream handler, no WAN",
                 "rounds":4,"samples_per_workload_per_launch":SAMPLES})
    refs={}
    headers={}
    legacy={}
    raw={mode:{} for mode in MODES}
    with tempfile.TemporaryDirectory(prefix="aic-xlsx-date-performance-") as td:
        base=pathlib.Path(td)
        p,mixed,plain=make_book(base/"fixture")
        checksum=hashlib.sha256(p.read_bytes()).hexdigest()
        info.update({"workbook_bytes":p.stat().st_size,"fixture_sha256":checksum})
        cases={
            "mixed_full":({"path":str(p),"range":f"Dates!A1:X{ROWS}","length":ROWS},mixed),
            "plain_full":({"path":str(p),"range":f"Other!A1:X{ROWS}","length":ROWS},plain),
            "mixed_page":({"path":str(p),"range":"Dates!A380:X399","length":20},mixed[379:399]),
        }
        for round_no,order in enumerate((MODES,MODES[1:]+MODES[:1],MODES[2:]+MODES[:2],MODES[3:]+MODES[:3]),1):
            for mode in order:
                directory=(a.compare_bin_dir if mode=="rust_before" else
                           a.candidate_bin_dir if mode=="rust_candidate" else a.bin_dir)
                t=Direct("upstream_handlers" if mode=="upstream_handlers" else "rust_core",
                         p.parent,a.upstream.resolve(),directory.resolve(),base/f"{round_no}-{mode}")
                try:
                    for label,(args,expected) in cases.items():
                        d=raw[mode].setdefault(label,{"service_ns":[],"roundtrip_ns":[],"rss_sample_kib":[]})
                        for i in range(3+SAMPLES):
                            started=CLOCK()
                            result=t.call("read_file",args)
                            elapsed=CLOCK()-started
                            service=t.last_service_ns
                            head,diffs=validate(result,expected,mode,label)
                            if label not in headers: headers[label]=head
                            require(head==headers[label],"public read header differs")
                            if mode=="rust_before":
                                if label in legacy: require(diffs==legacy[label],"legacy mismatch not deterministic")
                                else: legacy[label]=diffs
                            if mode!="rust_before" or label=="plain_full":
                                if label in refs: require(result==refs[label],"full matched MCP response differs")
                                else: refs[label]=result
                            if i>=3:
                                d["service_ns"].append(service)
                                d["roundtrip_ns"].append(elapsed)
                                if (i-3)%4==3: d["rss_sample_kib"].append(group_rss(t.pids))
                        print(f"round={round_no} {mode} {label}: {percentiles(d['service_ns'][-SAMPLES:])}",flush=True)
                    require(hashlib.sha256(p.read_bytes()).hexdigest()==checksum and p.stat().st_mode&0o777==0o640,
                            "read mutated workbook bytes or permissions")
                finally:
                    t.close()
    require(not legacy["plain_full"] and legacy["mixed_full"] and legacy["mixed_page"],
            "expected old-only date discrepancy not observed")
    summary={mode:{label:{"service":percentiles(d["service_ns"]),"roundtrip":percentiles(d["roundtrip_ns"]),
                          "rss":rss_summary(d["rss_sample_kib"])} for label,d in cases.items()}
             for mode,cases in raw.items()}
    info["known_legacy_date_differences"]=legacy
    info["candidate_exact_full_response_parity"]=True
    info["response_json_bytes"]={label:len(json.dumps(r,ensure_ascii=False,separators=(",",":")).encode()) for label,r in refs.items()}
    out={"metadata":info,"targets":summary}
    (a.output/"summary.json").write_text(json.dumps(out,indent=2)+"\n")
    (a.output/"raw.json").write_text(json.dumps({"metadata":info,"targets":raw},indent=2)+"\n")
    print(json.dumps(out,ensure_ascii=False,indent=2),flush=True)
if __name__=="__main__":
    main()
