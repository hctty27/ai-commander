#!/usr/bin/env python3
"""Separate paired supplemental direct-handler benchmark; synthetic files only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import zipfile

from performance_benchmark import CLOCK, Pipe, env_for, metadata, percentiles, require

HERE=Path(__file__).resolve().parent
MODES=("rust_core","upstream_handlers")
ROUND_ORDER=(MODES,tuple(reversed(MODES)),MODES,tuple(reversed(MODES)))
MUTATION_COUNT=40
EXCEL_COUNT=30
def digest(data):
    return hashlib.sha256(data).hexdigest()

def xlsx_fixture(path):
    # 64 x 12 unstyled numeric cells (selected range 32 x 12), written
    # via Python ZIP only. No formulas, shared/external links or network.
    rows=[]
    expected=[]
    for row in range(1,65):
        values=[]
        for col in range(1,13):
            ref=chr(64+col)+str(row)
            value=700000+row*100+col
            values.append(f'<c r="{ref}"><v>{value}</v></c>')
            if row<=32: expected.append(str(value))
        rows.append(f'<row r="{row}">{"".join(values)}</row>')
    content_types="""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"""
    rels="""<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""
    workbook="""<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"""
    workbook_rels="""<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"""
    sheet=f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1:L64"/><sheetData>{"".join(rows)}</sheetData></worksheet>'
    with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
        for p,data in [("[Content_Types].xml",content_types),("_rels/.rels",rels),
                       ("xl/workbook.xml",workbook),("xl/_rels/workbook.xml.rels",workbook_rels),("xl/worksheets/sheet1.xml",sheet)]:
            z.writestr(p,data)
    return expected

def cases(root,group):
    if group=="excel":
        path=root/"dense.xlsx"
        expected=xlsx_fixture(path)
        return {"excel_numeric_range_32x12":(path,"read_file",
            {"path":str(path),"sheet":"Data","range":"A1:L32"},None,path.read_bytes(),expected,EXCEL_COUNT)}
    old="".join(f"synthetic row {i:02d} value {i*3:03d}\n" for i in range(32))
    new="".join(f"rewritten row {i:02d} value {i*7:03d}\n" for i in range(32))
    append="".join(f"appended row {i:02d} synthetic\n" for i in range(8))
    before_line="synthetic row 10 value 030"
    after_line="synthetic row 10 value changed"
    rw=root/"rewrite.txt";ap=root/"append.txt";ed=root/"edit.txt"
    return {
        "rewrite_32_lines":(rw,"write_file",{"path":str(rw),"mode":"rewrite","content":new},old.encode(),new.encode(),None,MUTATION_COUNT),
        "append_8_lines_to_32":(ap,"write_file",{"path":str(ap),"mode":"append","content":append},old.encode(),(old+append).encode(),None,MUTATION_COUNT),
        "edit_unique_line_32_lines":(ed,"edit_block",{"file_path":str(ed),"old_string":before_line,"new_string":after_line},
            old.encode(),old.replace(before_line,after_line).encode(),None,MUTATION_COUNT),
    }

def one(proc,case):
    path,name,args,before,expected,excel_values,_=case
    if before is not None:
        # Setup and final verification are excluded from timing; every
        # invocation begins with exactly the same file bytes and mode.
        path.write_bytes(before)
        path.chmod(0o640)
    start=CLOCK()
    proc.send({"name":name,"args":args})
    wrapper=json.loads(proc.line(30))
    elapsed=CLOCK()-start
    r=wrapper["result"]
    require(isinstance(r,dict) and not r.get("isError"),"tool refusal: "+str(r)[:500])
    require(r.get("content") and all(b.get("type")=="text" for b in r["content"]),"unexpected response blocks")
    text="\n".join(b["text"] for b in r["content"])
    require(bool(text),"empty tool output")
    after=path.read_bytes()
    require(after==expected,"fixture byte mismatch: "+digest(after)+" expected "+digest(expected))
    if before is not None:
        require("successfully" in text.lower(),"mutation did not report success")
        require(path.stat().st_mode & 0o777==0o640,"mutation mode changed")
    if excel_values is not None:
        tokens=set(re.findall(r"\b\d{6}\b",text))
        require(set(excel_values)<=tokens,"incomplete Excel selected cells")
        require(not any(703300< int(t)<=706412 for t in tokens),"Excel selected output includes unselected rows")
    # Compare exact public content and structured metadata, treating omitted
    # isError and false as equivalent success. Exclude rather than normalize
    # mismatched outputs. Service time is retained separately from client RTT.
    wire={"content":r["content"],"structuredContent":r.get("structuredContent"),"isError":bool(r.get("isError"))}
    wire_sha=digest(json.dumps(wire,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode())
    return elapsed,wrapper["service_ns"],wire_sha,digest(after)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--group",required=True,choices=("mutation","excel"))
    p.add_argument("--upstream",required=True,type=Path)
    p.add_argument("--bin-dir",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    require(os.geteuid()!=0,"unprivileged benchmark required")
    links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links)==1 and re.match(r"^\d+: lo:",links[0]),"isolated no-egress namespace required")
    os.umask(0o077)
    os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4])
    upstream,bin_dir,output=(p.resolve() for p in (args.upstream,args.bin_dir,args.output))
    output.mkdir(parents=True,exist_ok=True)
    report={"metadata":metadata(),"group":args.group,"rounds":len(ROUND_ORDER),"targets":{},"comparison":{}}
    with tempfile.TemporaryDirectory(prefix="aic-perf-extra-") as td:
        base=Path(td).resolve();root=base/"fixture";root.mkdir()
        plan=cases(root,args.group)
        for round_no,order in enumerate(ROUND_ORDER,1):
            for mode in order:
                home=base/f"{round_no}-{mode}"
                argv=[bin_dir/"examples"/"performance_current_mutation",root] if mode=="rust_core" else ["node",HERE/"performance_current_mutation_upstream.mjs",root,upstream]
                proc=Pipe(argv,home,env_for(home))
                try:
                    require(json.loads(proc.line(75))=={"ready":True},"extra driver startup failed")
                    target=report["targets"].setdefault(mode,{})
                    for label,case in plan.items():
                        row=target.setdefault(label,{"rtt_ns":[],"service_ns":[],"wire_sha":[],"final_sha":[],"errors":[]})
                        try:
                            # Three untimed successful calls. Lazy readiness
                            # errors are not silently retried or counted.
                            for _ in range(3):one(proc,case)
                            for _ in range(case[-1]):
                                wall,service,wire,final=one(proc,case)
                                row["rtt_ns"].append(wall);row["service_ns"].append(service)
                                row["wire_sha"].append(wire);row["final_sha"].append(final)
                        except Exception as error:
                            # This category/launch is excluded, never reported
                            # as a successful latency sample. Other completed
                            # groups remain independently available.
                            row["errors"].append(f"round {round_no}: {error}")
                            print(f"EXCLUDED {mode} {label}: {error}",flush=True)
                        else:
                            print(f"PASS {mode} {label} round={round_no}",flush=True)
                finally:
                    proc.close()
        for label,case in plan.items():
            rust=report["targets"]["rust_core"][label]
            original=report["targets"]["upstream_handlers"][label]
            n=len(ROUND_ORDER)*case[-1]
            paired=(not rust["errors"] and not original["errors"]
                    and len(rust["rtt_ns"])==len(original["rtt_ns"])==n
                    and len(set(rust["wire_sha"]+original["wire_sha"]))==1
                    and len(set(rust["final_sha"]+original["final_sha"]))==1)
            if paired:
                mr,mo=percentiles(rust["rtt_ns"]),percentiles(original["rtt_ns"])
                report["comparison"][label]={"status":"paired_equal_public_wire_and_final_bytes","rust":mr,"original":mo,
                    "rust_service":percentiles(rust["service_ns"]),"original_service":percentiles(original["service_ns"]),
                    "rust_over_original_p50":round(statistics.median(rust["rtt_ns"])/statistics.median(original["rtt_ns"]),5),
                    "wire_sha":rust["wire_sha"][0],"final_sha":rust["final_sha"][0]}
            else:
                report["comparison"][label]={"status":"excluded_not_matched","rust_samples":len(rust["rtt_ns"]),
                    "original_samples":len(original["rtt_ns"]),"rust_errors":rust["errors"],"original_errors":original["errors"],
                    "rust_unique_wire_sha":sorted(set(rust["wire_sha"])),"original_unique_wire_sha":sorted(set(original["wire_sha"]))}
    (output/"raw.json").write_text(json.dumps(report,indent=2)+"\n")
    summary={k:v for k,v in report.items() if k!="targets"}
    (output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print("EXTRA BENCHMARK SUMMARY "+json.dumps(summary,separators=(",",":")),flush=True)
    # An unmatched category is explicitly excluded, while paired categories
    # and the separately validated baseline remain available.
if __name__=="__main__":main()
