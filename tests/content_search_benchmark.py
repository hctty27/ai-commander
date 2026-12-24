#!/usr/bin/env python3
"""Paired synthetic content search improvement experiment, direct handlers only."""
import argparse
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
from performance_benchmark import Direct, CLOCK, TOKEN, make_fixture, metadata, percentiles, require, text_result

def search(target, args, expected):
    start = target.call("start_search", args)
    text_result(start)
    sid = start["structuredContent"]["sessionId"]
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            page = target.call("get_more_search_results", {"sessionId":sid,"offset":0,"length":128})
            t = text_result(page)
            m = page.get("structuredContent") or {}
            if m.get("isComplete"):
                require(m.get("outcome") == "completed", f"not completed: {m}")
                require(m.get("totalResults") == len(expected) and m.get("returnedCount") == len(expected),
                        f"count mismatch: {m}; expected {len(expected)}")
                # The upstream and Rust format both include absolute path:line.
                # Use a digit boundary to avoid accepting e.g. line 1 for line 10.
                for path, line in expected:
                    require(re.search(re.escape(str(path)) + ":" + str(line) + r"(?!\d)", t) is not None,
                        f"missing exact match position: {path}:{line}")
                return
            time.sleep(.003)
        raise RuntimeError("search did not finish")
    finally:
        text_result(target.call("stop_search", {"sessionId":sid}))

def cases(root):
    corpus, _, _, _, hits, _ = make_fixture(root)
    nsmall = [(path, 97) for path in hits]
    large = root / "large"
    large.mkdir()
    hits = []
    for i in range(12):
        d = large / f"layer-{i//4}" / f"region-{i%2}"
        d.mkdir(exist_ok=True, parents=True)
        p = d / f"record-{i}.txt"
        # ~920 KiB/file, safely under Rust's 1 MiB file limit. Every
        # large file has four distinct sparse matches, including CRLF.
        lines = ["ordinary 1234567\r\n"] * 50000
        for j in (100, 2200, 27000, 49999):
            lines[j] = TOKEN + "\r\n"
            hits.append((p, j+1))
        p.write_bytes("".join(lines).encode("utf-8"))
        require(p.stat().st_size < 1024*1024, "large fixture exceeds common limit")
    # Dense case stays below the shared cap and exercises adaptive fallback.
    dense = root/"dense"
    dense.mkdir()
    p = dense / "dense.txt"
    p.write_bytes((TOKEN+"\n").encode()*96)
    densehits = [(p, i) for i in range(1,97)]
    result = {}
    def put(label, folder, pattern, literal, expected):
        result[label] = ({"path":str(folder), "pattern":pattern, "searchType":"content",
           "literalSearch":literal,"ignoreCase":False,"includeHidden":False,
           "earlyTermination":False,"maxResults":128,"contextLines":0,
           "filePattern":"*.txt","timeout_ms":10000}, expected)
    put("small_literal_2000", corpus, TOKEN, True, nsmall)
    put("small_default_2000", corpus, TOKEN, False, nsmall)
    put("large_sparse_literal_12", large, TOKEN, True, hits)
    put("large_sparse_default_12", large, TOKEN, False, hits)
    put("large_anchored_regex_12", large, "^"+TOKEN+r"\r?$", False, hits)
    put("dense_literal_96", dense, TOKEN, True, densehits)
    for p in root.rglob("*.txt"):
        p.read_bytes()
    return result

def main():
    parser = argparse.ArgumentParser()
    for name in ("upstream", "bin-dir", "compare-bin-dir", "output"):
        parser.add_argument("--"+name, required=True, type=pathlib.Path)
    a = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() != 0, "unprivileged runner required")
    links = subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links) == 1 and re.match(r"^\d+: lo:",links[0]) is not None, "isolated loopback namespace required")
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    modes = ("rust_before", "rust_core", "upstream_handlers")
    raw = {mode:{} for mode in modes}
    info = metadata()
    info.update({"workloads":6,"searches_per_workload_per_launch":12,"rounds":3,
                 "fixture_large_files":12,"fixture_large_lines_per_file":50000,
                 "fixture_large_sparse_matches_per_file":4,
                 "measurement":"direct authorized device Executor vs frozen original handlers; no WAN"})
    with tempfile.TemporaryDirectory(prefix="aic-content-performance-") as td:
        root = pathlib.Path(td)/"fixture"
        workloads = cases(root)
        info["fixture_bytes"] = sum(p.stat().st_size for p in root.rglob("*.txt"))
        for round_no, order in enumerate((modes, modes[::-1], modes[1:]+modes[:1]),1):
            for mode in order:
                target = Direct(mode, root, a.upstream.resolve(), (
                    a.compare_bin_dir if mode=="rust_before" else a.bin_dir).resolve(),
                    root.parent/f"{round_no}-{mode}")
                try:
                    print(f"RUN {round_no} {mode}", flush=True)
                    for name,(args,expected) in workloads.items():
                        for _ in range(2): search(target,args,expected)
                        seq = raw[mode].setdefault(name,[])
                        for _ in range(12):
                            started=CLOCK()
                            search(target,args,expected)
                            seq.append(CLOCK()-started)
                        print(f"  {name}: {percentiles(seq[-12:])}", flush=True)
                finally:
                    target.close()
    a.output.mkdir(parents=True, exist_ok=True)
    summary = {mode:{case:percentiles(xs) for case,xs in data.items()} for mode,data in raw.items()}
    (a.output/"raw.json").write_text(json.dumps({"metadata":info,"samples_ns":raw},indent=2)+"\n")
    (a.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    report = ["# Direct content search (synthetic)","\n",f"{info['cpu_model']}; CPUs {info['affinity']}; n=36 per mode/workload.",
        "| workload | previous p50/p95 ms | candidate p50/p95 ms | frozen upstream p50/p95 ms |","|---|---:|---:|---:|"]
    for case in raw[modes[0]]:
        report.append("| "+case+" | "+" | ".join(f"{summary[m][case]['p50_ms']} / {summary[m][case]['p95_ms']}" for m in modes)+" |")
    text = "\n".join(report)+"\n"
    (a.output/"summary.md").write_text(text)
    print(text,flush=True)
if __name__=="__main__":
    main()
