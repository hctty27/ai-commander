"""Compare exact baseline/candidate and the frozen original's real search handler.
Run unprivileged in a loopback-only Linux namespace, using only synthetic files.
No network, credentials, external relay, or source mutation. Timing excludes
fixture creation, verification, and stop_search; cold means new process, warm FS.
"""
import argparse
import copy
import hashlib
import json
import os
import pathlib
import random
import re
import subprocess
import tempfile
import time

from performance_benchmark import CLOCK, Direct, group_rss, metadata, percentiles, require, text_result

FROZEN = "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
TOKEN = "AIC_BENCH_NEEDLE_9271"
MODES = ("rust_before", "rust_core", "upstream_handlers")
ROW_STATS = ("isComplete", "outcome", "totalResults", "totalMatches", "returnedCount", "hasMoreResults")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture(root):
    cases = {}
    edges = {}
    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        return str(path)
    def args(path, pattern, *, literal=False, case=False, context=0, limit=128):
        return {"path": str(path), "pattern": pattern, "searchType": "content",
                "literalSearch": literal, "ignoreCase": case, "includeHidden": False,
                "earlyTermination": False, "maxResults": limit, "contextLines": context,
                "filePattern": "*.txt", "timeout_ms": 10000}
    def add(name, path, pattern, expected, *, outcome="completed", **kwargs):
        cases[name] = (args(path, pattern, **kwargs), sorted(expected), outcome)
    hit_lines = (101, 2201, 27001, 50000)
    for case in ("positive", "mixed"):
        expected = []
        folder = root / case
        for i in range(12):
            hits = hit_lines if case == "positive" or i % 2 == 0 else ()
            path = folder / f"g{i//4}" / f"{i}.txt"
            put(path, "".join((TOKEN if n in hits else "ordinary 1234567") + "\r\n"
                              for n in range(1, 50001)))
            expected.extend((str(path), n) for n in hits)
        add(case, folder, f"^{TOKEN}\\r?$", expected)
    add("negative", root / "positive", r"^AIC_ABSENT_TOKEN\r?$", [])
    dense = root / "dense" / "input.txt"
    put(dense, (TOKEN + "\n") * 96)
    dense_hits = [(str(dense), n) for n in range(1, 97)]
    add("dense_anchored", dense, f"^{TOKEN}$", dense_hits)
    add("dense_literal_control", dense, TOKEN, dense_hits, literal=True)
    small = root / "small"
    expected = []
    for i in range(400):
        path = small / f"g{i//20}" / f"{i}.txt"
        put(path, "".join((TOKEN if i % 20 == 0 and n == 11 else "ordinary") + "\n"
                          for n in range(1, 21)))
        if i % 20 == 0:
            expected.append((str(path), 11))
    add("small_anchored", small, f"^{TOKEN}$", expected)
    add("small_literal_control", small, TOKEN, expected, literal=True)

    def edge(name, path, value, pattern, hits, *, outcome="completed", **kwargs):
        put(path, value)
        edges[name] = (args(path, pattern, **kwargs), [(str(path), n) for n in hits], outcome)
    for pad in (112, 113):
        path = root / "edges" / f"dense-{pad}.txt"
        data = "\n" * pad + "needle\r\n" * 80
        # Sixteenth match ends on line 128 or 129, both sides of cutoff.
        for limit in (1, 16, 17, 128):
            edge(f"threshold_{pad}_{limit}", path, data, r"^needle\r?$",
                 list(range(pad+1, pad+1+min(limit, 80))),
                 limit=limit, outcome="max_results" if limit < 80 else "completed")
    p = root / "edges" / "mixed-crlf.txt"
    for suffix in ("", "\n"):
        data = "needle\r\n你好\r\nneedle\n\nneedle\r" + suffix
        label = "lf" if suffix else "eof"
        path = p.with_name(label + ".txt")
        edge(f"crlf_optional_{label}", path, data, r"^needle\r?$", [1, 3, 5])
        edge(f"crlf_strict_{label}", path, data, "^needle$", [3])
        edge(f"crlf_context_{label}", path, data, r"^needle\r?$", [1, 3, 5], context=1)
    edge("unicode_case", p.with_name("unicode.txt"),
         "你好\nKelvin\r\nKelvin\n\nKELVIN\r\n", r"^Kelvin\r?$", [2, 3, 5], case=True)
    edge("utf8_bom", p.with_name("bom.txt"), b"\xef\xbb\xbfneedle\nneedle\r\n",
         r"^needle\r?$", [1, 2])
    edge("sparse", p.with_name("sparse.txt"), "needle\n" + "你好\r\n" * 25000 + "needle",
         "^needle$", [1, 25002])
    return cases, edges


def stable(page):
    p = copy.deepcopy(page)
    sid = p["structuredContent"].pop("sessionId")
    for item in p["content"]:
        if item.get("type") == "text":
            item["text"] = re.sub(r"(?m)^Runtime: \d+s$", "Runtime: <normalized>",
                                  item["text"].replace(sid, "<session>"))
    return p


def rows(page):
    return [x for x in text_result(page).split("\n") if x.startswith(("📄 ", "   "))]


def pairs(page):
    result = []
    for row in rows(page):
        if row.startswith("📄 "):
            label, _ = row[2:].split(" - ", 1)
            path, line = label.rsplit(":", 1)
            result.append((path, int(line)))
    return sorted(result)


def stats(page):
    return {key: page["structuredContent"].get(key) for key in ROW_STATS}


def sample(target, definition):
    args, expected, outcome = definition
    start_ns = CLOCK()
    start = target.call("start_search", args)
    text_result(start)
    sid = start["structuredContent"]["sessionId"]
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            page = target.call("get_more_search_results", {"sessionId": sid, "offset": 0, "length": 512})
            if page.get("structuredContent", {}).get("isComplete"):
                elapsed = CLOCK() - start_ns
                require(page["structuredContent"].get("outcome") == outcome, "unexpected search outcome")
                require(pairs(page) == expected, "unexpected fixture match paths/lines")
                require(page["structuredContent"].get("totalMatches") == len(expected), "unexpected match count")
                require(not page["structuredContent"].get("hasMoreResults"), "fixture page was incomplete")
                return elapsed, page
            text_result(page)
            time.sleep(.001)
        raise RuntimeError("search did not complete")
    finally:
        text_result(target.call("stop_search", {"sessionId": sid}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline-bin-dir", type=pathlib.Path, required=True)
    ap.add_argument("--candidate-bin-dir", type=pathlib.Path, required=True)
    ap.add_argument("--upstream", type=pathlib.Path, required=True)
    ap.add_argument("--output", type=pathlib.Path, required=True)
    ap.add_argument("--warm", type=int, default=36)
    ap.add_argument("--cold", type=int, default=3)
    a = ap.parse_args()
    require(a.warm >= 24 and a.cold >= 3, "insufficient sample count")
    require(os.geteuid() != 0, "benchmark requires unprivileged user")
    links = subprocess.check_output(["ip", "-o", "link", "show"], text=True).splitlines()
    require(len(links) == 1 and re.match(r"^\d+: lo:", links[0]), "requires loopback-only network namespace")
    cpus = sorted(os.sched_getaffinity(0))[:4]
    os.sched_setaffinity(0, cpus)
    a.upstream = a.upstream.resolve()
    a.baseline_bin_dir = a.baseline_bin_dir.resolve()
    a.candidate_bin_dir = a.candidate_bin_dir.resolve()
    require(subprocess.check_output(["git", "-C", str(a.upstream), "rev-parse", "HEAD"],
                                    text=True).strip() == FROZEN, "upstream commit mismatch")
    require((a.upstream / "dist/index.js").exists(), "frozen upstream not compiled")
    bins = {"rust_before": a.baseline_bin_dir, "rust_core": a.candidate_bin_dir,
            "upstream_handlers": a.candidate_bin_dir}
    hashes = {mode: digest(bins[mode] / "examples/performance_driver") for mode in MODES[:2]}
    require(len(set(hashes.values())) == 2, "baseline/candidate binary hashes did not differ")
    rng = random.Random(20261225)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="aic-anchored-prefix-") as tmp:
        base = pathlib.Path(tmp)
        root = base / "fixtures"
        cases, edges = fixture(root)
        fixture_hashes = {p: digest(p) for p in root.rglob("*.txt")}
        host = metadata()
        host = {k: host[k] for k in ("kernel", "machine", "cpu_model", "affinity", "node", "ripgrep")}
        report = {"metadata": host, "binary_sha256": hashes, "frozen_upstream": FROZEN,
                  "fixture_files": len(fixture_hashes), "fixture_bytes": sum(p.stat().st_size for p in fixture_hashes),
                  "scope": "real direct handlers on one machine; process-cold with warm filesystem; not WAN",
                  "poll_ms": 1, "warm_samples": a.warm, "cold_samples": a.cold,
                  "edge_cases": len(edges), "warm": {}, "cold": {}, "process_rss_kib": {}}
        reference = {}
        launched = 0
        targets = {}
        def open_target(mode):
            nonlocal launched
            launched += 1
            return Direct(mode, root, a.upstream, bins[mode], base / f"home-{launched}")
        def check(name, mode, page):
            if name not in reference:
                require(mode == "rust_before", "baseline must establish reference")
                reference[name] = page
            old = reference[name]
            if mode != "upstream_handlers":
                require(stable(old) == stable(page), f"baseline/candidate complete page mismatch for {name}")
            else:
                require(stats(old) == stats(page), f"frozen metadata mismatch for {name}")
                require(sorted(rows(old)) == sorted(rows(page)), f"frozen row mismatch for {name}")
        def times(which):
            return {name: {mode: [] for mode in MODES} for name in which}
        warm, cold = times(cases), times(cases)
        try:
            for mode in MODES:
                targets[mode] = open_target(mode)
            for name, definition in {**edges, **cases}.items():
                for mode in MODES:
                    _, page = sample(targets[mode], definition)
                    check(name, mode, page)
                print("PASS reference", name, flush=True)
            for name, definition in cases.items():
                for mode in MODES:
                    _, page = sample(targets[mode], definition)
                    check(name, mode, page)
            for _ in range(a.warm):
                order = [(name, mode) for name in cases for mode in MODES]
                rng.shuffle(order)
                for name, mode in order:
                    ns, page = sample(targets[mode], cases[name])
                    check(name, mode, page)
                    warm[name][mode].append(ns)
            report["process_rss_kib"] = {m: group_rss(t.pids) for m, t in targets.items()}
        finally:
            for t in targets.values():
                t.close()
        for _ in range(a.cold):
            order = [(name, mode) for name in cases for mode in MODES]
            rng.shuffle(order)
            for name, mode in order:
                t = open_target(mode)
                try:
                    ns, page = sample(t, cases[name])
                    check(name, mode, page)
                    cold[name][mode].append(ns)
                finally:
                    t.close()
        require({p: digest(p) for p in root.rglob("*.txt")} == fixture_hashes, "fixture bytes changed")
        report["warm"] = {n: {m: percentiles(v) for m, v in x.items()} for n, x in warm.items()}
        report["cold"] = {n: {m: percentiles(v) for m, v in x.items()} for n, x in cold.items()}
        report["timed_samples"] = sum(len(v) for x in (warm, cold) for case in x.values() for v in case.values())
        a.output.write_text(json.dumps(report, indent=2) + "\n")
        print("ANCHORED PREFIX BENCHMARK " + json.dumps(report, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
