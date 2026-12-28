#!/usr/bin/env python3
"""Conservative component selection for normal CI; no dependency on git APIs."""
import argparse
from pathlib import Path

ALL = frozenset({"agent", "cloud", "frontend"})


def scope(paths):
    result = set()
    for path in paths:
        if path in ("README.md", "LICENSE") or path.startswith("docs/"):
            continue
        if path.startswith(("agent/docs/", "cloud/docs/")) or path in ("agent/README.md", "cloud/README.md", "agent/LICENSE", "cloud/LICENSE"):
            continue
        if path.startswith("agent/protocol/"):
            result.update(("agent", "cloud"))
        elif path.startswith("agent/"):
            result.add("agent")
        elif path.startswith("cloud/"):
            result.add("cloud")
            if path.startswith(("cloud/frontend/", "cloud/web/", "cloud/assets/", "cloud/tests/dashboard_")):
                result.add("frontend")
        else:
            # Shared, workflow, root, novel or unrecognized changes must not
            # silently skip a component.
            result.update(ALL)
    return frozenset(result)


def self_test():
    cases = [
        ([], set()),
        (["README.md","agent/docs/install.md","cloud/docs/design.md"], set()),
        (["agent/src/lib.rs","agent/Cargo.lock"], {"agent"}),
        (["cloud/src/relay.rs"], {"cloud"}),
        (["cloud/frontend/src/main.ts"], {"cloud","frontend"}),
        (["cloud/web/index.html"], {"cloud","frontend"}),
        (["agent/protocol/src/wire.rs"], {"agent","cloud"}),
        (["agent/src/lib.rs","cloud/frontend/src/main.ts"], ALL),
        ([".github/workflows/ci.yml"], ALL),
        (["unrecognized-path"], ALL),
    ]
    for paths, expected in cases:
        assert scope(paths)==expected,(paths,scope(paths),expected)
    print("PASS component selection (10 cases)")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--paths",type=Path)
    mode.add_argument("--all",action="store_true")
    mode.add_argument("--self-test",action="store_true")
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    if a.all:
        selected=ALL
    else:
        raw=a.paths.read_bytes()
        if raw and not raw.endswith(b"\0"):
            selected=ALL
        else:
            try:
                selected=scope([s.decode("utf-8") for s in raw.split(b"\0") if s])
            except UnicodeDecodeError:
                selected=ALL
    output="".join(f"{k}={str(k in selected).lower()}\n" for k in sorted(ALL))
    print(output,end="")
    if a.output:
        with a.output.open("a",encoding="utf-8") as f:
            f.write(output)


if __name__=="__main__":
    main()
