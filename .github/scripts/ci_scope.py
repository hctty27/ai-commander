#!/usr/bin/env python3
"""Conservative component selection for normal CI; no dependency on git APIs."""
import argparse
from pathlib import Path

ALL = frozenset({"agent-linux", "agent-windows", "cloud", "frontend"})


def scope(paths):
    result = set()
    for path in paths:
        if path in ("README.md", "LICENSE") or path.startswith("docs/"):
            continue
        if path.startswith(("agent/docs/", "cloud/docs/")) or path in ("agent/README.md", "cloud/README.md", "agent/LICENSE", "cloud/LICENSE"):
            continue
        if path.startswith("agent/protocol/"):
            result.update(("agent-linux", "agent-windows", "cloud"))
        elif path == "agent/releases/linux.version":
            result.add("agent-linux")
        elif path == "agent/releases/windows.version":
            result.add("agent-windows")
        elif path.startswith(".github/actions/windows-read-benchmark/"):
            # This explicitly isolated action only builds/tests the Windows
            # candidate against a signed published Windows release.
            result.add("agent-windows")
        elif path.startswith("agent/"):
            # Only explicitly target-gated modules/fixtures and the platform
            # version files are scoped to one OS; all unknown/shared native
            # code, manifests and dependencies run both Agent jobs.
            name = path.rsplit("/", 1)[-1]
            if path.startswith("agent/src/bin/agent_tray/") or name in (
                "agent_tray.rs", "agent_state_windows.rs", "agent_state_windows_case_rename.rs",
                "agent_state_windows_install.rs", "agent_state_windows_text.rs", "os_user_path_windows.rs",
                "os_user_windows_write.rs",
            ) or path.startswith(("agent/tests/windows_", "agent/scripts/windows-")):
                result.add("agent-windows")
            elif name in ("linux_update.rs", "agent_state_unix.rs", "os_user_path_unix.rs") or path.startswith("agent/tests/linux_"):
                result.add("agent-linux")
            else:
                result.update(("agent-linux", "agent-windows"))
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
        (["agent/src/lib.rs","agent/Cargo.lock"], {"agent-linux", "agent-windows"}),
        (["cloud/src/relay.rs"], {"cloud"}),
        (["cloud/frontend/src/main.ts"], {"cloud","frontend"}),
        (["cloud/web/index.html"], {"cloud","frontend"}),
        (["agent/protocol/src/wire.rs"], {"agent-linux","agent-windows","cloud"}),
        (["agent/src/lib.rs","cloud/frontend/src/main.ts"], ALL),
        ([".github/workflows/ci.yml"], ALL),
        (["unrecognized-path"], ALL),
        (["agent/releases/linux.version"], {"agent-linux"}),
        (["agent/releases/windows.version"], {"agent-windows"}),
        ([".github/actions/windows-read-benchmark/action.yml"], {"agent-windows"}),
        ([".github/actions/windows-read-benchmark/prepare.py"], {"agent-windows"}),
        (["agent/tests/windows_mcp_benchmark.py"], {"agent-windows"}),
        (["agent/tests/windows_local_stdio_native_standard_account.ps1"], {"agent-windows"}),
        (["agent/src/os_user_path_windows.rs"], {"agent-windows"}),
        (["agent/src/os_user_file_kernel.rs"], {"agent-linux", "agent-windows"}),
        ([".github/actions/unknown/action.yml"], ALL),
        ([".github/actions/windows-read-benchmark/action.yml", "agent/protocol/src/wire.rs"], {"agent-linux", "agent-windows", "cloud"}),
        ([".github/scripts/component_release.py"], ALL),
        (["agent/src/bin/agent_tray/update.rs"], {"agent-windows"}),
        (["agent/src/linux_update.rs"], {"agent-linux"}),
    ]
    for paths, expected in cases:
        assert scope(paths)==expected,(paths,scope(paths),expected)
    print(f"PASS component selection ({len(cases)} cases)")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--paths",type=Path)
    mode.add_argument("--all",action="store_true")
    mode.add_argument("--component",choices=["linux-agent","windows-agent","cloud","agents"])
    mode.add_argument("--self-test",action="store_true")
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    if a.self_test:
        self_test()
        return
    if a.all:
        selected=ALL
    elif a.component:
        selected={"linux-agent":{"agent-linux"},"windows-agent":{"agent-windows"},"cloud":{"cloud","frontend"},"agents":{"agent-linux","agent-windows"}}[a.component]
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
