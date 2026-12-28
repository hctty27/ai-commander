"""Generate a test-only future installer with actual candidate pins.
Only the relay is redirected to the disposable loopback fixture.
"""
import pathlib
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / ".github/scripts"))
import build_release_channel as channel

zip_path, package, source, origin, output = sys.argv[1:]
package = pathlib.Path(package)
assert origin.startswith("http://127.0.0.1:") and origin.rsplit(":", 1)[1].isdigit()
pin = lambda p: channel.pin(pathlib.Path(p).read_bytes())
artifact = {
    "archive": pin(zip_path),
    "agent": pin(package / "agent.exe"),
    "tray": pin(package / "agent-tray.exe"),
    "boot_helper": pin(package / "windows-os-user-boot-task.ps1"),
}
raw, _ = channel.render_windows("v0.3.4", artifact, source, channel.WINDOWS_LEGACY)
text = raw.decode()
text = channel.replace_exact(text, f"Relay='{channel.RELEASE_ORIGIN}'", f"Relay='{origin}'")
text = channel.replace_exact(text, "$relayUri.Scheme -cne 'https'", "$relayUri.Scheme -cne 'http' -or $relayUri.Host -cne '127.0.0.1'")
# Strip the outer release wrapper ONLY to call the exact script with fixture
# arguments. No product logic or installer/package pins are substituted.
assert text.startswith("& {\n") and text.endswith("\n}\n")
pathlib.Path(output).write_text(text[4:-3], encoding="utf-8-sig", newline="\n")
