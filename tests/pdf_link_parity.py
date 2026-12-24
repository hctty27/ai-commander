"""PDF URI annotation parity through the real MCP writer and Poppler."""
import copy
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import zlib


def link_pages(path):
    result = subprocess.run(["pdfinfo", "-url", str(path)], check=True,
                            capture_output=True, text=True, timeout=10)
    seen = {}
    for row in result.stdout.splitlines():
        m = re.match(r"^\s*(\d+)\s+Annotation\s+(.+?)\s*$", row)
        if m:
            seen.setdefault(int(m.group(1)), []).append(m.group(2))
    return seen


def run(root, device, call, check):
    if not shutil.which("pdfinfo"):
        return
    fixture = json.loads((pathlib.Path(__file__).parent / "pdf_link_fixture.json").read_text())
    expected = {int(k): set(v) for k, v in fixture["expected"].items()}

    def tool(name, args):
        return call(name, {"deviceId": device, **args})

    def write(name, markdown, options=None):
        return tool("write_pdf", {"path": name, "content": markdown,
                                  "options": options or fixture["options"]})

    def actual(name):
        return link_pages(root / name)

    def targets(name):
        return {p: set(v) for p, v in actual(name).items()}

    name = "pdf-links.pdf"
    check("PDF Markdown URI annotations generated via MCP",
          not write(name, fixture["markdown"]).get("isError"))
    first = actual(name)
    check("PDF actual annotations match source targets and page numbers",
          {p: set(v) for p, v in first.items()} == expected)
    check("PDF formatted link merged while wrapped link has multiple clickable hitboxes",
          first[1].count("https://example.invalid/doc?x=1&y=2") == 1
          and first[1].count("https://example.invalid/wrapped") >= 2)
    source = (root / name).read_bytes()
    (root / name).chmod(0o640)

    selection = copy.deepcopy(fixture["options"])
    selection["pdf_options"]["pageRanges"] = "2"
    check("PDF pageRanges renumbers retained URI annotations without leaking excluded targets",
          not write("pdf-links-selected.pdf", fixture["markdown"], selection).get("isError")
          and targets("pdf-links-selected.pdf") == {1: expected[2]}
          and b"example.invalid/doc" not in (root / "pdf-links-selected.pdf").read_bytes())

    check("PDF insert Markdown preserves existing URI actions and adds inserted page link",
          not tool("write_pdf", {"path": name, "outputPath": "pdf-links-inserted.pdf",
                                  "content": [{"type": "insert", "pageIndex": 1,
                                               "markdown": fixture["insert"]}]}).get("isError")
          and targets("pdf-links-inserted.pdf") ==
          {1: expected[1], 2: {"https://example.invalid/inserted"}, 3: expected[2]}
          and (root / name).read_bytes() == source)

    check("PDF source-page import keeps copied annotation references valid",
          not tool("write_pdf", {"path": name, "outputPath": "pdf-links-imported.pdf",
                                  "content": [{"type": "insert", "pageIndex": 2,
                                               "sourcePdfPath": "pdf-links-selected.pdf"}]}).get("isError")
          and targets("pdf-links-imported.pdf") ==
          {1: expected[1], 2: expected[2], 3: expected[2]}
          and (root / name).read_bytes() == source)

    check("PDF delete removes its annotations, preserves remaining links",
          not tool("write_pdf", {"path": "pdf-links-inserted.pdf",
                                  "outputPath": "pdf-links-trimmed.pdf",
                                  "content": [{"type": "delete", "pageIndexes": [0, 1]}]}).get("isError")
          and targets("pdf-links-trimmed.pdf") == {1: expected[2]}
          and b"example.invalid/inserted" not in (root / "pdf-links-trimmed.pdf").read_bytes())

    check("PDF unportable or active destination stays visually inert",
          not write("pdf-links-inert.pdf", fixture["unsupported"]).get("isError")
          and not actual("pdf-links-inert.pdf")
          and b"file:///etc/example" not in (root / "pdf-links-inert.pdf").read_bytes())

    check("PDF linked write refuses unsupported raw HTML atomically",
          write(name, fixture["markdown"] + "\n\n<script>bad</script>").get("isError")
          and (root / name).read_bytes() == source
          and (root / name).stat().st_mode & 0o777 == 0o640)

    check("PDF write_file generates actual clickable URI annotation",
          not tool("write_file", {"path": "pdf-links-write-file.pdf",
                                  "content": fixture["insert"], "mode": "rewrite"}).get("isError")
          and targets("pdf-links-write-file.pdf") == {1: {"https://example.invalid/inserted"}})

    # A tiny synthetic RGB PNG; the image loader follows the existing
    # authorized local-file path only. Its surrounding link is passive data.
    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff))
    raw = (b"\x00" + b"\x33\x66\x99" * 8) * 4
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 4, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
    (root / "pdf-link-image.png").write_bytes(png)
    check("PDF authorized linked image receives its own URI annotation",
          not write("pdf-linked-image.pdf",
                    "[![sample](pdf-link-image.png)](https://example.invalid/picture)",
                    {"basedir": str(root)}).get("isError")
          and targets("pdf-linked-image.pdf") == {1: {"https://example.invalid/picture"}})

    if os.environ.get("AIC_PDF_MARKDOWN_OUTPUT"):
        out = pathlib.Path(os.environ["AIC_PDF_MARKDOWN_OUTPUT"])
        for filename in (name, "pdf-links-selected.pdf", "pdf-links-inserted.pdf"):
            (out / filename).write_bytes((root / filename).read_bytes())
