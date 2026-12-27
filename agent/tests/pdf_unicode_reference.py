"""Independent Poppler verification of the actual MCP-generated PDF.
The PDF carries real embedded CFF subsets, not host-font-dependent glyph names.
"""
from pathlib import Path
import re
import subprocess
import sys

directory = Path(sys.argv[1])
pdf = directory / "unicode.pdf"
fonts = subprocess.check_output(["pdffonts", str(pdf)], text=True)
for name in ("Regular", "Bold"):
    assert re.search(rf"[A-Z]{{6}}\+NotoSansCJKsc-{name}\s+CID Type 0C \(OT\)\s+Custom\s+yes\s+yes\s+yes", fonts), fonts
text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True)
for fragment in ("中文标题", "你好 Rust，繁體字。", "重点内容", "斜体", "㶷𤈎", "不不", "城市", "深圳", "第二页内容"):
    assert fragment in text, (fragment, text)
assert len([p for p in text.split("\f") if p.strip()]) == 2, text
insert = subprocess.check_output(["pdftotext", "-f", "2", "-l", "2", str(directory / "unicode-insert.pdf"), "-"], text=True)
assert "插入中文页面" in insert, insert
info = subprocess.check_output(["pdfinfo", str(pdf)], text=True)
assert "中文文档" in info and re.search(r"PDF version:\s+1\.6", info), info
print("PASS Poppler independently confirms real CFF regular/bold subsets, aliases and supplementary Unicode, pagination, insert and title")
