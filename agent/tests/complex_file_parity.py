"""Synthetic XLSX complex-value integration, using only the local MCP fixture."""
import base64
import json
import pathlib
import xml.etree.ElementTree as ET
import zipfile

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
FIXTURES = pathlib.Path(__file__).parent


def run(root, device, call, check):
    fixture = json.loads((FIXTURES / "excel_complex_fixture.json").read_text())

    def run_tool(name, args):
        return call(name, {"deviceId": device, **args})

    def read(path, cell_range):
        result = run_tool("read_file", {"path": path, "range": cell_range})
        assert not result.get("isError"), result
        return json.loads(result["content"][0]["text"].split("\n\n")[-1])

    def write(path, content, mode="rewrite"):
        return run_tool("write_file", {
            "path": path, "content": json.dumps(content, ensure_ascii=False), "mode": mode,
        })

    def edit(path, cell_range, content):
        return run_tool("edit_block", {
            "file_path": path, "range": cell_range, "content": content,
        })

    def parts(path):
        with zipfile.ZipFile(path) as archive:
            return {n: archive.read(n) for n in archive.namelist()}

    def cells(xml):
        return {c.get("r"): c for c in ET.fromstring(xml).iter(NS + "c")}

    name = "complex-cells.xlsx"
    target = root / name
    check("XLSX object formula/rich text/error rewrite through MCP",
          not write(name, fixture["rewrite"]).get("isError") and target.is_file())
    check("XLSX cached result types and rich text MCP read",
          read(name, "A1:M1") == fixture["read"])
    initial = parts(target)
    sheet = "xl/worksheets/sheet1.xml"
    c = cells(initial[sheet])
    check("XLSX OOXML normal formula retained without recalculation",
          c["A1"].findtext(NS + "f") == "SUM(20,22)"
          and c["A1"].findtext(NS + "v") == "42"
          and c["H1"].findtext(NS + "v") == "0"
          and c["I1"].findtext(NS + "f") == "SUM(Table1[Count])"
          and c["J1"].findtext(NS + "f") == '"a|[b]"')
    check("XLSX OOXML typed formula caches retained",
          c["B1"].get("t") == "str"
          and c["B1"].findtext(NS + "v") == "cached & 内容"
          and c["C1"].get("t") == "b" and c["C1"].findtext(NS + "v") == "0"
          and c["D1"].get("t") == "e" and c["D1"].findtext(NS + "v") == "#DIV/0!"
          and c["G1"].find(NS + "v") is None
          and c["M1"].get("t") == "str" and c["M1"].find(NS + "v") is not None
          and c["M1"].findtext(NS + "v") == "")
    check("XLSX ExcelJS falsy-cache display fallback never affects literal false or zero",
          read(name, "C1:C1") == [["[object Object]"]]
          and read(name, "H1:H1") == [["[object Object]"]]
          and read(name, "K1:L1") == [[False, 0]])
    runs = c["E1"].find(NS + "is").findall(NS + "r")
    style = runs[0].find(NS + "rPr")
    check("XLSX OOXML actual separate styled rich text runs",
          [r.findtext(NS + "t") for r in runs] == ["Rich ", " 内容"]
          and style.find(NS + "b") is not None
          and style.find(NS + "i") is not None
          and style.find(NS + "color").get("rgb") == "FF336699"
          and style.find(NS + "sz").get("val") == "12"
          and style.find(NS + "rFont").get("val") == "Calibri")
    check("XLSX OOXML standalone error type preserved",
          c["F1"].get("t") == "e" and c["F1"].findtext(NS + "v") == "#N/A")
    target.chmod(0o640)
    check("XLSX typed object append through MCP",
          not write(name, fixture["append"], "append").get("isError")
          and read(name, "A2:B2") == fixture["append_read"])
    check("XLSX typed append preserves original row and ordinary permissions",
          read(name, "A1:M1") == fixture["read"] and target.stat().st_mode & 0o777 == 0o640)

    # Original upstream-produced styled workbook: keep the surrounding package
    # and original cell style, even when replacing a value with an object.
    original = json.loads((FIXTURES / "excel_range_fixture.json").read_text())
    old = root / "complex-existing.xlsx"
    old.write_bytes(base64.b64decode(original["initial"]))
    old.chmod(0o640)
    before = parts(old)
    style_id = cells(before[sheet])["B2"].get("s")
    check("XLSX complex range edit into actual original styled fixture",
          not edit(old.name, "'My Sheet'!B2:C2", [[fixture["rewrite"][0][0], fixture["rewrite"][0][4]]]).get("isError")
          and read(old.name, "'My Sheet'!B2:C2") == [[42, "Rich  内容"]])
    after = parts(old)
    check("XLSX complex edit preserves original target style and all unrelated ZIP members",
          style_id is not None and cells(after[sheet])["B2"].get("s") == style_id
          and set(before) == set(after)
          and all(before[k] == after[k] for k in before if k != sheet)
          and old.stat().st_mode & 0o777 == 0o640)

    snapshot = target.read_bytes()
    malformed = [
        {"formula": "1+1", "shareType": "array", "ref": "A1:B2", "result": 2},
        {"sharedFormula": "A1", "result": 2},
        {"formula": "A1", "ref": "A1:A2", "result": 2},
        {"formula": "", "result": 2},
        {"formula": "1+1", "result": {"url": "https://example.invalid"}},
        {"formula": "1+1", "result": {"error": "#INVALID!"}},
        {"richText": [{"text": "bad", "font": {"unknown": True}}]},
        {"richText": [{"text": "bad", "font": {"color": {"argb": "notrgb"}}}]},
        {"richText": [{"text": "bad", "font": {"size": 0}}]},
        {"richText": [{"text": "x"}] * 129},
        {"richText": [{"text": "bad\u0000text"}]},
        {"richText": [{"text": "bad"}], "hyperlink": "https://example.invalid"},
        {"error": "#N/A", "extra": True},
    ]
    for i, obj in enumerate(malformed):
        check("XLSX unsupported complex object refused atomically " + str(i),
              edit(name, "Sheet1!A1:B1", [[99, obj]]).get("isError")
              and target.read_bytes() == snapshot)
    check("XLSX invalid later object rejects append before file replacement",
          write(name, [[42, malformed[0]]], "append").get("isError")
          and target.read_bytes() == snapshot)
    check("XLSX invalid rewrite does not replace existing file",
          write(name, [[42, malformed[12]]]).get("isError")
          and target.read_bytes() == snapshot)

    def synthetic_copy(filename, replacements):
        p = root / filename
        with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for n, data in initial.items():
                z.writestr(n, replacements.get(n, data))
            for n, data in replacements.items():
                if n not in initial:
                    z.writestr(n, data)
        return p

    chain = synthetic_copy("complex-chain.xlsx", {
        "xl/calcChain.xml": b'<calcChain xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><c r="A1" i="1"/></calcChain>'
    })
    chain_bytes = chain.read_bytes()
    check("XLSX formula cache edit refuses calculation-chain workbook atomically",
          edit(chain.name, "Sheet1!C2", [[fixture["rewrite"][0][0]]]).get("isError")
          and chain.read_bytes() == chain_bytes)
    linked = synthetic_copy("complex-hyperlink.xlsx", {
        sheet: initial[sheet].replace(b"</worksheet>", b'<hyperlinks><hyperlink ref="A1" location="B1"/></hyperlinks></worksheet>')
    })
    check("XLSX complex edit removes an existing location-only internal link",
          not edit(linked.name, "Sheet1!A1", [[fixture["rewrite"][0][4]]]).get("isError")
          and read(linked.name, "Sheet1!A1:A1") == [["Rich  内容"]]
          and not list(ET.fromstring(parts(linked)[sheet]).iter(NS + "hyperlink")))
