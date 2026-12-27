"""Actual ExcelJS merged-cell reference compared with the real MCP writer."""
import base64
import io
import json
import os
import pathlib
import xml.etree.ElementTree as ET
import zipfile

MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"
SHEET = "xl/worksheets/sheet1.xml"
RELS = "xl/worksheets/_rels/sheet1.xml.rels"


def run(root, device, call, check):
    tests = pathlib.Path(__file__).parent
    fixture = json.loads((tests / "excel_merged_fixture.json").read_text())
    reference = json.loads((tests / "excel_merged_reference.json").read_text())
    original = base64.b64decode(reference["initial"])
    by_case = {x["name"]: x for x in reference["cases"]}

    def tool(name, args):
        return call(name, {"deviceId": device, **args})

    def edit(name, range_, content):
        return tool("edit_block", {"file_path": name, "range": range_, "content": content})

    def read(name, range_):
        result = tool("read_file", {"path": name, "range": range_})
        assert not result.get("isError"), result
        return json.loads(result["content"][0]["text"].split("\n\n")[-1])

    def info(name, sheets):
        result = tool("get_file_info", {"path": name})
        assert not result.get("isError"), result
        text = result["content"][0]["text"]
        return all(f"name: {s['name']}, rowCount: {s['rowCount']}, colCount: {s['colCount']}" in text
                   for s in sheets) and "errorMessage:" not in text

    def parts(data):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return {name: z.read(name) for name in z.namelist()}

    def sheet_data(p):
        tree = ET.fromstring(p[SHEET])
        cells = {c.get("r"): c for c in tree.iter(MAIN + "c")}
        return tree, cells

    def link_refs(tree):
        return [x.get("ref") for x in tree.iter(MAIN + "hyperlink")]

    original_parts = parts(original)
    initial_tree, initial_cells = sheet_data(original_parts)
    style_ids = {k: initial_cells[k].get("s") for k in ("A1", "B2", "C1")}
    native_output = os.environ.get("AIC_EXCEL_MERGED_OUTPUT")

    for c in fixture["cases"]:
        label = c["name"]
        exp = by_case[label]
        name = "merge-" + label + ".xlsx"
        file = root / name
        file.write_bytes(original)
        file.chmod(0o640)
        for before in c.get("before", []):
            assert not edit(name, before["range"], before["content"]).get("isError")
        before_bytes = file.read_bytes()
        if "append" in c:
            result = tool("write_file", {"path": name, "mode": "append",
                                         "content": json.dumps(c["append"])})
        else:
            result = edit(name, c["range"], c["content"])
        if c.get("error"):
            check("XLSX merged explicit range bounds still refuse oversized input atomically",
                  result.get("isError") and file.read_bytes() == before_bytes)
            continue
        check("XLSX original logical merged write through MCP: " + label,
              not result.get("isError") and read(name, fixture["readRange"]) == exp["values"])
        check("XLSX original merged data extent and untouched sheet: " + label,
              info(name, exp["sheets"]) and read(name, "Untouched!A1:A1") == [[exp["other"]]])
        actual = parts(file.read_bytes())
        tree, cells = sheet_data(actual)
        check("XLSX merged definitions, styles and package integrity: " + label,
              [m.get("ref") for m in tree.iter(MAIN + "mergeCell")] == exp["merges"]
              and all(cells[k].get("s") == v for k, v in style_ids.items())
              and all(cells["B2"].find(MAIN + tag) is None for tag in ("v", "f", "is"))
              and all(actual[p] == original_parts[p] for p in original_parts
                      if p not in {SHEET, RELS, "[Content_Types].xml"})
              and set(actual) - set(original_parts) <= {RELS}
              and set(original_parts) <= set(actual)
              and file.stat().st_mode & 0o777 == 0o640
              and link_refs(tree) == exp["linkRefs"])
        if label == "formula":
            check("XLSX merged formula written only to master with existing typed cache",
                  cells["A1"].findtext(MAIN + "f") == "21*2"
                  and cells["A1"].findtext(MAIN + "v") == "42")
        if label == "rich":
            runs = list(cells["A1"].iter(MAIN + "r"))
            check("XLSX merged rich text written only to master preserving runs",
                  [r.findtext(MAIN + "t") for r in runs] == ["bold", " text"]
                  and runs[0].find(".//" + MAIN + "b") is not None)
        if label == "link":
            rel = ET.fromstring(actual[RELS])
            check("XLSX merged child hyperlink targets master only and keeps passive URI data",
                  any(r.get("Target") == "https://example.invalid/merged"
                      and r.get("TargetMode") == "External"
                      for r in rel.iter(PKG + "Relationship")))
        if label == "link_then_normal":
            rel = ET.fromstring(actual[RELS])
            check("XLSX writing normal value through a merged child removes obsolete master hyperlink",
                  not link_refs(tree)
                  and not any(r.get("Type", "").endswith("/hyperlink")
                              for r in rel.iter(PKG + "Relationship")))
        if native_output:
            (pathlib.Path(native_output) / (label + ".xlsx")).write_bytes(file.read_bytes())

    for i, blank in enumerate(reference["blank"]):
        file = root / ("blank-merge-" + str(i) + ".xlsx")
        file.write_bytes(base64.b64decode(blank["initial"]))
        check("XLSX original blank merged extent " + blank["range"],
              info(file.name, blank["sheets"]))

    # A huge blank merge remains subject to the existing allocating-reader
    # extent preflight. Never hand it to ExcelJS or allocate its children.
    large = root / "merge-blank-extent-limit.xlsx"
    large_parts = parts(base64.b64decode(reference["blank"][0]["initial"]))
    large_parts[SHEET] = large_parts[SHEET].replace(
        b'ref="D4:E4"', b'ref="A1:XFD1048576"')
    with zipfile.ZipFile(large, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for part, data in large_parts.items():
            z.writestr(part, data)
    before = large.read_bytes()
    large_result = tool("read_file", {"path": large.name, "range": "Sheet1!A1:A1"})
    check("XLSX blank merge still respects existing allocating-reader extent guard",
          large_result.get("isError") and large.read_bytes() == before)

    overlap = root / "merge-overlap.xlsx"
    overlap.write_bytes(base64.b64decode(reference["overlap"]["initial"]))
    before = overlap.read_bytes()
    check("XLSX overlapping invalid merged definitions refused atomically like original",
          edit(overlap.name, "Sheet1!A1", [["bad overlap"]]).get("isError")
          and overlap.read_bytes() == before)

    bad = root / "merge-invalid-overwritten.xlsx"
    bad.write_bytes(original)
    check("XLSX merged remapping does not bypass existing unsupported cell object validation",
          edit(bad.name, "Sheet1!A1:B2", [[{"unsupported": True}, "last"]]).get("isError")
          and bad.read_bytes() == original)
