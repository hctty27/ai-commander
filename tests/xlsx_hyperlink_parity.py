"""Synthetic hyperlink relationship mutation through the actual local MCP."""
import json
import pathlib
import xml.etree.ElementTree as ET
import zipfile

MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"
SHEET = "xl/worksheets/sheet1.xml"
RELS = "xl/worksheets/_rels/sheet1.xml.rels"
DRAWING = "xl/drawings/drawing1.xml"


def run(root, device, call, check):
    fixture = json.loads((pathlib.Path(__file__).parent / "xlsx_hyperlink_fixture.json").read_text())

    def tool(name, args):
        return call(name, {"deviceId": device, **args})

    def write(path, content, mode="rewrite"):
        return tool("write_file", {
            "path": path, "content": json.dumps(content, ensure_ascii=False), "mode": mode,
        })

    def edit(path, cell_range, content):
        return tool("edit_block", {
            "file_path": path, "range": cell_range, "content": content,
        })

    def read(path, cell_range):
        result = tool("read_file", {"path": path, "range": cell_range})
        assert not result.get("isError"), result
        return json.loads(result["content"][0]["text"].split("\n\n")[-1])

    def parts(target):
        with zipfile.ZipFile(target) as z:
            return {name: z.read(name) for name in z.namelist()}

    def linked(p):
        root = ET.fromstring(p[SHEET])
        links = {node.get("ref"): node for node in root.iter(MAIN + "hyperlink")}
        rels = {}
        if RELS in p:
            rels = {node.get("Id"): node for node in ET.fromstring(p[RELS]).iter(PKG + "Relationship")}
        return links, rels

    def copy_parts(target, p):
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in p.items():
                z.writestr(name, data)

    def id_of(link):
        return link.get(REL + "id")

    def target_of(link, rels):
        return rels[id_of(link)].get("Target")

    def is_link(rel):
        return rel.get("Type", "").endswith("/hyperlink")

    name = "hyperlink-cells.xlsx"
    target = root / name
    check("XLSX hyperlink object rewrite and read through MCP",
          not write(name, fixture["rewrite"]).get("isError")
          and read(name, "Sheet1!A1:D1") == fixture["initial_read"]
          and read(name, "'Other Sheet'!B2:B2") == [["Destination"]])
    p = parts(target)
    links, rels = linked(p)
    check("XLSX hyperlink relationships have actual targets, internal location and tooltip",
          set(links) == {"A1", "B1", "D1"}
          and target_of(links["A1"], rels) == fixture["rewrite"]["Sheet1"][0][0]["hyperlink"]
          and links["A1"].get("tooltip") == "Read & review"
          and links["A1"].get("location") is None
          and target_of(links["B1"], rels) == "'Other Sheet'!B2"
          and links["B1"].get("location") == "'Other Sheet'!B2"
          and links["B1"].get("tooltip") == "Jump"
          and target_of(links["D1"], rels) == "mailto:demo@example.invalid"
          and all(r.get("TargetMode") == "External" and is_link(r) for r in rels.values()))
    initial_ids = {addr: id_of(link) for addr, link in links.items()}

    # Synthetic additional drawing relationship/part: ensure edits only
    # change link metadata and leave other relationships and IDs untouched.
    p[RELS] = p[RELS].replace(
        b"</Relationships>",
        b'<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing" Target="../drawings/drawing1.xml"/></Relationships>')
    p[SHEET] = p[SHEET].replace(
        b"</worksheet>",
        b'<drawing xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:id="rId99"/></worksheet>')
    p[DRAWING] = b'<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"/>'
    p["[Content_Types].xml"] = p["[Content_Types].xml"].replace(
        b"</Types>",
        b'<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/></Types>')
    copy_parts(target, p)
    target.chmod(0o640)

    check("XLSX append real hyperlink objects through MCP",
          not write(name, fixture["append"], "append").get("isError")
          and read(name, "Sheet1!A2:B2") == fixture["append_read"])
    after_append = parts(target)
    links, rels = linked(after_append)
    check("XLSX append preserves unrelated hyperlinks, metadata and drawing relationship",
          all(id_of(links[addr]) == initial_ids[addr] for addr in initial_ids)
          and links["A1"].get("tooltip") == "Read & review"
          and links["A2"].get("location") == "Other Sheet!B2"
          and target_of(links["B2"], rels) == "../manual.pdf"
          and rels["rId99"].get("Target") == "../drawings/drawing1.xml"
          and set(p) == set(after_append)
          and all(p[k] == after_append[k] for k in p if k not in {SHEET, RELS})
          and target.stat().st_mode & 0o777 == 0o640)
    untouched = {addr: id_of(links[addr]) for addr in ("D1", "A2", "B2")}

    check("XLSX replace existing hyperlink with normal text and normal/linked cells with links",
          not edit(name, "Sheet1!A1:C1", fixture["edit"]).get("isError")
          and read(name, "Sheet1!A1:D1") == fixture["edit_read"])
    edited = parts(target)
    links, rels = linked(edited)
    check("XLSX replace deletes stale relationships and preserves unrelated link IDs",
          "A1" not in links and initial_ids["A1"] not in rels and initial_ids["B1"] not in rels
          and target_of(links["B1"], rels) == "'Other Sheet'!B2"
          and links["B1"].get("tooltip") == "New jump"
          and target_of(links["C1"], rels) == "https://example.invalid/new"
          and all(id_of(links[addr]) == rel_id for addr, rel_id in untouched.items())
          and all(after_append[k] == edited[k] for k in after_append if k not in {SHEET, RELS}))
    before_rich_id = id_of(links["B1"])
    check("XLSX replace linked cell with richText and remove its relationship",
          not edit(name, "Sheet1!B1", fixture["rich_edit"]).get("isError")
          and read(name, "Sheet1!A1:D1") == fixture["rich_read"])
    after_rich = parts(target)
    links, rels = linked(after_rich)
    check("XLSX richText replacement leaves remaining link and drawing IDs unchanged",
          "B1" not in links and before_rich_id not in rels
          and all(id_of(links[a]) == rid for a, rid in untouched.items())
          and rels["rId99"].get("Target") == "../drawings/drawing1.xml")

    snapshot = target.read_bytes()
    for i, invalid in enumerate([
        {"text": "", "hyperlink": "https://example.invalid"},
        {"text": "wrong", "hyperlink": ""},
        {"text": "wrong", "hyperlink": {"url": "https://example.invalid"}},
        {"text": "wrong", "hyperlink": "https://example.invalid", "tooltip": 42},
        {"text": "wrong", "hyperlink": "bad\u0000target"},
        {"text": "wrong", "hyperlink": "https://example.invalid", "extra": True},
    ]):
        check("XLSX invalid hyperlink object refused atomically " + str(i),
              edit(name, "Sheet1!A1:B1", [[99, invalid]]).get("isError")
              and target.read_bytes() == snapshot)

    # Reuse a relationship ID for two existing hyperlink entries: removal
    # from only one cell must not remove the target of the other cell.
    shared = dict(p)
    old_b = initial_ids["B1"].encode()
    old_a = initial_ids["A1"].encode()
    needle = b'<hyperlink ref="B1"'
    st = shared[SHEET].index(needle)
    end = shared[SHEET].index(b"/>", st) + 2
    shared[SHEET] = shared[SHEET][:st] + shared[SHEET][st:end].replace(
        b'r:id="' + old_b + b'"', b'r:id="' + old_a + b'"') + shared[SHEET][end:]
    other = root / "hyperlink-shared.xlsx"
    copy_parts(other, shared)
    check("XLSX removing a cell sharing its link ID keeps relationship used by other cell",
          not edit(other.name, "Sheet1!A1", [["plain"]]).get("isError"))
    links2, rels2 = linked(parts(other))
    check("XLSX shared relationship target survives single-cell unlink",
          "A1" not in links2 and id_of(links2["B1"]) == initial_ids["A1"]
          and rels2[initial_ids["A1"]].get("Target") == fixture["rewrite"]["Sheet1"][0][0]["hyperlink"])

    partial = dict(p)
    partial[SHEET] = partial[SHEET].replace(
        b'<hyperlink ref="A1"', b'<hyperlink ref="A1:B1"')
    another = root / "hyperlink-partial.xlsx"
    copy_parts(another, partial)
    before = another.read_bytes()
    check("XLSX partial hyperlink-range edit refused without touching adjacent linked cells",
          edit(another.name, "Sheet1!A1", [["plain"]]).get("isError")
          and another.read_bytes() == before)
    duplicate = dict(p)
    duplicate[RELS] = duplicate[RELS].replace(
        b"</Relationships>", b'<Relationship Id="rId99" Type="duplicate" Target="x"/></Relationships>')
    another = root / "hyperlink-duplicate.xlsx"
    copy_parts(another, duplicate)
    before = another.read_bytes()
    check("XLSX ambiguous relationship IDs refuse link edit atomically",
          edit(another.name, "Sheet1!A1", [["plain"]]).get("isError")
          and another.read_bytes() == before)

    check("XLSX whole-sheet edit clears old hyperlinks and writes replacement",
          not edit(name, "Sheet1", fixture["whole"]).get("isError")
          and read(name, "Sheet1!A1:A1") == [["Whole link"]])
    final = parts(target)
    links, rels = linked(final)
    check("XLSX whole-sheet replacement drops old attached link IDs, not drawing",
          set(links) == {"A1"}
          and target_of(links["A1"], rels) == "https://example.invalid/whole"
          and sum(is_link(r) for r in rels.values()) == 1
          and rels["rId99"].get("Target") == "../drawings/drawing1.xml"
          and final[DRAWING] == p[DRAWING]
          and all(edited[k] == final[k] for k in edited if k not in {SHEET, RELS}))

    # Adding a new related package member to an existing plain workbook.
    plain = root / "hyperlink-new-rel.xlsx"
    check("XLSX create new hyperlink relationship part on plain worksheet",
          not write(plain.name, [["old"]]).get("isError")
          and RELS not in parts(plain)
          and not edit(plain.name, "Sheet1!A1", fixture["whole"]).get("isError")
          and RELS in parts(plain)
          and read(plain.name, "Sheet1!A1") == [["Whole link"]])
    check("XLSX unlink last hyperlink leaves valid workbook with no attached relationship",
          not edit(plain.name, "Sheet1!A1", [[0]]).get("isError")
          and read(plain.name, "Sheet1!A1") == [[0]])
    links, rels = linked(parts(plain))
    check("XLSX last hyperlink relationship removed while XML package remains valid",
          not links and not rels)
