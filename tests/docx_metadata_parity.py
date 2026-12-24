"""DOCX get_file_info/raw read parity against the verified frozen original."""
import json
import pathlib
import warnings
import zipfile


def run(root, device, call, check):
    tests = pathlib.Path(__file__).parent
    fixture = json.loads((tests / "docx_metadata_fixture.json").read_text())
    reference = json.loads((tests / "docx_metadata_reference.json").read_text())
    name = "docx-metadata.docx"

    def make(path, parts):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for key, value in parts.items():
                z.writestr(key, value)

    def info(path):
        result = call("get_file_info", {"deviceId": device, "path": path})
        assert not result.get("isError"), result
        fields = {}
        for line in result["content"][0]["text"].splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields[k] = v
        assert fields["fileType"] == "docx", fields
        return fields

    counts = ("paragraphCount", "tableCount", "imageCount", "wordCount")

    def expected(fields, values):
        return fields.get("isDocx") == "true" and all(
            fields.get(k) == str(values[k]) if k in values else k not in fields
            for k in counts)

    target = root / name
    make(target, fixture["parts"])
    target.chmod(0o640)
    before = target.read_bytes()
    fields = info(name)
    check("DOCX actual metadata matches frozen handler raw paragraph/table/drawing/word counts",
          fixture["expected"] == reference["metadata"]
          and expected(fields, reference["metadata"])
          and target.stat().st_mode & 0o777 == 0o640)
    check("DOCX metadata does not count header/footer or decode/join XML words differently",
          fields["paragraphCount"] == "6" and fields["tableCount"] == "2"
          and fields["imageCount"] == "2" and fields["wordCount"] == "10")

    for item in reference["raw"]:
        args = item["params"]
        output = call("read_file", {"deviceId": device, "path": name, **args})
        check("DOCX raw XML pagination exact original for offset " + str(args["offset"])
              + " length " + str(args["length"]),
              not output.get("isError") and output["content"][0]["text"] == item["content"])
    check("DOCX metadata and raw read leave original ZIP and permission bytes unchanged",
          target.read_bytes() == before and target.stat().st_mode & 0o777 == 0o640)

    malformed = root / "docx-meta-malformed.docx"
    malformed.write_bytes(b"not a zip")
    check("DOCX malformed ZIP metadata returns original basic fallback",
          expected(info(malformed.name), reference["bad"]))

    missing = root / "docx-meta-missing.docx"
    make(missing, {"word/header1.xml": fixture["parts"]["word/header1.xml"]})
    check("DOCX missing document.xml metadata returns basic fallback",
          expected(info(missing.name), reference["bad"]))

    unsafe = root / "docx-meta-unsafe.docx"
    make(unsafe, {**fixture["parts"], "../unexpected-docx-metadata.txt": "not extracted"})
    unsafe_bytes = unsafe.read_bytes()
    check("DOCX metadata retains existing unsafe ZIP entry guard",
          expected(info(unsafe.name), reference["bad"])
          and unsafe.read_bytes() == unsafe_bytes
          and not (root.parent / "unexpected-docx-metadata.txt").exists())

    duplicate = root / "docx-meta-duplicate.docx"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(duplicate, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for key, value in fixture["parts"].items():
                z.writestr(key, value)
            z.writestr("word/document.xml", fixture["duplicateDocumentXml"])
    duplicate_before = duplicate.read_bytes()
    # Both exact PizZip and native ZipArchive selected the last member in
    # this real duplicate-name fixture. Do not claim rejection of raw
    # duplicates when the ZIP API deduplicates before enumeration.
    check("DOCX duplicate document name selects original last member for metadata",
          expected(info(duplicate.name), fixture["duplicateExpected"])
          and duplicate.read_bytes() == duplicate_before)

    large = root / "docx-meta-overlimit.docx"
    make(large, {"word/document.xml": "<w:document><w:body><w:p><w:r><w:t>"
                 + "x" * (1024 * 1024 + 1) + "</w:t></w:r></w:p></w:body></w:document>"})
    check("DOCX metadata refuses XML beyond bounded worker limit with basic fallback",
          expected(info(large.name), reference["bad"]))

    empty = root / "docx-meta-empty.docx"
    make(empty, {"word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>'})
    check("DOCX zero raw counts retained rather than omitted",
          expected(info(empty.name), {k: 0 for k in counts}))
