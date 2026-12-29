"""DOCX public get_file_info, internal worker metadata and raw read parity."""
import base64
import datetime
import json
import pathlib
import subprocess
import warnings
import zipfile


LEGACY_KEYS = ("size", "created", "modified", "accessed",
               "isDirectory", "isFile", "permissions", "fileType")
DOCX_KEYS = ("isDocx", "paragraphCount", "tableCount", "imageCount", "wordCount")


def public_info_fields(result, path, historical=False):
    """Normalize only volatile timestamp values; require exact legacy fields/order."""
    assert not result.get("isError"), result
    assert "structuredContent" not in result, result
    blocks = result["content"]
    assert len(blocks) == 1 and blocks[0]["type"] == "text", result
    fields = {}
    for line in blocks[0]["text"].splitlines():
        assert ": " in line, line
        key, value = line.split(": ", 1)
        assert key not in fields, fields
        if key in ("created", "modified", "accessed"):
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z"), (key, value)
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            value = "<ISO timestamp>"
        fields[key] = value
    assert tuple(fields)[:len(LEGACY_KEYS)] == LEGACY_KEYS, fields
    if historical:
        assert set(tuple(fields)[len(LEGACY_KEYS):]) <= set(DOCX_KEYS), fields
    else:
        assert tuple(fields) == LEGACY_KEYS, fields
    assert fields["size"] == str(path.stat().st_size), fields
    assert fields["permissions"] == format(path.stat().st_mode & 0o777, "o"), fields
    assert fields["isDirectory"] == "false" and fields["isFile"] == "true", fields
    assert fields["fileType"] == "docx", fields
    return fields


def worker_metadata(agent, path):
    """Only disposable synthetic fixture bytes: exercise the existing bounded worker."""
    payload = path.read_bytes()
    assert len(payload) <= 1024 * 1024
    request = {"op": "DocxMetadata", "bytes": base64.b64encode(payload).decode()}
    proc = subprocess.run(
        [str(pathlib.Path(agent).resolve()), "--internal-pdf-worker"],
        input=json.dumps(request).encode(), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env={}, cwd="/", timeout=10, check=True,
    )
    response = json.loads(proc.stdout)
    assert response.get("status") in ("Ok", "Error"), response
    if response["status"] == "Ok":
        assert set(response) == {"status", "result"}, response
        assert set(response["result"]) == set(DOCX_KEYS), response
    else:
        assert set(response) == {"status", "message"} and response["message"], response
    return response


def run(root, device, call, check, agent=None):
    tests = pathlib.Path(__file__).parent
    if agent is None:
        agent = tests.parent / "target" / "debug" / "agent"
    fixture = json.loads((tests / "docx_metadata_fixture.json").read_text())
    reference = json.loads((tests / "docx_metadata_reference.json").read_text())
    name = "docx-metadata.docx"

    def make(path, parts):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for key, value in parts.items():
                z.writestr(key, value)

    def info(path):
        result = call("get_file_info", {"deviceId": device, "path": path.name})
        fields = public_info_fields(result, path)
        check("DOCX public legacy metadata exact, no handler-only fields: " + path.name,
              tuple(fields) == LEGACY_KEYS and not any(k in fields for k in DOCX_KEYS))
        return fields

    def expected(path, values):
        # The original internal handler returns isDocx-only on a parse error;
        # the native worker returns an Error, which the caller catches and
        # falls back from. Preserve the actual internal count/guard assertions.
        response = worker_metadata(agent, path)
        return response == {"status": "Ok", "result": values}

    def fallback(path, message=None):
        info(path)
        response = worker_metadata(agent, path)
        return (reference["bad"] == {"isDocx": True} and response["status"] == "Error"
                and (message is None or message in response["message"]))

    target = root / name
    make(target, fixture["parts"])
    target.chmod(0o640)
    before = target.read_bytes()
    info(target)
    worker = worker_metadata(agent, target)
    check("DOCX internal metadata matches frozen handler raw paragraph/table/drawing/word counts",
          fixture["expected"] == reference["metadata"]
          and worker == {"status": "Ok", "result": reference["metadata"]}
          and target.stat().st_mode & 0o777 == 0o640)
    counts = worker["result"]
    check("DOCX metadata does not count header/footer or decode/join XML words differently",
          counts["paragraphCount"] == 6 and counts["tableCount"] == 2
          and counts["imageCount"] == 2 and counts["wordCount"] == 10)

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
    check("DOCX malformed ZIP internal refusal and original public fallback",
          fallback(malformed))

    missing = root / "docx-meta-missing.docx"
    make(missing, {"word/header1.xml": fixture["parts"]["word/header1.xml"]})
    check("DOCX missing document.xml internal refusal and original public fallback",
          fallback(missing))

    unsafe = root / "docx-meta-unsafe.docx"
    make(unsafe, {**fixture["parts"], "../unexpected-docx-metadata.txt": "not extracted"})
    unsafe_bytes = unsafe.read_bytes()
    check("DOCX metadata retains existing unsafe ZIP entry guard",
          fallback(unsafe, "unsafe ZIP entry name")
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
    info(duplicate)
    # Both exact PizZip and native ZipArchive selected the last member in
    # this real duplicate-name fixture. Do not claim rejection of raw
    # duplicates when the ZIP API deduplicates before enumeration.
    check("DOCX duplicate document name selects original last member for metadata",
          expected(duplicate, fixture["duplicateExpected"])
          and duplicate.read_bytes() == duplicate_before)

    large = root / "docx-meta-overlimit.docx"
    make(large, {"word/document.xml": "<w:document><w:body><w:p><w:r><w:t>"
                 + "x" * (1024 * 1024 + 1) + "</w:t></w:r></w:p></w:body></w:document>"})
    check("DOCX metadata refuses XML beyond bounded worker limit with basic public fallback",
          fallback(large, "invalid or oversized DOCX XML"))

    empty = root / "docx-meta-empty.docx"
    make(empty, {"word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>'})
    info(empty)
    check("DOCX zero raw counts retained internally rather than omitted",
          expected(empty, {**{"isDocx": True}, **{k: 0 for k in DOCX_KEYS[1:]}}))
