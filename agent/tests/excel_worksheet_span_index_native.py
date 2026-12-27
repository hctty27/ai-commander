#!/usr/bin/env python3
"""Native ordinary worksheet span regression. Exact old successful/refusal
wires from CI 51880930465 job 160399860031. The 19 sheet1 XML replacements
are copied from that focused corpus; the other four worksheets reproduce
the observed dimensions using synthetic inline values. No timing/upstream.
"""
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import warnings
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ["AIC_BIN"]).resolve()

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
session = None
protocol = "2025-11-25"


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def start(args, **kwargs):
    p = subprocess.Popen([str(arg) for arg in args], **kwargs)
    procs.append(p)
    return p


def log(name):
    f = (lab / name).open("w")
    logs.append(f)
    return f


def req(path, data=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if data.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    q = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(), headers=headers)
    try:
        response = http.open(q, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            body = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            body = json.loads(raw) if raw else {}
        return response.status, body, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, body, headers = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in body, (st, body)
    session = headers.get("Mcp-Session-Id") or session
    if method == "initialize":
        protocol = body["result"]["protocolVersion"]
    return body["result"]


def invoke(tool, args):
    r = rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})
    call_id = r.get("structuredContent", {}).get("call_id")
    if call_id:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            current = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
            result = current.get("structuredContent", {}).get("result")
            if result:
                return result
            time.sleep(.05)
        raise TimeoutError("synthetic native tool timeout")
    return r


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"


def bounded_logs(exe, args, marker, env=None):
    f = log("proc-" + str(len(procs)) + ".log")
    p = start([exe, *args], env=env, stdout=f, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if p.poll() is not None:
            raise AssertionError("synthetic process exited before ready")
        data = pathlib.Path(f.name).read_text()
        if marker in data:
            return data
        time.sleep(.05)
    raise TimeoutError("synthetic process startup deadline")



NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
STYLE = '<styleSheet xmlns="'+NS+'"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
SHEET = "xl/worksheets/sheet1.xml"
def sheet_xml(input_rows):
    rows = []
    for r, values in enumerate(input_rows, 1):
        cells = []
        for c, (kind, value) in enumerate(values):
            ref = chr(65 + c) + str(r)
            if kind == "s":
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{value}</t></is></c>')
            elif kind == "d":
                cells.append(f'<c r="{ref}" t="d"><v>{value}</v></c>')
            else:
                cells.append(f'<c r="{ref}"><v>{value}</v></c>')
        rows.append(f'<row r="{r}">' + ''.join(cells) + '</row>')
    return f'<worksheet xmlns="{NS}"><sheetData>' + ''.join(rows) + '</sheetData></worksheet>'



def make_book(path, rows, cols, count):
    prefix = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    workbook_type = ("application/vnd.ms-excel.sheet.macroEnabled.main+xml"
                     if path.suffix == ".xlsm" else prefix + "sheet.main+xml")
    types = f'<Types xmlns="{TYPES}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    types += f'<Override PartName="/xl/workbook.xml" ContentType="{workbook_type}"/>'
    types += f'<Override PartName="/xl/styles.xml" ContentType="{prefix}styles+xml"/>'
    sheets, rels, parts = [], [], {}
    for i in range(count):
        member = f"xl/worksheets/sheet{i+1}.xml"
        types += f'<Override PartName="/{member}" ContentType="{prefix}worksheet+xml"/>'
        sheets.append(f'<sheet name="Data {i+1}" sheetId="{i+1}" r:id="rId{i+1}"/>')
        rels.append(f'<Relationship Id="rId{i+1}" Type="{REL}/worksheet" Target="worksheets/sheet{i+1}.xml"/>')
        grid = [[("s", f"cell-{i}-{r}-{c}") if (r+c)%3==0 else ("n", str(r*100+c))
                 for c in range(1,cols+1)] for r in range(1,rows+1)]
        parts[member] = sheet_xml(grid)
    rels.append(f'<Relationship Id="rId{count+1}" Type="{REL}/styles" Target="styles.xml"/>')
    parts.update({
        "[Content_Types].xml": types+"</Types>",
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets>'+''.join(sheets)+'</sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{PKG}">'+''.join(rels)+'</Relationships>',
        "xl/styles.xml": STYLE,
    })
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name,value in parts.items():
            ET.fromstring(value)
            z.writestr(name,value.encode("utf-8"))
    path.chmod(0o640)
    path.read_bytes()

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def guard_fixture(root, lab):
    src=root/'multi.xlsx'
    paths={}
    def make(name, changes=(), extra=()):
        p=root/(name+'.xlsx')
        edits=dict(changes)
        with zipfile.ZipFile(src) as inp, zipfile.ZipFile(p,'w',compression=zipfile.ZIP_DEFLATED) as out:
            for entry in inp.infolist():
                value=inp.read(entry.filename)
                if entry.filename in edits:
                    value=edits.pop(entry.filename)
                out.writestr(entry,value)
            assert not edits
            for entry,value in extra:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore',UserWarning)
                    out.writestr(entry,value)
        paths[name]=p
        return p
    w='http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    # Worksheet-span eligibility/fallback corpus: exact stage44 wire is the
    # authority, including odd valid XML and the exact prior refusal order.
    def sheet(data,extra=""):
        return (f'<worksheet xmlns="{w}"><sheetData>{data}</sheetData>{extra}</worksheet>').encode()
    def first(name, xml):
        make(name,[("xl/worksheets/sheet1.xml",xml)])
    first("span-ordinary",sheet('<row r="1"><c r="A1"><v>1</v></c><c r="B1"/><c r="C1"><f>1+2</f><v>3</v></c></row><row r="2"/>'))
    first("span-inline",sheet('<row r="1"><c r="A1" t="inlineStr"><is><t>hello</t></is></c></row>'))
    first("span-nested",sheet('<row r="1"><c r="A1"><v><v>1</v></v></c></row>'))
    first("span-comment",sheet('<!--keep--><row r="1"><c r="A1"><v>1</v></c></row>'))
    first("span-entity",sheet('<row r="1"><c r="A1"><v>1&amp;2</v></c></row>'))
    first("span-extra-child",sheet('<row r="1"><c r="A1"><other/></c></row>'))
    first("span-double-data",sheet("", "<sheetData/>"))
    first("span-nested-data",f'<worksheet xmlns="{w}"><other><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></other></worksheet>'.encode())
    first("span-missing-row",sheet('<row><c r="A1"><v>1</v></c></row>'))
    first("span-missing-cell",sheet('<row r="1"><c><v>1</v></c></row>'))
    first("span-duplicate",sheet('<row r="1"><c r="A1"><v>1</v></c><c r="A1"><v>2</v></c></row>'))
    first("span-mislocated",sheet('<row r="1"><c r="A2"><v>1</v></c></row>'))
    first("span-physical",sheet('<row r="100001"><c r="A100001"><v>1</v></c></row>'))
    first("span-merge-limit",sheet('<row r="1"><c r="A1"><v>1</v></c></row>', '<mergeCells count="1"><mergeCell ref="A1:XFD100"/></mergeCells>'))
    first("span-merge-valid",sheet('<row r="1"><c r="A1"><v>1</v></c></row>', '<mergeCells count="1"><mergeCell ref="A1:A2"/></mergeCells>'))
    first("span-invalid-attr",sheet('<row r="1"><c r="A1" r="A2"><v>1</v></c></row>'))
    first("span-bom",b'\xef\xbb\xbf'+sheet('<row r="1"><c r="A1"><v>1</v></c></row>'))
    first("span-index-cap",sheet('<row r="1">'+'<c r="A1"><v>1</v></c>'*10001+'</row>'))
    first("span-too-many",sheet('<row r="1">'+'<c r="A1"/>'*20001+'</row>'))
    outside=lab/'outside.xlsx';outside.write_bytes(b'SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN')
    alias=root/'outside-link.xlsx';alias.symlink_to(outside)
    dangling=root/'dangling.xlsx';dangling.symlink_to('missing.xlsx')
    fifo=root/'fifo.xlsx';os.mkfifo(fifo,0o600)
    invalid=root/'invalid.xlsx';invalid.write_bytes(b'not zip')
    oversized=root/'oversized.xlsx';oversized.write_bytes(src.read_bytes()+bytes(1024*1024+1-src.stat().st_size))
    paths.update(outside=outside,alias=alias,dangling=dangling,fifo=fifo,invalid=invalid,oversized=oversized)
    for p in paths.values():
        if p.is_file() and not p.is_symlink(): p.chmod(0o640)
    return paths

def snapshot(paths):
    out={}
    for p in paths:
        st=p.lstat()
        extra=os.readlink(p) if p.is_symlink() else sha(p) if stat.S_ISREG(st.st_mode) else None
        out[str(p)]=(st.st_mode,st.st_size,st.st_mtime_ns,st.st_dev,st.st_ino,extra)
    return out


def info_times(p):
    stat=p.stat()
    birth=int(subprocess.check_output(['stat','-c','%W','--',str(p)],text=True))
    assert birth>0
    return {'created':birth,'modified':stat.st_mtime,'accessed':stat.st_atime}
def normalize(r,name,t0,t1):
    assert isinstance(r,dict) and isinstance(r.get('content'),list)
    c=json.loads(json.dumps(r['content']))
    if name=='get_file_info' and not r.get('isError'):
        seen=set()
        for block in c:
            if block.get('type')!='text': continue
            def replace(m):
                key,raw=m.groups()
                assert key not in seen,(key,'duplicate metadata timestamp')
                seen.add(key)
                val=json.loads(raw)
                assert isinstance(val,str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z',val),(key,val)
                seconds=datetime.datetime.fromisoformat(val.replace('Z','+00:00')).timestamp()
                assert min(t0[key],t1[key])-1 <= seconds <= max(t0[key],t1[key])+1,(key,val,t0,t1)
                return key+': "<verified-ISO-time>"'
            block['text']=re.sub(r'(?m)^(created|modified|accessed): ([^\n]+)$',replace,block['text'])
        assert seen=={'created','modified','accessed'},seen
    return {'isError':bool(r.get('isError')),'content':c}

# The only varying fields in observed full wire are actual source size,
# ISO timestamps, and the private synthetic temporary directory.
GOLD = json.loads(r'''{
  "span-ordinary": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 3 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[1,null,3]]"
        }
      ]
    }
  },
  "span-inline": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[\"hello\"]]"
        }
      ]
    }
  },
  "span-nested": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[1]]"
        }
      ]
    }
  },
  "span-comment": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[1]]"
        }
      ]
    }
  },
  "span-entity": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[\"1&2\"]]"
        }
      ]
    }
  },
  "span-extra-child": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 0, colCount: 0 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "Xlsx error: Expecting 'v, f, or is' node: Expecting 'v, f, or is' node"
        }
      ],
      "isError": true
    }
  },
  "span-double-data": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: worksheet sheetData missing or ambiguous"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "worksheet sheetData missing or ambiguous"
        }
      ],
      "isError": true
    }
  },
  "span-nested-data": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 1, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[1]]"
        }
      ]
    }
  },
  "span-missing-row": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: row reference required"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "row reference required"
        }
      ],
      "isError": true
    }
  },
  "span-missing-cell": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: cell reference required"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "cell reference required"
        }
      ],
      "isError": true
    }
  },
  "span-duplicate": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: mislocated or duplicate worksheet cell"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "mislocated or duplicate worksheet cell"
        }
      ],
      "isError": true
    }
  },
  "span-mislocated": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: mislocated or duplicate worksheet cell"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "mislocated or duplicate worksheet cell"
        }
      ],
      "isError": true
    }
  },
  "span-physical": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: worksheet physical extent exceeds preview cell limit"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "worksheet physical extent exceeds preview cell limit"
        }
      ],
      "isError": true
    }
  },
  "span-merge-limit": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: worksheet data extent exceeds preview cell limit"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "worksheet data extent exceeds preview cell limit"
        }
      ],
      "isError": true
    }
  },
  "span-merge-valid": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nsheets: \n  [0] { name: Data 1, rowCount: 2, colCount: 1 }\n  [1] { name: Data 2, rowCount: 150, colCount: 10 }\n  [2] { name: Data 3, rowCount: 150, colCount: 10 }\n  [3] { name: Data 4, rowCount: 150, colCount: 10 }\n  [4] { name: Data 5, rowCount: 150, colCount: 10 }\nisExcelFile: true"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n[[1],[1]]"
        }
      ]
    }
  },
  "span-invalid-attr": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: position 9: duplicated attribute, previous declaration at position 2"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "position 9: duplicated attribute, previous declaration at position 2"
        }
      ],
      "isError": true
    }
  },
  "span-bom": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid DOCX body"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "invalid DOCX body"
        }
      ],
      "isError": true
    }
  },
  "span-index-cap": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: mislocated or duplicate worksheet cell"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "mislocated or duplicate worksheet cell"
        }
      ],
      "isError": true
    }
  },
  "span-too-many": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: too many XML elements"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "too many XML elements"
        }
      ],
      "isError": true
    }
  },
  "outside": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "path outside allowedDirectories: prefix not found"
        }
      ],
      "isError": true
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "path outside allowedDirectories: prefix not found"
        }
      ],
      "isError": true
    }
  },
  "alias": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "a path led outside of the filesystem"
        }
      ],
      "isError": true
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "a path led outside of the filesystem"
        }
      ],
      "isError": true
    }
  },
  "dangling": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "No such file or directory (os error 2)"
        }
      ],
      "isError": true
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "No such file or directory (os error 2)"
        }
      ],
      "isError": true
    }
  },
  "fifo": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: false\npermissions: 600\nfileType: text"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "requires a regular file"
        }
      ],
      "isError": true
    }
  },
  "invalid": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid Zip archive: Could not find EOCD"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "invalid Zip archive: Could not find EOCD"
        }
      ],
      "isError": true
    }
  },
  "oversized": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: file exceeds bounded read size"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "file exceeds bounded read size"
        }
      ],
      "isError": true
    }
  }
}''')

def actual_info(p):
    before = info_times(p) if p.exists() and not p.is_symlink() else {}
    raw = invoke("get_file_info", {"path":str(p)})
    if before and not raw.get("isError"):
        return {**raw, "content": normalize(raw,"get_file_info",before,info_times(p))["content"]}
    return raw

def expected_guard(name,tool,p):
    obj = json.loads(json.dumps(GOLD[name][tool]))
    txt = obj["content"][0]["text"]
    obj["content"][0]["text"] = txt.replace("<fixture-size>",str(p.lstat().st_size)).replace("<fixture-path>",str(p))
    return obj

with tempfile.TemporaryDirectory(prefix="aic-excel-span-native-") as td:
    lab=pathlib.Path(td).resolve()
    root=lab/"allowed"
    root.mkdir()
    make_book(root/"multi.xlsx",150,10,5)
    guards=guard_fixture(root,lab)
    before=snapshot(list(root.iterdir())+[guards["outside"]])
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def launch_engine(bindir, tag):
        global base, device, seq, session, protocol
        seq, session, protocol = 0, None, "2025-11-25"
        before = len(procs)
        server_log = bounded_logs(bindir / "server", ["127.0.0.1:0", lab / (tag + ".db")],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        name = "excel-worksheet-spans-" + tag
        agent_log = bounded_logs(bindir / "agent", [base, root, name, "--state-dir", lab / (tag + "-state")],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == name and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        return procs[before:]

    def stop_engine(engine):
        for process in reversed(engine):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()



    try:
        engine=launch_engine(BIN,"spans")
        for name,p in guards.items():
            for tool in ("get_file_info","read_file"):
                actual=actual_info(p) if tool=="get_file_info" else invoke(tool,{"path":str(p)})
                expected=expected_guard(name,tool,p)
                check(name+" "+tool+" exact old wire",actual==expected)
                check(name+" no outside marker","SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN" not in json.dumps(actual))
        check("ordinary, fallback and path controls covered",len(guards)==25 and set(guards)==set(GOLD))
        check("all synthetic sources identity bytes mode mtime unchanged",snapshot(list(root.iterdir())+[guards["outside"]])==before)
        stop_engine(engine)
    finally:
        for process in reversed(procs):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for f in logs:
            f.close()
