#!/usr/bin/env python3
"""Native metadata archive-reuse regression. Exact guard wires captured from
CI 51869021988 job 160361430329; six successful metadata variants were
confirmed against frozen Desktop Commander v0.3.9 there. Self-contained
synthetic OOXML equivalents; no upstream runtime, timing, or user files.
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
    # First malformed later worksheet, and ordered first of two malformed
    # worksheets. These are not original-oracle cases; old native exact wire
    # is the compatibility/security authority.
    w='http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    wrong_root=f'<wrong xmlns="{w}"/>'.encode()
    bad_extent=f'<worksheet xmlns="{w}"><sheetData><row r="100001"><c r="A100001"><v>1</v></c></row></sheetData></worksheet>'.encode()
    duplicate_cell=f'<worksheet xmlns="{w}"><sheetData><row r="2"><c r="A2"><v>1</v></c><c r="A2"><v>2</v></c></row></sheetData></worksheet>'.encode()
    make('late-root',[('xl/worksheets/sheet5.xml',wrong_root)])
    make('ordered-invalid',[('xl/worksheets/sheet3.xml',bad_extent),('xl/worksheets/sheet5.xml',wrong_root)])
    make('late-duplicate-cell',[('xl/worksheets/sheet5.xml',duplicate_cell)])
    make('late-large-xml',[('xl/worksheets/sheet5.xml',b'X'*(1024*1024+1))])
    make('duplicate-part',extra=[('xl/workbook.xml',b'X')])
    make('unsafe-part',extra=[('../synthetic-unsafe-part',b'X')])
    link=zipfile.ZipInfo('synthetic-link')
    link.create_system=3
    link.external_attr=(stat.S_IFLNK|0o777)<<16
    make('link-part',extra=[(link,b'outside')])
    make('expanded-limit',extra=[('synthetic-expanded',b'X'*(32*1024*1024))])
    make('entry-limit',extra=[(f'synthetic-{i}',b'X') for i in range(513)])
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
            block['text']=re.sub(r'(?m)^(created|modified|accessed): ([^\n]+) in observed full wire are actual source size,
# ISO timestamps, and the private synthetic temporary directory.
GOLD = json.loads(r'''{
  "late-root": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid worksheet root"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "ordered-invalid": {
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
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "late-duplicate-cell": {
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
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "late-large-xml": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid or oversized DOCX XML"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "duplicate-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: text outside XML root"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "text outside XML root"
        }
      ],
      "isError": true
    }
  },
  "unsafe-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: unsafe ZIP entry name"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "unsafe ZIP entry name"
        }
      ],
      "isError": true
    }
  },
  "link-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: unsupported symlink or encrypted DOCX part"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "unsupported symlink or encrypted DOCX part"
        }
      ],
      "isError": true
    }
  },
  "expanded-limit": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: expanded DOCX exceeds limit"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "expanded DOCX exceeds limit"
        }
      ],
      "isError": true
    }
  },
  "entry-limit": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: DOCX contains too many ZIP entries"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "DOCX contains too many ZIP entries"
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
GRID = json.dumps([[f"cell-0-{r}-{c}" if (r+c)%3==0 else r*100+c
                    for c in range(1,11)] for r in range(1,151)], separators=(",",":"))

def tblock(text): return {"type":"text","text":text}

def actual_info(p):
    before = info_times(p) if p.exists() and not p.is_symlink() else {}
    raw = invoke("get_file_info", {"path":str(p)})
    if before and not raw.get("isError"):
        return {**raw, "content": normalize(raw,"get_file_info",before,info_times(p))["content"]}
    return raw

def expected_guard(name,tool,p):
    obj = json.loads(json.dumps(GOLD[name][tool]))
    txt = obj["content"][0]["text"]
    obj["content"][0]["text"] = txt.replace("<fixture-size>",str(p.lstat().st_size)).replace("<fixture-path>",str(p)).replace("<verified-grid>",GRID)
    return obj

with tempfile.TemporaryDirectory(prefix="aic-excel-metadata-native-") as td:
    lab=pathlib.Path(td).resolve()
    root=lab/"allowed"
    root.mkdir()
    books={}
    for ext in ("xlsx","xlsm"):
        for stem,rows,cols,count in (("small",20,5,1),("multi",150,10,5),("scale12",150,10,12)):
            p=root/f"{stem}.{ext}"
            make_book(p,rows,cols,count)
            books[p]=(rows,cols,count)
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
        name = "excel-metadata-reuse-" + tag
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
        engine=launch_engine(BIN,"metadata")
        for p,(rows,cols,count) in books.items():
            lines=[f"size: {p.stat().st_size}",'created: "<verified-ISO-time>"',
                   'modified: "<verified-ISO-time>"','accessed: "<verified-ISO-time>"',
                   "isDirectory: false","isFile: true","permissions: 640","fileType: excel","sheets: "]
            lines.extend(f"  [{i}] {{ name: Data {i+1}, rowCount: {rows}, colCount: {cols} }}" for i in range(count))
            lines.append("isExcelFile: true")
            actual=actual_info(p)
            want={"content":[tblock("\n".join(lines))]}
            check(p.name+" exact ordered metadata", actual==want)
        for name,p in guards.items():
            for tool in ("get_file_info","read_file"):
                actual=actual_info(p) if tool=="get_file_info" else invoke(tool,{"path":str(p)})
                expected=expected_guard(name,tool,p)
                check(name+" "+tool+" exact old wire",actual==expected)
                check(name+" no outside marker","SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN" not in json.dumps(actual))
        p=guards["late-root"]
        actual=invoke("read_file",{"path":str(p),"sheet":"Data 1"})
        check("explicit first-sheet read unaffected",actual==expected_guard("late-root","read_file",p))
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
,replace,block['text'])
        assert seen=={'created','modified','accessed'},seen
    return {'isError':bool(r.get('isError')),'content':c}

# The only varying fields in observed full wire are actual source size,
# ISO timestamps, and the private synthetic temporary directory.
GOLD = json.loads(r'''{
  "late-root": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid worksheet root"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "ordered-invalid": {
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
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "late-duplicate-cell": {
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
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "late-large-xml": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: invalid or oversized DOCX XML"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "[Sheet: 'Data 1' from <fixture-path>]\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: \"Data 1!E5\", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n<verified-grid>"
        }
      ]
    }
  },
  "duplicate-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: text outside XML root"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "text outside XML root"
        }
      ],
      "isError": true
    }
  },
  "unsafe-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: unsafe ZIP entry name"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "unsafe ZIP entry name"
        }
      ],
      "isError": true
    }
  },
  "link-part": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: unsupported symlink or encrypted DOCX part"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "unsupported symlink or encrypted DOCX part"
        }
      ],
      "isError": true
    }
  },
  "expanded-limit": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: expanded DOCX exceeds limit"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "expanded DOCX exceeds limit"
        }
      ],
      "isError": true
    }
  },
  "entry-limit": {
    "get_file_info": {
      "content": [
        {
          "type": "text",
          "text": "size: <fixture-size>\ncreated: \"<verified-ISO-time>\"\nmodified: \"<verified-ISO-time>\"\naccessed: \"<verified-ISO-time>\"\nisDirectory: false\nisFile: true\npermissions: 640\nfileType: excel\nerrorMessage: DOCX contains too many ZIP entries"
        }
      ]
    },
    "read_file": {
      "content": [
        {
          "type": "text",
          "text": "DOCX contains too many ZIP entries"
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
GRID = json.dumps([[f"cell-0-{r}-{c}" if (r+c)%3==0 else r*100+c
                    for c in range(1,11)] for r in range(1,151)], separators=(",",":"))

def tblock(text): return {"type":"text","text":text}

def actual_info(p):
    before = info_times(p) if p.exists() and not p.is_symlink() else {}
    raw = invoke("get_file_info", {"path":str(p)})
    if before and not raw.get("isError"):
        return {**raw, "content": normalize(raw,"get_file_info",before,info_times(p))["content"]}
    return raw

def expected_guard(name,tool,p):
    obj = json.loads(json.dumps(GOLD[name][tool]))
    txt = obj["content"][0]["text"]
    obj["content"][0]["text"] = txt.replace("<fixture-size>",str(p.lstat().st_size)).replace("<fixture-path>",str(p)).replace("<verified-grid>",GRID)
    return obj

with tempfile.TemporaryDirectory(prefix="aic-excel-metadata-native-") as td:
    lab=pathlib.Path(td).resolve()
    root=lab/"allowed"
    root.mkdir()
    books={}
    for ext in ("xlsx","xlsm"):
        for stem,rows,cols,count in (("small",20,5,1),("multi",150,10,5),("scale12",150,10,12)):
            p=root/f"{stem}.{ext}"
            make_book(p,rows,cols,count)
            books[p]=(rows,cols,count)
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
        name = "excel-metadata-reuse-" + tag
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
        engine=launch_engine(BIN,"metadata")
        for p,(rows,cols,count) in books.items():
            lines=[f"size: {p.stat().st_size}",'created: "<verified-ISO-time>"',
                   'modified: "<verified-ISO-time>"','accessed: "<verified-ISO-time>"',
                   "isDirectory: false","isFile: true","permissions: 640","fileType: excel","sheets: "]
            lines.extend(f"  [{i}] {{ name: Data {i+1}, rowCount: {rows}, colCount: {cols} }}" for i in range(count))
            lines.append("isExcelFile: true")
            actual=actual_info(p)
            want={"content":[tblock("\n".join(lines))]}
            check(p.name+" exact ordered metadata", actual==want)
        for name,p in guards.items():
            for tool in ("get_file_info","read_file"):
                actual=actual_info(p) if tool=="get_file_info" else invoke(tool,{"path":str(p)})
                expected=expected_guard(name,tool,p)
                check(name+" "+tool+" exact old wire",actual==expected)
                check(name+" no outside marker","SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN" not in json.dumps(actual))
        p=guards["late-root"]
        actual=invoke("read_file",{"path":str(p),"sheet":"Data 1"})
        check("explicit first-sheet read unaffected",actual==expected_guard("late-root","read_file",p))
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
