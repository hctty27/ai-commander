"""Execute the actual native mutation entry point as a disposable standard Windows
account; compare exact bytes and NTFS descriptors, not a mock ACL."""
import json, pathlib, subprocess, sys, os, hashlib
base=pathlib.Path(sys.argv[1]); sid=sys.argv[2]
root=base/'Allowed'; report=base/'standard-report.txt'
exe=base/'file_view_candidate.exe'
cases=json.loads((base/'utf16_write_cases.json').read_text(encoding='utf-8'))
def emit(msg):
    with report.open('a',encoding='utf-8') as f:f.write(msg+'\n')
def check(label,condition):
    assert condition,label
    emit('PASS '+label)
def source(c):
    if 'raw' in c:return bytes.fromhex(c['raw'])
    text='a'*c['repeat'] if 'repeat' in c else c['initial']
    if c['enc']=='utf16':return b'\xff\xfe'+text.encode('utf-16-le')
    if c['enc']=='utf8bom':return b'\xef\xbb\xbf'+text.encode()
    return text.encode()
def operation(c,path):
    if c['op']=='edit':
        return dict(name='edit_block',args=dict(file_path=path,old_string=c['old'],new_string=c['content'],expected_replacements=c.get('expected',1)))
    return dict(name='write_file',args=dict(path=path,mode=c['op'],content=c['content']))
def invoke(req,write=True):
    cmd=[str(exe),str(root)]
    if write:cmd+=['--allow-write']
    r=subprocess.run(cmd,cwd=base,input=json.dumps(req),capture_output=True,encoding='utf-8',timeout=45,check=True)
    return json.loads(r.stdout)
def descriptors():
    ps=pathlib.Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    # The ACL is measured through the standard account's native .NET API.
    script="Get-ChildItem -LiteralPath '"+str(root).replace("'","''")+"' -File | Sort-Object Name | ForEach-Object { $_.Name + '|' + [IO.File]::GetAccessControl($_.FullName).Sddl }"
    r=subprocess.run([str(ps),'-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=30,check=True)
    return r.stdout.splitlines()
try:
    who=subprocess.run(['whoami','/user'],capture_output=True,text=True,timeout=10,check=True).stdout
    check('actual disposable standard user SID',sid in who)
    root.mkdir()
    outside=base/'outside.txt';outside.write_bytes(b'outside-safe')
    sources={}
    for c in cases:
        f=root/(c['name']+'.txt');before=source(c);f.write_bytes(before);sources[f.name]=before
    before_acl=descriptors()
    check('actual source NTFS descriptors collected',len(before_acl)==len(cases) and all('D:' in s and 'O:' in s for s in before_acl))
    first=next(c for c in cases if c['name']=='utf16-append')
    check('read-only executor refuses UTF16 append',invoke([operation(first,'utf16-append.txt')],False)[0].get('isError') is True and (root/'utf16-append.txt').read_bytes()==sources['utf16-append.txt'])
    read=invoke([dict(name='read_file',args=dict(path='utf16-append.txt',length=1))])[0]
    check('actual Windows UTF16 read',read['content'][0]['text'].endswith('测试'))
    results=invoke([operation(c,c['name']+'.txt') for c in cases])
    check('one response per exact case',len(results)==len(cases))
    for c,res in zip(cases,results):
        f=root/(c['name']+'.txt');before=sources[f.name];after=f.read_bytes();err=bool(res.get('isError'))
        emit('WINDOWS_ACTUAL '+json.dumps(dict(name=c['name'],before=len(before),after=len(after),sha=hashlib.sha256(after).hexdigest(),error=err,changed=after!=before,text=res.get('content',[{}])[0].get('text','')[:180]),ensure_ascii=True))
        if c['name'] in ('utf8-append','utf8-bom-append'):
            check(c['name'],not err and after==before+c['content'].encode())
        elif c['name'] in ('utf8-edit','utf8-bom-edit'):
            check(c['name'],not err and after==before.replace(c['old'].encode(),c['content'].encode()))
        elif c['op']=='rewrite':
            check(c['name']+' explicit rewrite contract unchanged',not err and after==c['content'].encode())
        elif c['name'] in ('utf16-append','utf16-empty','utf16-output-exact'):
            check(c['name']+' encoded append',not err and after==before+c['content'].encode('utf-16-le'))
        elif c['name'] in ('utf16-edit','utf16-repeat-edit','utf16-repeat-astral-edit'):
            check(c['name']+' encoded edit',not err and after==before.replace(c['old'].encode('utf-16-le'),c['content'].encode('utf-16-le')))
        else:
            check(c['name']+' refusal and unchanged bytes',err and after==before)
    check('actual owner and NTFS DACL exact before/after',before_acl==descriptors())
    for op in ('append','edit'):
        check('outside '+op+' refused',invoke([operation(dict(op=op,old='outside',content='bad'),'../outside.txt')])[0].get('isError') is True and outside.read_bytes()==b'outside-safe')
    check('no staged temporary files',not list(root.glob('.ai-commander-*.tmp')))
    emit('PASS Windows actual standard-account native encoding proof')
except Exception as e:
    emit('FAIL '+repr(e)[:2000]);raise
