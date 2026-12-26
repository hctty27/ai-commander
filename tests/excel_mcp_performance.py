#!/usr/bin/env python3
"""Focused paired local public MCP Excel benchmark. Synthetic file-only, no network beyond loopback."""
import argparse, datetime as dt, hashlib, json, math, os, pathlib, random, re, statistics
import subprocess, tempfile, time, zipfile
from performance_benchmark import Loopback, Pipe, env_for, percentiles
HERE=pathlib.Path(__file__).resolve().parent
CLOCK=time.perf_counter_ns
RNG=random.Random(20261225)
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def rss(pid):
    m=re.search(r'^VmRSS:\s+(\d+) kB$',pathlib.Path(f'/proc/{pid}/status').read_text(),re.M)
    assert m
    return int(m[1])
class Original:
    def __init__(self, root, upstream, home):
        start=CLOCK()
        env=env_for(home)
        cfg=home/'.claude-server-commander'
        cfg.mkdir()
        (cfg/'config.json').write_text(json.dumps({'allowedDirectories':[str(root)],'telemetryEnabled':False,
            'pendingWelcomeOnboarding':False,'welcomeOnboardingEligible':False,'fileReadLineLimit':1000,
            'fileWriteLineLimit':50,'defaultShell':'/bin/sh','blockedCommands':['*']}))
        self.pipe=Pipe(['node',HERE/'upstream_read_argument_parity.mjs',upstream],home,env)
        self.seq=0
        try:
            init=self.rpc('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'desktop-commander-client','version':'1'}})
            assert init['serverInfo']['version']=='0.3.9'
            self.pipe.send({'jsonrpc':'2.0','method':'notifications/initialized'})
            self.ready_ns=CLOCK()-start
            assert str(root) in json.dumps(self.rpc('tools/call',{'name':'get_config','arguments':{}}))
            self.pids=[self.pipe.pid]
        except BaseException:
            self.pipe.close()
            raise
    def rpc(self,method,params,timeout=30):
        self.seq+=1
        self.pipe.send({'jsonrpc':'2.0','id':self.seq,'method':method,'params':params})
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            line=self.pipe.line(max(.01,deadline-time.monotonic()))
            try: response=json.loads(line)
            except ValueError: continue
            if isinstance(response,dict) and response.get('id')==self.seq:
                assert 'result' in response,response
                return response['result']
        raise RuntimeError('original stdio MCP response deadline')
    def call(self,name,args):
        return self.rpc('tools/call',{'name':name,'arguments':args})
    def close(self): self.pipe.close()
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
                seconds=dt.datetime.fromisoformat(val.replace('Z','+00:00')).timestamp()
                assert min(t0[key],t1[key])-1 <= seconds <= max(t0[key],t1[key])+1,(key,val,t0,t1)
                return key+': "<verified-ISO-time>"'
            block['text']=re.sub(r'(?m)^(created|modified|accessed): ([^\n]+)$',replace,block['text'])
        assert seen=={'created','modified','accessed'},seen
    return {'isError':bool(r.get('isError')),'content':c}
def call(engine,tool,args):
    p=pathlib.Path(args['path'])
    a=info_times(p) if tool=='get_file_info' else {}
    t=CLOCK(); r=engine.call(tool,args); elapsed=CLOCK()-t
    b=info_times(p) if tool=='get_file_info' else {}
    return normalize(r,tool,a,b),elapsed
def warm_excel(root,original,native):
    args={'path':str(root/'small.xlsx'),'sheet':'Data 1'}
    transient={"isError":True,"content":[{"type":"text","text":"Error: Can't read small.xlsx yet: Desktop Commander is still loading its Excel support (it starts right after launch). Try again in a few seconds."}]}
    deadline=time.monotonic()+30
    retries=0
    while True:
        remain=deadline-time.monotonic()
        assert remain>0,'original Excel support did not load within 30 seconds'
        raw=original.rpc('tools/call',{'name':'read_file','arguments':args},timeout=remain)
        response=normalize(raw,'read_file',{}, {})
        if response!=transient:
            assert not response['isError'],response
            break
        retries+=1
        time.sleep(min(.25,max(0,deadline-time.monotonic())))
    joined='\n'.join(b.get('text','') for b in response['content'])
    assert 'cell-0-1-2' in joined and '101' in joined,'expected original small cells missing'
    native_response,_=call(native,'read_file',args)
    assert native_response==response,'small warmup response mismatch'
    print('EXCEL_WARMUP',json.dumps({'original_transient_retries':retries,'expected_cells':True,'exact':True}),flush=True)
def fixture(root,upstream,lab):
    root.mkdir()
    home=lab/'seed-home'
    subprocess.run(['node',HERE/'excel_mcp_performance_upstream.mjs',root,upstream,'seed'],env=env_for(home),cwd=home,check=True,timeout=90)
    for p in root.glob('*.xlsx'):
        with zipfile.ZipFile(p) as src, zipfile.ZipFile(p.with_suffix('.xlsm'),'w',compression=zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                data=src.read(info.filename)
                if info.filename=='[Content_Types].xml':
                    old=b'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'
                    assert data.count(old)==1
                    data=data.replace(old,b'application/vnd.ms-excel.sheet.macroEnabled.main+xml')
                assert len(data)<=1024*1024,(p,info.filename,len(data))
                dst.writestr(info,data)
    for p in root.iterdir(): p.chmod(0o640);p.read_bytes()
    assert len(list(root.iterdir()))==10
def pairs(root):
    cases={}
    for ext in ['xlsx','xlsm']:
        for workbook,kind,params in [
            ('small','small-all',{'sheet':'Data 1'}),
            ('dense','dense-page',{'sheet':'Data 1','offset':100,'length':60}),
            ('dense','dense-range',{'range':"'Data 1'!B3:F100"}),
            ('sparse','sparse-range',{'range':"'Data 1'!A400:J460"}),
            ('sparse','sparse-tail',{'sheet':'Data 1','offset':-40}),
            ('multi','multi-sheet',{'sheet':'Data 4','offset':10,'length':50}),
            ('multi','multi-info',None),
        ]:
            args={'path':str(root/f'{workbook}.{ext}')}
            if params is not None: args.update(params)
            cases[f'{ext}/{kind}']=('get_file_info' if params is None else 'read_file',args)
    return cases
def main():
    assert os.geteuid()!=0,'benchmark must be nonroot'
    p=argparse.ArgumentParser();p.add_argument('--bin',type=pathlib.Path,required=True);p.add_argument('--upstream',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args()
    bins=a.bin.resolve();up=a.upstream.resolve();out=a.out.resolve()
    result={'scope':'actual original local stdio MCP vs actual native local relay MCP; no WAN','samples_per_eligible':36,'seed':20261225,'kernel':os.uname().release,'affinity':sorted(os.sched_getaffinity(0)),'cpu':next((x for x in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),'unknown'),'agent_sha256':sha(bins/'agent'),'server_sha256':sha(bins/'server'),'upstream':subprocess.check_output(['git','-C',str(up),'rev-parse','HEAD'],text=True).strip()}
    assert result['upstream']=='f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4'
    with tempfile.TemporaryDirectory(prefix='aic-excel-mcp-bench-') as td:
        lab=pathlib.Path(td);root=lab/'allowed';fixture(root,up,lab)
        before={f.name:(sha(f),f.stat().st_mode,f.stat().st_mtime_ns) for f in root.iterdir()}
        engines={}
        try:
            engines['native']=Loopback(root,bins,lab/'native-home')
            engines['original']=Original(root,up,lab/'original-home')
            result['process_startup_ms']={e:[t.ready_ns/1e6] for e,t in engines.items()}
            warm_excel(root,engines['original'],engines['native'])
            cases=pairs(root);oracle={};excluded={}
            for name,(tool,args) in cases.items():
                outputs={e:call(t,tool,args)[0] for e,t in engines.items()}
                if outputs['native']==outputs['original'] and not outputs['native']['isError'] and outputs['native']['content']:
                    if name.endswith('/small-all'):
                        joined='\n'.join(b.get('text','') for b in outputs['native']['content'])
                        assert 'cell-0-1-2' in joined and '101' in joined,(name,'expected synthetic cells missing')
                    oracle[name]=outputs['native']
                else:
                    excluded[name]=outputs
            result['excluded']={n:{'reason':'tool error' if any(x['isError'] for x in v.values()) else 'complete content mismatch or empty content','responses':v} for n,v in excluded.items()};result['eligible']=list(oracle)
            print('ELIGIBLE',json.dumps(list(oracle)), 'EXCLUDED', json.dumps(list(excluded)),flush=True)
            out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
            assert any('/small-all' in n for n in oracle),'no exact successful small ordinary control'
            measurements={n:[] for n in oracle}
            for iteration in range(-2,36):
                order=list(oracle);RNG.shuffle(order)
                for name in order:
                    tool,args=cases[name];es=list(engines);RNG.shuffle(es);row={}
                    for e in es:
                        response,elapsed=call(engines[e],tool,args)
                        assert response==oracle[name],(name,e,'response changed')
                        row[e]=elapsed
                        row[e+'_rss_kib']=sum(rss(pid) for pid in engines[e].pids)
                    if iteration>=0: measurements[name].append(row)
            result['measurements']=measurements;result['summary']={}
            for name,rows in measurements.items():
                result['summary'][name]={e:percentiles([r[e] for r in rows]) for e in engines}
                result['summary'][name]['paired_median_native_over_original']=statistics.median(r['native']/r['original'] for r in rows)
                result['summary'][name]['rss_kib_p50']={e:statistics.median(r[e+'_rss_kib'] for r in rows) for e in engines}
                print('BENCH',name,json.dumps(result['summary'][name]),flush=True)
        finally:
            for e in reversed(list(engines.values())):e.close()
        for i in range(2):
            order=['native','original'];RNG.shuffle(order)
            for e in order:
                t=Loopback(root,bins,lab/f'native-startup-{i}') if e=='native' else Original(root,up,lab/f'original-startup-{i}')
                try: result['process_startup_ms'][e].append(t.ready_ns/1e6)
                finally: t.close()
        print('STARTUP_MS',json.dumps(result['process_startup_ms']),flush=True)
        assert before=={f.name:(sha(f),f.stat().st_mode,f.stat().st_mtime_ns) for f in root.iterdir()}
        result['fixture_integrity']=True
        out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
if __name__=='__main__':main()
