#!/usr/bin/env python3
"""Directory listing benchmark: original frozen handler and remote-device stdio,
actual Rust Executor, warmed filesystem, no external network or real files."""
import argparse,json,pathlib,tempfile,random
from performance_benchmark import Direct,CLOCK,group_rss,percentiles,metadata,text_result,require

def make(root):
    root.mkdir()
    def directory(name,files):
        p=root/name
        p.mkdir(parents=True,exist_ok=True)
        for i in range(files): (p/f'文件-{i:04d}.txt').write_text('synthetic')
        return p
    flat=directory('flat',900)
    nested=directory('nested',25)
    for d in range(8): directory(f'nested/package-{d:02d}',80)
    deep=directory('deep',8)
    for i in range(6):
        directory(f'deep/pkg-{i:02d}',4)
        for j in range(3): directory(f'deep/pkg-{i:02d}/sub-{j:02d}',32)
    limited=directory('limited',4)
    for i in range(3): directory(f'limited/cap-{i:02d}',140)
    links=directory('links',30)
    dest=directory('links/destination',30)
    (links/'alias').symlink_to('destination',target_is_directory=True)
    (links/'file-alias').symlink_to('文件-0000.txt')
    (links/'broken').symlink_to('absent')
    over=directory('over',1200)
    # Independent oracle: ordinary, ASCII/CJK paths; directory traversal follows
    # only our own known internal aliases. All timed outputs fit common limits.
    def expected(path,depth,relative=pathlib.Path(),top=True):
        if path.is_file() and top: return [f'[FILE] {path.name}']
        if depth==0:return []
        entries=sorted(path.iterdir(),key=lambda p:p.name)
        count=len(entries)
        take=count if top else min(count,100)
        out=[]
        for e in entries[:take]:
            rel=relative/e.name
            isdir=e.is_dir()
            out.append(f'[{"DIR" if isdir else "FILE"}] {rel}')
            if isdir and depth>1:out.extend(expected(e,depth-1,rel,False))
        if take<count:out.append(f'[WARNING] {relative}: {count-take} items hidden (showing first {take} of {count} total)')
        return out
    cases={}
    for label,path,depth in [('flat_900',flat,1),('nested_8x80',nested,2),('deep_tree',deep,3),('nested_limit',limited,2),
                             ('internal_links',links,2),('file',flat/'文件-0000.txt',2)]:
        value='\n'.join(expected(path,depth))
        require(len(value.splitlines())<=1000,'fixture exceeds common output bounds')
        cases[label]=({'path':str(path),'depth':depth},value)
    # Explicitly non-equivalent caps: verify separately, do not benchmark.
    return cases,over

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--upstream',type=pathlib.Path,required=True)
    p.add_argument('--bin-dir',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    modes=['rust_core','upstream_handlers','upstream_device_stdio']
    with tempfile.TemporaryDirectory(prefix='aic-list-') as tmp:
        t=pathlib.Path(tmp);root=t/'files';cases,over=make(root)
        records={m:{case:{'cold_service':[],'cold_wall':[],'warm_service':[],'warm_wall':[]} for case in cases} for m in modes}
        started={m:[] for m in modes};rss={m:[] for m in modes};caps={}
        counter=0;rng=random.Random(27)
        def target(mode):
            nonlocal counter
            counter+=1
            return Direct(mode,root,a.upstream,a.bin_dir,t/f'home-{counter}')
        def measure(mode,tgt,key,temperature):
            args,expected=cases[key]
            begin=CLOCK();result=tgt.call('list_directory',args);wall=CLOCK()-begin
            actual=text_result(result)
            if actual!=expected:
                al=actual.splitlines();el=expected.splitlines()
                diff=next(((i,x,y) for i,(x,y) in enumerate(zip(al,el)) if x!=y),None)
                raise RuntimeError(f'{mode} {key}: {len(al)} vs {len(el)} rows; first difference {diff}')
            if temperature:
                tracks=records[mode][key]
                tracks[temperature+'_service'].append(tgt.last_service_ns)
                tracks[temperature+'_wall'].append(wall)
        for repeat in range(3):
            for key in cases:
                for mode in modes[repeat:]+modes[:repeat]:
                    t1=target(mode)
                    try:
                        started[mode].append(t1.ready_ns)
                        measure(mode,t1,key,'cold')
                        rss[mode].append(group_rss(t1.pids))
                    finally:t1.close()
        for repeat in range(3):
            keys=list(cases)*12;rng.shuffle(keys)
            for mode in modes[repeat:]+modes[:repeat]:
                t1=target(mode)
                try:
                    for key in cases:measure(mode,t1,key,None)
                    for key in keys:measure(mode,t1,key,'warm')
                    rss[mode].append(group_rss(t1.pids))
                    if repeat==0:
                        value=text_result(t1.call('list_directory',{'path':str(over),'depth':1})).splitlines()
                        expected=[f'[FILE] 文件-{i:04d}.txt' for i in range(1200 if mode!='rust_core' else 1000)]
                        if mode=='rust_core':expected.append('[WARNING] over: 200 items hidden (showing first 1000 of 1200 total)')
                        require(value==expected,f'{mode} bounded output behavior changed')
                        caps[mode]=len(value)
                finally:t1.close()
        host=metadata()
        for k in ['fixture_files','rounds','search_latency_samples_per_launch','search_capacity_probes','polling_ms','deferred_polling_ms']:host.pop(k,None)
        summary={'host':host,'rows':{k:len(v[1].splitlines()) for k,v in cases.items()},'non_equivalent_caps':caps,
            'startup':{m:percentiles(v) for m,v in started.items()},
            'rss_KiB':{m:{'min':min(v),'max':max(v),'samples':len(v)} for m,v in rss.items()},
            'results':{m:{case:{k:percentiles(v) for k,v in data.items()} for case,data in values.items()} for m,values in records.items()},
            'scope':'Actual handler/Executor plus original device stdio path separately. All filesystem cache warm. Cold first process call n=3, warm n=36 per cell. Non-equivalent safety caps verified separately, not timed.'}
        (a.output/'raw.json').write_text(json.dumps(records,indent=2))
        (a.output/'summary.json').write_text(json.dumps(summary,indent=2))
        print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
