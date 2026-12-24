#!/usr/bin/env python3
"""Same host synthetic large text pagination, frozen original versus actual device Executor.
Cold = first call of a newly launched process; filesystem cache deliberately warm.
No production devices, credentials, writes via tools, or external networking.
"""
import argparse, json, pathlib, tempfile, random, re
from performance_benchmark import Direct, CLOCK, group_rss, percentiles, metadata, text_result, require

def make(root):
    root.mkdir()
    cases = {}
    def fixture(name, count, width, encoding, separators):
        path = root/name
        lines = [f"{i:06d} 日志 synthetic {'x'*width}" for i in range(count)]
        body = ''.join(line+separators[i%len(separators)] for i,line in enumerate(lines))
        data = body.encode(encoding)
        path.write_bytes(data)
        path.read_bytes()
        return path,lines,len(data)
    for label, data in [
        ('small', fixture('small.txt', 64, 10, 'utf-8', ['\n'])),
        ('lf8m', fixture('lf.txt', 100000, 64, 'utf-8', ['\n'])),
        ('mixed8m', fixture('mixed.txt', 100000, 64, 'utf-8', ['\r\n','\r','\n'])),
        ('u16', fixture('utf16.txt', 60000, 42, 'utf-16', ['\r\n','\n','\r'])),
        ('large', fixture('large.txt', 180000, 64, 'utf-8', ['\n'])),
        ('large_u16', fixture('large-utf16.txt', 120000, 42, 'utf-16', ['\r\n','\n','\r']))]:
        path, lines, size = data
        known = size<10*1024*1024
        require(known==(not label.startswith('large')), 'incorrect fixture size '+label)
        for location,offset in [('head',0),('middle',len(lines)//2),('tail',-32)]:
            # deep offset in >10MiB file but requested window remains within Rust bound.
            page = lines[offset:offset+32] if offset>=0 else lines[offset:]
            pos='start' if offset==0 else f'line {offset}'
            if offset<0:
                status=f'[Reading last 32 lines (total: {len(lines)} lines)]' if known else '[Reading last 32 lines]'
            else:
                status=f'[Reading 32 lines from {pos} (total: {len(lines)} lines, {len(lines)-offset-32} remaining)]' if known else f'[Reading 32 lines from {pos}]'
            cases[label+'_'+location] = ({'path':str(path), 'offset':offset,'length':32},status+'\n\n'+'\n'.join(page))
    return cases


def compare_edges(root,a,t):
    # Exact old/new device responses; original differs in its unbounded large-file
    # read policy, so do not call these deliberately rejected cases parity with it.
    cap=10*1024*1024
    cases=[]
    def file(name,data,reads):
        p=root/name
        p.write_bytes(data)
        for offset,length in reads:
            cases.append((name,{'path':str(p),'offset':offset,'length':length}))
    reads=[(0,0),(0,4),(10,6),(1000000000,1),(-1,1),(-8,1),(-10000,1)]
    file('shortmixed.txt',b'\r\na\r\nb\r\nc\n\n\r\n\xffend',reads)
    file('boundary.txt',b'a\n'*(cap//2),reads)
    # The known relative tail scan start falls in a UTF8 sequence: split off
    # an initial incomplete character; tail window must not retain that line.
    prefix=b'heading\n'*100 + b'\xe4'
    seed=b'\xbd\xa0first-partial\r\n'
    ending=b'\n\r\nlast-invalid-\xc3\xff\nlast\r\n'
    repeat=b'line\r\n\r\n\nmore\r'
    # Precisely cap bytes after prefix, so start splits the encoded character.
    filler_size=cap-len(seed)-len(ending)
    filler=(repeat*(filler_size//len(repeat)+1))[:filler_size]
    file('invalid-tail.txt',prefix+seed+filler+ending,reads)
    data=b'q\n'*100 + b'x'*(cap+32)
    file('huge-line.txt',data,[(0,4),(0,101),(0,102),(-1,1),(-2,1)])
    data=b'valid\n'*100 + b'x'*(150*1024)+b'\n' + b'y\n'*(cap//2)
    file('page-bound.txt',data,[(0,4),(100,1),(100,999999),(100,10000),(-10001,1)])
    file('u16-bound.txt',('甲\r\n乙\n丙\r\n'*(cap//16+10)).encode('utf-16'),reads)
    targets=[Direct('rust_before',root,a.upstream,a.before_bin_dir,t/'edges-before'),
             Direct('rust_core',root,a.upstream,a.bin_dir,t/'edges-after')]
    try:
        for name,args in cases:
            old=targets[0].call('read_file',args)
            new=targets[1].call('read_file',args)
            require(old==new, f'exact old/new difference {name} {args}: {str(old)[:300]} vs {str(new)[:300]}')
        return {'cases':len(cases),'exact':True}
    finally:
        for target in targets: target.close()

def group_hwm(pids):
    # Sum high-water RSS of each currently live synthetic process tree member,
    # not simultaneous aggregate peak; shared mappings may count twice.
    known={}
    for entry in pathlib.Path('/proc').iterdir():
        if not entry.name.isdecimal(): continue
        try:
            stat=(entry/'stat').read_text().rsplit(')',1)[1].split()
            status=(entry/'status').read_text()
            match=re.search(r'^VmHWM:\s+(\d+)\s+kB',status,re.M)
            known[int(entry.name)]=(int(stat[1]),int(match.group(1)) if match else 0)
        except (OSError,ValueError,IndexError):continue
    members=set(pids)
    while True:
        new={p for p,(ppid,_) in known.items() if ppid in members}-members
        if not new:break
        members|=new
    return sum(known[p][1] for p in members if p in known)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--upstream',type=pathlib.Path,required=True)
    p.add_argument('--bin-dir',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--before-bin-dir',type=pathlib.Path,required=True)
    a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    modes=['rust_before','rust_core','upstream_handlers','upstream_device_stdio']
    records={m:{} for m in modes}
    with tempfile.TemporaryDirectory(prefix='aic-pages-') as tmp:
        t=pathlib.Path(tmp)
        root=t/'files'
        cases=make(root)
        for mode in modes:
            records[mode]={case:{'cold_service':[],'cold_wall':[],'warm_service':[],'warm_wall':[]} for case in cases}
        started={m:[] for m in modes}
        rss={m:[] for m in modes}
        hwm={m:[] for m in modes}
        counter=0
        rng=random.Random(27)
        def measure(mode, target, key, temperature):
            args,expected=cases[key]
            begin=CLOCK()
            result=target.call('read_file',args)
            wall=CLOCK()-begin
            value=text_result(result)
            require(value==expected, f'{mode} {key} output differs: {value[:250]!r} expected {expected[:250]!r}')
            records[mode][key][temperature+'_service'].append(target.last_service_ns)
            records[mode][key][temperature+'_wall'].append(wall)
        edge_results=compare_edges(root,a,t)
        # 3 process-cold samples per case and mode, matched rotated order. Cache warm.
        for repeat in range(3):
            for key in cases:
                order=modes[repeat:]+modes[:repeat]
                for mode in order:
                    counter+=1
                    target=Direct(mode,root,a.upstream,a.before_bin_dir if mode=='rust_before' else a.bin_dir,t/f'home-{counter}')
                    try:
                        started[mode].append(target.ready_ns)
                        measure(mode,target,key,'cold')
                        rss[mode].append(group_rss(target.pids));hwm[mode].append(group_hwm(target.pids))
                    finally: target.close()
        # 4 batches × 12 shuffled case passes, rotate engine order for host drift.
        for repeat in range(len(modes)):
            order=modes[repeat%len(modes):]+modes[:repeat%len(modes)]
            keys=list(cases)*12
            rng.shuffle(keys)
            for mode in order:
                counter+=1
                target=Direct(mode,root,a.upstream,a.before_bin_dir if mode=='rust_before' else a.bin_dir,t/f'home-{counter}')
                try:
                    for key in cases: measure(mode,target,key,'warm') # warmup not retained
                    for key in cases:
                        records[mode][key]['warm_service'].clear() if repeat==0 else records[mode][key]['warm_service'].pop()
                        records[mode][key]['warm_wall'].clear() if repeat==0 else records[mode][key]['warm_wall'].pop()
                    for key in keys: measure(mode,target,key,'warm')
                    rss[mode].append(group_rss(target.pids));hwm[mode].append(group_hwm(target.pids))
                finally: target.close()
        host=metadata()
        for k in ['fixture_files','rounds','search_latency_samples_per_launch','search_capacity_probes','polling_ms','deferred_polling_ms']:host.pop(k,None)
        summary={'host':host,'startup':{m:percentiles(v) for m,v in started.items()},
            'rss_KiB':{m:{'min':min(v),'max':max(v),'samples':len(v)} for m,v in rss.items()},
            'sum_live_process_HWM_KiB':{m:{'min':min(v),'max':max(v),'samples':len(v)} for m,v in hwm.items()},
            'results':{mode:{case:{k:percentiles(v) for k,v in data.items()} for case,data in values.items()} for mode,values in records.items()},
            'edge_results':edge_results,'scope':'Actual Rust Executor before/after vs original handler; original wrapper is separate stdio overhead, no proprietary network. All warm filesystem. Cold first operation n=3; warm n=48 per cell. No host-level cache dropping.'}
        (a.output/'raw.json').write_text(json.dumps(records,indent=2))
        (a.output/'summary.json').write_text(json.dumps(summary,indent=2))
        print(json.dumps(summary,indent=2))
if __name__=='__main__': main()
