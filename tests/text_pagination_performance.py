#!/usr/bin/env python3
"""Same host synthetic large text pagination, frozen original versus actual device Executor.
Cold = first call of a newly launched process; filesystem cache deliberately warm.
No production devices, credentials, writes via tools, or external networking.
"""
import argparse, json, pathlib, tempfile, random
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
        ('lf8m', fixture('lf.txt', 100000, 64, 'utf-8', ['\n'])),
        ('mixed8m', fixture('mixed.txt', 100000, 64, 'utf-8', ['\r\n','\r','\n'])),
        ('u16', fixture('utf16.txt', 60000, 42, 'utf-16', ['\r\n','\n','\r'])),
        ('large', fixture('large.txt', 180000, 64, 'utf-8', ['\n']))]:
        path, lines, size = data
        known = size<10*1024*1024
        require(known==(label!='large'), 'incorrect fixture size '+label)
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

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--upstream',type=pathlib.Path,required=True)
    p.add_argument('--bin-dir',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True)
    modes=['rust_core','upstream_handlers','upstream_device_stdio']
    records={m:{} for m in modes}
    with tempfile.TemporaryDirectory(prefix='aic-pages-') as tmp:
        t=pathlib.Path(tmp)
        root=t/'files'
        cases=make(root)
        for mode in modes:
            records[mode]={case:{'cold_service':[],'cold_wall':[],'warm_service':[],'warm_wall':[]} for case in cases}
        started={m:[] for m in modes}
        rss={m:[] for m in modes}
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
        # 3 process-cold samples per case and mode, matched rotated order. Cache warm.
        for repeat in range(3):
            for key in cases:
                order=modes[repeat:]+modes[:repeat]
                for mode in order:
                    counter+=1
                    target=Direct(mode,root,a.upstream,a.bin_dir,t/f'home-{counter}')
                    try:
                        started[mode].append(target.ready_ns)
                        measure(mode,target,key,'cold')
                        rss[mode].append(group_rss(target.pids))
                    finally: target.close()
        # 4 batches × 6 shuffled case passes, rotate engine order for host drift.
        for repeat in range(4):
            order=modes[repeat%3:]+modes[:repeat%3]
            keys=list(cases)*6
            rng.shuffle(keys)
            for mode in order:
                counter+=1
                target=Direct(mode,root,a.upstream,a.bin_dir,t/f'home-{counter}')
                try:
                    for key in cases: measure(mode,target,key,'warm') # warmup not retained
                    for key in cases:
                        records[mode][key]['warm_service'].clear() if repeat==0 else records[mode][key]['warm_service'].pop()
                        records[mode][key]['warm_wall'].clear() if repeat==0 else records[mode][key]['warm_wall'].pop()
                    for key in keys: measure(mode,target,key,'warm')
                    rss[mode].append(group_rss(target.pids))
                finally: target.close()
        summary={'host':metadata(),'startup':{m:percentiles(v) for m,v in started.items()},
            'rss_KiB':{m:{'min':min(v),'max':max(v),'samples':len(v)} for m,v in rss.items()},
            'results':{mode:{case:{k:percentiles(v) for k,v in data.items()} for case,data in values.items()} for mode,values in records.items()},
            'scope':'Actual Rust Executor vs original handler; original wrapper is separate stdio overhead, no proprietary network. All warm filesystem. Cold first operation n=3; warm n=24 per cell. No host-level cache dropping.'}
        (a.output/'raw.json').write_text(json.dumps(records,indent=2))
        (a.output/'summary.json').write_text(json.dumps(summary,indent=2))
        print(json.dumps(summary,indent=2))
if __name__=='__main__': main()
