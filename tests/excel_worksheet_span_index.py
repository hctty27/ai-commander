#!/usr/bin/env python3
"""Exact45 ordinary worksheet borrowed attribute comparison; fixtures only, measured through real bounded worker."""
import argparse, hashlib, json, os, pathlib, random, re, stat, statistics, tempfile, warnings, zipfile
from excel_mcp_performance import Original, fixture, info_times, normalize, pairs, sha, warm_excel
from excel_direct_diagnostic import CountedRelay, DirectExcel, observed
from performance_benchmark import percentiles

SAMPLES=24
RNG=random.Random(20261226)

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
    # Attribute view controls: ordinary spans with exact old semantic/error
    # behavior, plus per-tag fallback and deliberately malformed style hints.
    first("attrs-literal",sheet('<row r="1" spans="1:4" x14ac:dyDescent="0.25"><c r="A1" t="n" s="0"><v>7</v></c><c r="B1" t="b"><v>1</v></c><c r="C1" t="str"><v>hello</v></c><c r="D1"/></row>'))
    first("attrs-escaped-row",sheet('<row r="&#49;"><c r="A1"><v>7</v></c></row>'))
    first("attrs-escaped-cell",sheet('<row r="1"><c r="&#65;1" t="&#110;"><v>7</v></c></row>'))
    first("attrs-unknown-row",sheet('<row r="1" customHeight="1"><c r="A1"><v>7</v></c></row>'))
    first("attrs-unknown-cell",sheet('<row r="1"><c r="A1" custom="x"><v>7</v></c></row>'))
    first("attrs-unicode",sheet('<row r="1"><c r="A1" custom="中文"><v>7</v></c></row>'))
    first("attrs-unknown-type",sheet('<row r="1"><c r="A1" t="unexpected"><v>7</v></c></row>'))
    first("attrs-duplicate-type",sheet('<row r="1"><c r="A1" t="n" t="s"><v>7</v></c></row>'))
    first("attrs-duplicate-row",sheet('<row r="1" r="2"><c r="A1"><v>7</v></c></row>'))
    first("attrs-malformed",sheet('<row r="1"><c r="A1" invalid><v>7</v></c></row>'))
    first("attrs-order-entity",sheet('<row r="1"><c r="bad" s="&unknown;"><v>7</v></c></row>'))
    first("attrs-style-invalid",sheet('<row r="1"><c r="A1" s="invalid"><v>7</v></c></row>'))
    first("attrs-style-empty",sheet('<row r="1"><c r="A1" s=""><v>7</v></c></row>'))
    first("attrs-style-escaped",sheet('<row r="1"><c r="A1" s="&#48;"><v>7</v></c></row>'))
    first("attrs-style-string",sheet('<row r="1"><c r="A1" t="str" s="invalid"><v>hello</v></c></row>'))
    first("attrs-iso",sheet('<row r="1"><c t="d" r="A1"><v>2026-12-25T20:10:30Z</v></c></row>'))
    first("attrs-iso-third",sheet('<row r="1"><c t="d" r="A1" s="0"><v>2026-12-25T20:10:30Z</v></c></row>'))
    first("attrs-iso-unknown",sheet('<row r="1"><c t="d" r="A1" custom="x"><v>2026-12-25T20:10:30Z</v></c></row>'))
    first("attrs-bad-coordinate",sheet('<row r="1"><c r="XFE1"><v>7</v></c></row>'))
    first("attrs-empty",sheet('<row r="1"/><row r="2"><c r="A2"/></row>'))
    # Ordered-error/empty-page controls for the changed read path.
    make('bad-workbook-root',[('xl/workbook.xml',b'<wrong/>')])
    make('empty-workbook',[('xl/workbook.xml',f'<workbook xmlns="{w}"><sheets/></workbook>'.encode())])
    make('bad-rel-root',[('xl/_rels/workbook.xml.rels',b'<wrong/>')])
    make('bad-first-sheet',[('xl/worksheets/sheet1.xml',wrong_root)])
    make('bad-styles-root',[('xl/styles.xml',b'<wrong/>')])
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

def guarded(engine,p,tool):
    # Native-only strict controls: timestamp normalization only for real
    # ordinary stat-backed metadata; errors compare the complete raw wire.
    can_normalize=tool=='get_file_info' and not p.is_symlink()
    before=info_times(p) if can_normalize else {}
    raw=engine.call(tool,{'path':str(p)})
    if can_normalize and not raw.get('isError'):
        after=info_times(p)
        assert 'created: ' in raw['content'][0]['text']
        r=normalize(raw,tool,before,after)
        return {**raw,'content':r['content']}
    return raw

def main():
    assert os.geteuid()!=0
    p=argparse.ArgumentParser()
    for name in ('old-bin','new-bin','old-driver','new-driver','upstream','out'):
        p.add_argument('--'+name,type=pathlib.Path,required=True)
    args=p.parse_args()
    old=args.old_bin.resolve();new=args.new_bin.resolve();up=args.upstream.resolve();out=args.out.resolve()
    result={'scope':'exact45 vs ordinary worksheet borrowed attribute candidate, both native musl bounded worker and local relay; original frozen stdio eligibility separately controlled','samples':SAMPLES,'sha256':{k:sha(v) for k,v in {'old_agent':old/'agent','new_agent':new/'agent','old_server':old/'server','new_server':new/'server','old_driver':args.old_driver,'new_driver':args.new_driver}.items()}}
    with tempfile.TemporaryDirectory(prefix='aic-excel-direct-diag-') as td:
        lab=pathlib.Path(td).resolve();root=lab/'allowed';fixture(root,up,lab)
        guards=guard_fixture(root,lab)
        before=snapshot(list(root.iterdir())+[guards['outside']])
        engines={}
        try:
            engines['old_relay']=CountedRelay(root,old,lab/'old-relay-home')
            engines['new_relay']=CountedRelay(root,new,lab/'new-relay-home')
            engines['old_direct']=DirectExcel(root,args.old_driver.resolve(),lab/'old-direct-home')
            engines['new_direct']=DirectExcel(root,args.new_driver.resolve(),lab/'new-direct-home')
            engines['original']=Original(root,up,lab/'original-home')
            warm_excel(root,engines['original'],engines['old_relay'])
            cases=pairs(root)
            for ext in ('xlsx','xlsm'):
                for stem in ('small','scale12'):
                    cases[f'{ext}/{stem}-info']=('get_file_info',{'path':str(root/f'{stem}.{ext}')})
                cases[f'{ext}/scale12-last-sheet']=('read_file',{'path':str(root/f'scale12.{ext}'),'sheet':'Data 12','offset':10,'length':50})
            assert len(cases)==20
            oracles={};eligible={};excluded={}
            native=[e for e in engines if e!='original']
            for name,(tool,params) in cases.items():
                rows={e:observed(t,tool,params) for e,t in engines.items()}
                oracle=rows['old_relay'][:2]
                assert all(rows[e][:2]==oracle for e in native),(name,'native mismatch',rows)
                assert not oracle[0]['isError'] and oracle[0]['content'],(name,oracle)
                if tool=='get_file_info':
                    want=1 if 'small-info' in name else 12 if 'scale12-info' in name else 5
                    content=oracle[0]['content'][0]['text']
                    assert all(f'[{i}] {{ name: Data {i+1},' in content for i in range(want)) and f'[{want}] {{ name:' not in content
                    assert 'errorMessage:' not in content
                oracles[name]=oracle
                if rows['original'][0]==oracle[0]:
                    eligible[name]=True
                else:
                    excluded[name]=rows['original'][0]
                    assert name.endswith('/scale12-last-sheet'),(name,'existing original equality lost')
                print('PASS native exact original eligibility',name,bool(eligible.get(name)),flush=True)
            expected={'late-root':'invalid worksheet root','ordered-invalid':'worksheet physical extent exceeds preview cell limit',
              'late-duplicate-cell':'mislocated or duplicate worksheet cell','late-large-xml':'invalid or oversized DOCX XML',
              'duplicate-part':'text outside XML root','unsafe-part':'unsafe ZIP entry name','link-part':'unsupported symlink or encrypted DOCX part',
              'expanded-limit':'expanded DOCX exceeds limit','entry-limit':'DOCX contains too many ZIP entries','oversized':'file exceeds bounded read size'}
            # zip 4.6.1 SharedBuilder::build stores central directory entries in
            # an IndexMap keyed by filename, with last duplicate winning. Actual
            # exact42 CI 51865689607 returned text outside XML root for duplicate
            # workbook.xml with trailing X. Keep that precise old rejection; no
            # production change or claim that duplicate enumeration detects it.
            whole_archive={'duplicate-part','unsafe-part','link-part','expanded-limit','entry-limit','invalid','oversized'}
            for name,file in guards.items():
                for tool in ('get_file_info','read_file'):
                    previous=guarded(engines['old_relay'],file,tool)
                    candidate=guarded(engines['new_relay'],file,tool)
                    assert previous==candidate,(name,tool,'strict native wire changed',previous,candidate)
                    raw=json.dumps(previous,ensure_ascii=False)
                    assert 'SYNTHETIC_OUTSIDE_METADATA_MUST_NOT_RETURN' not in raw
                    print('OBSERVED exact old guard response',name,tool,raw,flush=True)
                    if tool=='get_file_info' and name in expected:
                        assert expected[name] in raw and 'errorMessage:' in raw and 'isExcelFile: true' not in raw,(name,raw)
                    if name in whole_archive:
                        if tool=='get_file_info':
                            assert previous.get('isError') or ('errorMessage:' in raw and 'isExcelFile: true' not in raw),(name,raw)
                        else:
                            assert previous.get('isError'),(name,raw)
                    if name in ('outside','alias','dangling') or (name=='fifo' and tool=='read_file'):
                        assert previous.get('isError') or 'errorMessage:' in raw,(name,raw)
                    if tool=='read_file' and name.startswith('span-'):
                        markers={
                            'span-double-data':'worksheet sheetData missing or ambiguous',
                            'span-missing-row':'row reference required',
                            'span-missing-cell':'cell reference required',
                            'span-duplicate':'mislocated or duplicate worksheet cell',
                            'span-mislocated':'mislocated or duplicate worksheet cell',
                            'span-physical':'worksheet physical extent exceeds preview cell limit',
                            'span-merge-limit':'worksheet data extent exceeds preview cell limit',
                            'span-index-cap':'mislocated or duplicate worksheet cell',
                            'span-too-many':'too many XML elements',
                        }
                        if name in markers:
                            assert previous.get('isError') and markers[name] in raw,(name,raw)
                        elif name=='span-invalid-attr':
                            assert previous.get('isError'),(name,raw)
                        elif name in ('span-ordinary','span-inline','span-merge-valid'):
                            assert not previous.get('isError'),(name,raw)
                    print('PASS exact guard response',name,tool,flush=True)
            # Explicit selected-sheet control: malformed late sheet must NOT
            # move metadata's new all-sheet check into ordinary first-sheet reads.
            params={'path':str(guards['late-root']),'sheet':'Data 1'}
            a=engines['old_relay'].call('read_file',params);b=engines['new_relay'].call('read_file',params)
            assert a==b and not a.get('isError'),(a,b)
            print('PASS first sheet read unaffected by late malformed sheet',flush=True)
            # These exact old/new raw wires probe every transition around
            # the single reused archive. Marker checks prove the intended
            # prior error won, not merely that some error was returned.
            shapes=[
                ('bad-workbook-root',{'sheet':'No such sheet','range':'?'},'invalid workbook root'),
                ('duplicate-part',{'sheet':'No such sheet','range':'?'},'text outside XML root'),
                ('unsafe-part',{'sheet':'No such sheet','range':'?'},'unsafe ZIP entry name'),
                ('bad-rel-root',{'sheet':'No such sheet','range':'?'},'Sheet "No such sheet" not found'),
                ('bad-rel-root',{'sheet':'Data 1','range':'?'},'invalid workbook relationships'),
                ('bad-first-sheet',{'sheet':'No such sheet','range':'?'},'Sheet "No such sheet" not found'),
                ('bad-first-sheet',{'sheet':'Data 1','range':'?'},'invalid worksheet root'),
                ('ordered-invalid',{'sheet':'Data 3','range':'?'},'worksheet physical extent exceeds preview cell limit'),
                ('late-duplicate-cell',{'sheet':'Data 5','range':'?'},'mislocated or duplicate worksheet cell'),
                ('late-large-xml',{'sheet':'Data 5','range':'?'},'invalid or oversized DOCX XML'),
                ('bad-styles-root',{'sheet':'Data 1','range':'?'},'invalid Excel cell'),
                ('bad-styles-root',{'sheet':'Data 1','offset':999999},None),
                ('bad-styles-root',{'sheet':'Data 1'},'invalid Excel styles root'),
                ('late-root',{'sheet':'Data 1','offset':999999},None),
                ('late-root',{'sheet':'Data 5','offset':999999},'invalid worksheet root'),
                ('empty-workbook',{},None),
                ('attrs-style-invalid',{'offset':999999},None),
                ('attrs-bad-coordinate',{'range':'?'},'Excel cell outside bounds'),
            ]
            for i,(name,opts,marker) in enumerate(shapes):
                params={'path':str(guards[name]),**opts}
                previous=engines['old_relay'].call('read_file',params)
                candidate=engines['new_relay'].call('read_file',params)
                assert previous==candidate,(name,opts,previous,candidate)
                raw=json.dumps(previous,ensure_ascii=False)
                # JSON escapes the quote in missing sheet text; inspect the
                # real text blocks, not the serialization, for markers.
                body='\\n'.join(x.get('text','') for x in previous.get('content',[]))
                if marker is None:
                    assert not previous.get('isError') and previous.get('content'),(name,opts,raw)
                else:
                    assert previous.get('isError') and marker in body,(name,opts,raw)
                print('OBSERVED exact old read shape',i,name,json.dumps(opts),raw,flush=True)
                print('PASS exact read shape',i,name,flush=True)
            rows={n:[] for n in cases}
            for iteration in range(-2,SAMPLES):
                order=list(cases);RNG.shuffle(order)
                for name in order:
                    tool,params=cases[name];names=native+(['original'] if name in eligible else []);RNG.shuffle(names)
                    row={}
                    for e in names:
                        response,extra,wall=observed(engines[e],tool,params)
                        assert response==oracles[name][0] and (e=='original' or extra==oracles[name][1]),(name,e,'response changed')
                        row[e+'_wall_ns']=wall
                        if e.endswith('_direct'):
                            row[e+'_service_ns']=engines[e].service_ns
                            assert row[e+'_service_ns']<=wall
                        if e.endswith('_relay'):
                            row[e+'_deferred']=engines[e].deferred
                            row[e+'_polls']=engines[e].polls
                    if iteration>=0: rows[name].append(row)
            result.update(measurements=rows,eligible_original=list(eligible),excluded_original=excluded,summary={})
            for name,samples in rows.items():
                summary={key:percentiles([r[key] for r in samples]) for key in samples[0] if key.endswith('_ns')}
                for transport in ('direct_service','direct_wall','relay_wall'):
                    summary['median_new_over_old_'+transport]=statistics.median(r['new_'+transport+'_ns']/r['old_'+transport+'_ns'] for r in samples)
                result['summary'][name]=summary
                print('WORKSHEET_BORROWED_ATTR',name,json.dumps(summary),flush=True)
        finally:
            for engine in reversed(list(engines.values())):engine.close()
        assert snapshot(list(root.iterdir())+[guards['outside']])==before
        print('PASS fixture source bytes identity mode mtime unchanged',flush=True)
        result['fixture_integrity']=True;out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
if __name__=='__main__':main()
