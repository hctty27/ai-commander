"""Rebuild synthetic eligible and whole-document fallback fixture structure.

Only locally generated glyph outlines and synthetic text. Existing reference
generator scripts are run with fresh temporary paths, never on user PDFs.
Requires previously installed fontTools and PyMuPDF. No dependency install.
"""
import argparse, hashlib, json, re, runpy, shutil, tempfile
from pathlib import Path
import fitz
from io import BytesIO
from fontTools.ttLib import TTFont

def main():
    ap=argparse.ArgumentParser();ap.add_argument("output",type=Path);a=ap.parse_args()
    root=a.output.resolve()
    for d in ("eligible","negative","space-oracle"): (root/d).mkdir(parents=True,exist_ok=True)
    provenance=Path(__file__).parent/"provenance"
    eligible=root/"eligible"; negative=root/"negative"; spaces=root/"space-oracle"
    with tempfile.TemporaryDirectory() as td:
        temporary=Path(td)
        p=temporary/"make_fixture.py";shutil.copyfile(provenance/"probe/make_fixture.py",p)
        hand=runpy.run_path(str(p))
        for name in ("english","chinese","mixed","runs"):shutil.move(temporary/(name+".pdf"),eligible/(name+".pdf"))
        p=temporary/"make_producer.py";shutil.copyfile(provenance/"independent/make_producer.py",p)
        runpy.run_path(str(p));shutil.move(temporary/"producer.pdf",eligible/"producer.pdf")
        p=temporary/"make_toc.py";shutil.copyfile(provenance/"independent/make_toc.py",p)
        runpy.run_path(str(p));shutil.move(temporary/"toc.pdf",eligible/"toc.pdf")
        make,tm,enc=hand["pdf"],hand["tm"],hand["encode"]
        # Independently reconstructed unsupported layout profiles. Different
        # matrices/columns and text block spacing are legitimate PDF; unsupported
        # geometry must retain whole-document legacy text.
        layout=[
            tm("F2",20,50,735,"REPORT TITLE")+" "+tm("F1",12,50,690,"A short English sentence.")+" "
            +tm("F1",12,310,690,"Second line of text.")+" "+tm("F1",12,50,655,"你好，中文测试。"),
            tm("F2",20,50,740,"REPORT TITLE")+" "+tm("F1",12,50,690,"研发中台 2026")+" "
            +tm("F1",12,50,670,"中文段落一。")+" "+tm("F1",12,50,650,"第二行正文。"),
        ]
        # Two distinct positions on the same row are not contiguous. The first
        # page is ineligible without artificially changing the tested reader.
        (eligible/"layout.pdf").write_bytes(make(layout))
        block=tm("F2",20,50,735,"REPORT TITLE")+" "+tm("F1",12,50,690,"A short English sentence.")+" "
        block+=tm("F1",12,60,678,"Second line of text.")+" "+tm("F1",12,80,650,"甲乙")+" "+tm("F1",12,80,635,"丙丁")
        (eligible/"blocks.pdf").write_bytes(make([block]))
        cases={
         "space_rows":[
           " ".join([tm("F1",12,50,700,"A"),tm("F1",12,50,684," B"),tm("F1",12,50,668,"  A"),tm("F1",12,50,652,"   B"),tm("F1",12,50,620,"A B")]),
           " ".join([tm("F1",12,50,700,"   A"),tm("F1",12,50,684,"B  "),tm("F1",12,50,668,"A  B"),tm("F1",12,50,652,"A   "),tm("F1",12,50,636,"B")]),
         ],
         "space_switch":[
           " ".join([tm("F1",20,50,700,"A"),tm("F2",20,61,700," B"),tm("F1",20,50,670,"A"),tm("F2",20,61,670,"  B"),tm("F1",20,50,640,"A"),tm("F2",20,61,640,"   B")]),
           " ".join([tm("F1",12,50,700,"A"),tm("F2",12,50,684," B"),tm("F1",12,60,668,"  A"),tm("F2",12,70,652,"   B")]),
         ],
         "space_kerning":[
           tm("F1",12,50,700,"A")+" "+f"BT /F1 12 Tf 1 0 0 1 50 684 Tm [{enc(' A')} -200 {enc('B')}] TJ ET"+" "+f"BT /F1 12 Tf 1 0 0 1 50 668 Tm [{enc('  ')} {enc('A B')}] TJ ET"+" "+tm("F1",12,50,652,"A  "),
           " ".join([tm("F1",12,50,700,"A"),tm("F1",12,60,688," B"),tm("F1",12,70,676,"  A"),tm("F1",12,80,650,"   B")]),
         ],
        }
        for name,pages in cases.items(): (spaces/(name+".pdf")).write_bytes(make(pages))
    producer=eligible/"producer.pdf"
    # Preserve the three-page producer object relationships where possible.
    # Alter only the intended test object. All mutations are wholly synthetic.
    def change(name,fn,post=None):
        target=negative/(name+".pdf")
        with fitz.open(producer) as doc:
            assert doc.page_count==3
            extra=fn(doc)
            doc.save(target,garbage=0,deflate=False)
        if post:post(target,extra)
    def replace_stream(doc,fn,compress=False):
        sid=doc[1].get_contents()[0]
        old=doc.xref_stream(sid);new=fn(old);assert new!=old
        doc.update_stream(sid,new,compress=compress)
        return sid
    def checksum_after(target,sid):
        with fitz.open(target) as doc:
            kind,value=doc.xref_get_key(sid,"Filter");assert value=="/FlateDecode"
            payload=doc.xref_stream_raw(sid)
        assert len(payload)>6
        data=target.read_bytes();start=data.find(payload)
        assert start>=0 and data.find(payload,start+1)<0
        offset=start+len(payload)-1
        target.write_bytes(data[:offset]+bytes([data[offset]^1])+data[offset+1:])
    # Use repeated printable whitespace so PyMuPDF actually compresses, then
    # flip the zlib checksum without changing object lengths or xref positions.
    change("middle_bad_checksum",lambda d:replace_stream(d,lambda b:b+b" "*2048,True),checksum_after)
    change("middle_layout_byte_cap",lambda d:replace_stream(d,lambda b:b+b" "*(16*1024)))
    change("middle_scaled_matrix",lambda d:replace_stream(d,lambda b:b.replace(b"1 0 0 1 ",b"2 0 0 1 ",1)))
    change("middle_unconsumed_tail",lambda d:replace_stream(d,lambda b:b+b" <00"))
    change("middle_unknown_operator",lambda d:replace_stream(d,lambda b:b+b" /UnknownSynthetic Do"))
    change("middle_rotation",lambda d:d[1].set_rotation(90))
    # Add an image resource only in the shared resource dictionary. The
    # original three producer pages share the object after garbage=4.
    # Tiny synthetic ASCII RGB payload, never external image access.
    def shared_image(doc):
        refs=[doc.xref_get_key(p.xref,"Resources") for p in doc]
        assert len(set(refs))==1 and refs[0][0]=="xref",refs
        rid=int(refs[0][1].split()[0])
        xid=doc.get_new_xref()
        doc.update_object(xid,"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 >>")
        doc.update_stream(xid,b"\x11\x22\x33",compress=False)
        doc.xref_set_key(rid,"XObject",f"<< /SyntheticImage {xid} 0 R >>")
        assert doc.xref_get_key(rid,"XObject")[0]=="dict"
    change("middle_image",shared_image)
    def mapped_width_snapshot(doc):
        # Identify the actual synthetic regular font rather than a numeric
        # object ID. Its CID 1 is U+0020 and occurs in the visible page rows.
        font=next(f for f in doc[0].get_fonts() if f[4]=="AuditReg")
        font_xref=font[0]
        typ,desc=doc.xref_get_key(font_xref,"DescendantFonts"); assert typ=="array"
        cid=int(re.search(r"(\d+) 0 R",desc).group(1))
        typ,w=doc.xref_get_key(cid,"W"); assert typ=="xref"
        ref=int(w.split()[0]); source=doc.xref_object(ref,compressed=True)
        typ,cmap=doc.xref_get_key(font_xref,"ToUnicode"); assert typ=="xref"
        cmap_bytes=doc.xref_stream(int(cmap.split()[0]))
        assert re.search(rb"(?m)^<0001>\s+<0020>$",cmap_bytes)
        typ,descriptor=doc.xref_get_key(cid,"FontDescriptor"); assert typ=="xref"
        typ,embedded=doc.xref_get_key(int(descriptor.split()[0]),"FontFile2"); assert typ=="xref"
        font_bytes=doc.xref_stream(int(embedded.split()[0]))
        ttf=TTFont(BytesIO(font_bytes))
        glyph=ttf.getBestCmap()[0x20]
        assert ttf.getGlyphOrder().index(glyph)==1 and ttf["hmtx"].metrics[glyph][0]==250
        contents=tuple(tuple(doc.xref_stream(sid) for sid in p.get_contents()) for p in doc)
        used=set()
        for page in contents:
            for stream in page:
                for m in re.finditer(rb"/AuditReg\s+[\d.]+\s+Tf\s*\[(.*?)\]\s*TJ",stream,re.S):
                    for text in re.findall(rb"<([0-9A-Fa-f]+)>",m.group(1)):
                        assert len(text)%4==0
                        used.update(int(text[i:i+4],16) for i in range(0,len(text),4))
        assert 1 in used and 0 not in used
        return ref,source,cmap_bytes,font_bytes,contents,used
    def change_width(doc):
        before=mapped_width_snapshot(doc)
        ref,source,*_=before
        # CID 0 is unmapped .notdef and stays 600. CID 1 is the second
        # explicit value in the proved group, mapped/used U+0020.
        m=re.match(r"^\[\s*0\s*\[\s*600\s+(250)\s*\]",source)
        assert m,source
        start,end=m.span(1)
        updated=source[:start]+"251"+source[end:]
        assert updated!=source
        doc.update_object(ref,updated)
        return before,updated
    def verify_width(target,expected):
        before,updated=expected
        with fitz.open(target) as doc: after=mapped_width_snapshot(doc)
        # Independent reparse and TTF proof: exactly the mapped/used CID1
        # PDF width disagrees (251 vs embedded 250). All other widths,
        # CMap, font bytes and page content remain identical.
        assert after[0]==before[0] and after[1]==updated and after[2:]==before[2:]
        assert re.match(r"^\[\s*0\s*\[\s*600\s+251\s*\]",after[1])
        print("USED_CID_WIDTH_MISMATCH_PROVED CID1 U+0020 W251 TTF250")
    change("inconsistent_font_width",change_width,verify_width)
    def cmap_suffix(doc):
        font_xref=doc[0].get_fonts()[0][0]
        typ,cmap=doc.xref_get_key(font_xref,"ToUnicode");assert typ=="xref"
        ref=int(cmap.split()[0]);data=doc.xref_stream(ref)
        assert b"endcmap" in data
        doc.update_stream(ref,data.replace(b"endcmap",b"/UnsupportedSyntheticToken 1 def\nendcmap",1),compress=False)
    change("unsupported_cmap_suffix",cmap_suffix)
    info={}
    for d in ("eligible","negative","space-oracle"):
        for file in sorted((root/d).glob("*.pdf")):
            data=file.read_bytes();assert len(data)<=1024*1024
            # PyMuPDF is used only to independently record document/page
            # stream counts; not to derive candidate results.
            with fitz.open(file) as doc:
                info[f"{d}/{file.name}"]=dict(pages=doc.page_count,streams=sum(len(p.get_contents()) for p in doc),sha256=hashlib.sha256(data).hexdigest())
    assert len([k for k in info if k.startswith("eligible/")])==8
    assert sum(v["pages"] for k,v in info.items() if k.startswith("eligible/"))==18
    assert len([k for k in info if k.startswith("negative/")])==9
    assert sum(v["pages"] for k,v in info.items() if k.startswith("space-oracle/"))==6
    (root/"generated-layout.json").write_text(json.dumps(info,sort_keys=True,indent=2)+"\n")
    print("independent layout fixtures",json.dumps(info,sort_keys=True))
if __name__=="__main__":main()
