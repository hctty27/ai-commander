"""All synthetic embedded glyphs; no font, CMap or user-document file reads."""
from pathlib import Path
from io import BytesIO
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen

out=Path(__file__).parent
lines=["A short English sentence.","Second line of text.","REPORT TITLE","Bold"," and regular.","你好，中文测试。","研发中台 2026","中文段落一。","第二行正文。","下一段文字。","中文标题","粗体"," 正文","A中","文B","甲乙","丙丁"]
chars=sorted(set("".join(lines)))
order=[".notdef"]+[f"uni{ord(c):04X}" for c in chars]
codes={c:i+1 for i,c in enumerate(chars)}
def width(c):
    if c==" ": return 250
    if ord(c)>127: return 1000
    return 550 if c.isalpha() else 500
def font_bytes(bold):
    name="SyntheticIRBold" if bold else "SyntheticIRRegular"
    fb=FontBuilder(1000,isTTF=True)
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap({ord(c):order[codes[c]] for c in chars})
    glyphs={}; metrics={}
    for name0,c in zip(order,[None]+chars):
        w=600 if c is None else width(c)
        pen=TTGlyphPen(None)
        if c!=" ":
            pen.moveTo((50,0));pen.lineTo((w-50,0));pen.lineTo((w-50,650));pen.lineTo((50,650));pen.closePath()
        glyphs[name0]=pen.glyph();metrics[name0]=(w,0 if c==" " else 50)
    fb.setupGlyf(glyphs)
    fb.setupHorizontalMetrics(metrics)
    fb.setupHorizontalHeader(ascent=800,descent=-200)
    fb.setupNameTable({"familyName":"Synthetic IR","styleName":"Bold" if bold else "Regular","uniqueFontIdentifier":name,"fullName":name,"psName":name})
    fb.setupOS2(sTypoAscender=800,sTypoDescender=-200,usWinAscent=800,usWinDescent=200,usWeightClass=700 if bold else 400)
    fb.setupPost()
    fb.setupMaxp()
    z=BytesIO();fb.save(z);return z.getvalue(),name
def encode(t): return "<"+"".join(f"{codes[c]:04X}" for c in t)+">"
def tm(font,size,x,y,text):
    return f"BT /{font} {size} Tf 1 0 0 1 {x} {y} Tm {encode(text)} Tj ET"
def stream(data,extra=""):
    return f"<< /Length {len(data)} {extra} >>\nstream\n".encode()+data+b"\nendstream"
def pdf(pages):
    objs=[]
    def add(obj):
        objs.append(obj if isinstance(obj,bytes) else obj.encode());return len(objs)
    catalog=add(b""); tree=add(b""); refs=[]
    for bold in (False,True):
        data,name=font_bytes(bold); f=add(stream(data,f"/Length1 {len(data)}"))
        desc=add(f"<< /Type /FontDescriptor /FontName /{name} /Flags 4 /FontBBox [0 -200 1000 800] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 650 /StemV {140 if bold else 80} /FontFile2 {f} 0 R >>")
        # CID widths are explicit except the default 1000 Han advances.
        w=" ".join(f"{codes[c]} [{width(c)}]" for c in chars if width(c)!=1000)
        descfont=add(f"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {desc} 0 R /DW 1000 /W [{w}] /CIDToGIDMap /Identity >>")
        cmap=(f"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /SyntheticToUnicode def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n{len(chars)} beginbfchar\n"+"".join(f"<{codes[c]:04X}> <{c.encode('utf-16-be').hex().upper()}>\n" for c in chars)+"endbfchar\nendcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n").encode()
        u=add(stream(cmap))
        refs.append(add(f"<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H /DescendantFonts [{descfont} 0 R] /ToUnicode {u} 0 R >>"))
    kid=[]
    for ops in pages:
        contents=add(stream(ops.encode()))
        kid.append(add(f"<< /Type /Page /Parent {tree} 0 R /MediaBox [0 0 600 800] /Resources << /Font << /F1 {refs[0]} 0 R /F2 {refs[1]} 0 R >> >> /Contents {contents} 0 R >>"))
    objs[catalog-1]=f"<< /Type /Catalog /Pages {tree} 0 R >>".encode()
    objs[tree-1]=(f"<< /Type /Pages /Count {len(kid)} /Kids ["+" ".join(f"{k} 0 R" for k in kid)+"] >>").encode()
    result=b"%PDF-1.4\n"; offsets=[]
    for i,o in enumerate(objs,1):
        offsets.append(len(result));result+=f"{i} 0 obj\n".encode()+o+b"\nendobj\n"
    xref=len(result);result+=f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offsets: result+=f"{off:010d} 00000 n \n".encode()
    return result+f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
cases={
    "english": [" ".join([tm("F1",12,50,700,lines[0]),tm("F1",12,50,686,lines[1])])],
    "chinese": [" ".join([tm("F2",20,50,735,lines[11]),tm("F1",12,50,700,lines[8]),tm("F1",12,50,684,lines[9]),tm("F1",12,50,638,lines[10]),tm("F1",12,50,622,lines[5])])],
    "mixed": [" ".join([tm("F1",12,50,700,lines[6]),tm("F2",12,50,684,lines[12]),tm("F1",12,50,668,lines[13])]),"",tm("F1",10,50,700,lines[14])],
    "runs": [f"BT /F1 12 Tf 1 0 0 1 50 700 Tm {encode('A中')} Tj {encode('文B')} Tj ET BT /F1 12 Tf 1 0 0 1 50 680 Tm [{encode('甲乙')} -200 {encode('丙丁')}] TJ ET"],
}
for key,pages in cases.items():
    (out/(key+".pdf")).write_bytes(pdf(pages))
print("synthetic PDFs created",[(k,len((out/(k+".pdf")).read_bytes())) for k in cases])
