"""Independent PyMuPDF writer, using wholly synthetic embedded font bytes."""
from pathlib import Path
from io import BytesIO
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
import fitz
root=Path(__file__).parent
# Synthetic document-like content only; no personal data or system font reads.
header="研发中台 运营报告"
footer="第"
title=["研发运营分析","活跃与留存","收入与总结"]
body=[
 ["这是第一段中文正文。","这里展示跨行段落与数据 2026。","下一段从更大行距开始。","粗体"," 和普通正文。"],
 ["本页为第二段分析。","活跃用户变化，留存趋势。","下一段正文与英文 API。","重点"," 内容说明。"],
 ["本页为第三段总结。","收入与活跃情况保持稳定。","后续验证文档布局。","结论"," 仍需原版验证。"],
]
all_text=header+"页"+footer+"123"+"".join(title)+"".join("".join(p) for p in body)
chars=sorted(set(all_text))
order=[".notdef"]+[f"uni{ord(c):04X}" for c in chars]
def width(c): return 250 if c==" " else 1000 if ord(c)>127 else 550 if c.isalpha() else 500
def synthetic_font(bold):
    name="AuditCNBold" if bold else "AuditCNRegular"
    fb=FontBuilder(1000,isTTF=True);fb.setupGlyphOrder(order)
    fb.setupCharacterMap({ord(c):f"uni{ord(c):04X}" for c in chars})
    glyphs={};metrics={}
    for nm,c in zip(order,[None]+chars):
        w=600 if c is None else width(c)
        pen=TTGlyphPen(None)
        if c!=" ":
            pen.moveTo((50,0));pen.lineTo((w-50,0));pen.lineTo((w-50,650));pen.lineTo((50,650));pen.closePath()
        glyphs[nm]=pen.glyph();metrics[nm]=(w,0 if c==" " else 50)
    fb.setupGlyf(glyphs);fb.setupHorizontalMetrics(metrics);fb.setupHorizontalHeader(ascent=800,descent=-200)
    fb.setupNameTable({"familyName":"Audit CN","styleName":"Bold" if bold else "Regular","uniqueFontIdentifier":name,"fullName":name,"psName":name})
    fb.setupOS2(sTypoAscender=800,sTypoDescender=-200,usWinAscent=800,usWinDescent=200,usWeightClass=700 if bold else 400);fb.setupPost();fb.setupMaxp()
    z=BytesIO();fb.save(z);return z.getvalue()
reg=synthetic_font(False);bold=synthetic_font(True)
doc=fitz.open()
for idx in range(3):
    page=doc.new_page(width=595,height=842)
    page.insert_font(fontname="AuditReg",fontbuffer=reg)
    page.insert_font(fontname="AuditBold",fontbuffer=bold)
    page.insert_text((50,37),header,fontname="AuditReg",fontsize=10)
    page.insert_text((50,83),title[idx],fontname="AuditBold",fontsize=22)
    page.insert_text((50,115),body[idx][0],fontname="AuditReg",fontsize=12)
    page.insert_text((50,131),body[idx][1],fontname="AuditReg",fontsize=12)
    page.insert_text((50,178),body[idx][2],fontname="AuditReg",fontsize=12)
    page.insert_text((50,208),body[idx][3],fontname="AuditBold",fontsize=12)
    page.insert_text((50+12*len(body[idx][3]),208),body[idx][4],fontname="AuditReg",fontsize=12)
    page.insert_text((285,805),f"{idx+1}",fontname="AuditReg",fontsize=10)
doc.save(root/"producer.pdf",garbage=4,deflate=False)
print("PyMuPDF",fitz.VersionBind,"pages",len(doc),"bytes",(root/"producer.pdf").stat().st_size,"fonts",[(p.number,p.get_fonts()) for p in doc]);doc.close()
