"""Synthetic valid OOXML worksheet proving actual escaped text provenance."""
from pathlib import Path
import zipfile
from xml.sax.saxutils import escape
import sys
root=Path(sys.argv[1])
root.parent.mkdir(parents=True,exist_ok=True)
ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
pkg="http://schemas.openxmlformats.org/package/2006/relationships"
def t(s):return "<t xml:space=\"preserve\">"+escape(s)+"</t>"
def rich(*values):return "".join("<r>"+t(s)+"</r>" for s in values)
def shared(c,i):return f'<c r="{c}" t="s"><v>{i}</v></c>'
def inline(c,s):return f'<c r="{c}" t="inlineStr"><is>{s}</is></c>'
sst=[t("Line1_x000D_Line2"),t("_x005F_x000D_"),rich("start_x00","0D_end"),
     rich("A_x000D_B","tail"),t("_x000d_"),t(" ordinary spaced "),
     t("_x4E2D__x0009__x000A_"),t("a & b < c > d"),"<t/>"]
cells=[shared("A1",0),shared("B1",1),inline("C1",t("Line1_x000D_Line2")),inline("D1",t("_x005F_x000D_")),
       shared("E1",2),inline("F1",rich("start_x00","0D_end")),shared("G1",3),inline("H1",rich("A_x000D_B","tail")),
       shared("I1",4),shared("J1",5),shared("K1",8),
       '<c r="L1" t="str"><v>plain_x000D_text</v></c>',
       '<c r="M1" t="str"><f>&quot;cached&quot;</f><v>formula_x000D_cache</v></c>',
       shared("N1",6),shared("O1",7),'<c r="P1"><v>123.5</v></c>','<c r="Q1" t="b"><v>1</v></c>',
       inline("R1",t("ordinary inline")),inline("S1","<t/>")]
types=f'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>'
parts={
"[Content_Types].xml":types,
"_rels/.rels":f'<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
"xl/workbook.xml":f'<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets><sheet name="Escapes" sheetId="1" r:id="rId1"/></sheets></workbook>',
"xl/_rels/workbook.xml.rels":f'<Relationships xmlns="{pkg}"><Relationship Id="rId1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{rel}/sharedStrings" Target="sharedStrings.xml"/></Relationships>',
"xl/sharedStrings.xml":f'<sst xmlns="{ns}" count="9" uniqueCount="9">'+"".join(f"<si>{v}</si>" for v in sst)+"</sst>",
"xl/worksheets/sheet1.xml":f'<worksheet xmlns="{ns}"><dimension ref="A1:S1"/><sheetData><row r="1">'+''.join(cells)+'</row></sheetData></worksheet>'
}
with zipfile.ZipFile(root,"w",compression=zipfile.ZIP_DEFLATED) as z:
 for k,v in parts.items():z.writestr(k,v)
print(root)
