from pathlib import Path
import zipfile
import sys
base=Path(sys.argv[1])
output=Path(sys.argv[2])
ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
def t(body):return '<t xml:space="preserve">'+body+'</t>'
def r(body):return '<r>'+t(body)+'</r>'
def si(body):return '<si>'+body+'</si>'
def shared(c,i):return f'<c r="{c}" t="s"><v>{i}</v></c>'
def inline(c,body):return f'<c r="{c}" t="inlineStr"><is>{body}</is></c>'
s=[
 t("A\rB_x000D_C"),t("A\r\nB_x000D_C"),t("A&#13;B_x000D_C"),t("A\nB_x000D_C"),
 r("A\rB_x000D_C")+r("tail"),
 t("A&#xD;B_x000D_C"),t("A&amp;B_x000D_C"),t("A_x000D_B"),
 t("uncoded\rline"),
]
cells=[shared("A1",0),shared("B1",1),shared("C1",2),shared("D1",3),shared("E1",4),
       inline("F1",r("A\r\nB_x000D_C")+r("tail")),
       inline("G1",t("A\r\nB_x000D_C")),
       shared("H1",0),shared("I1",0),
       shared("K1",5),shared("L1",6),shared("M1",7),shared("N1",8)]
with zipfile.ZipFile(base) as z:parts={n:z.read(n) for n in z.namelist()}
parts["xl/sharedStrings.xml"]=(f'<sst xmlns="{ns}" count="11" uniqueCount="{len(s)}">'+''.join(si(v) for v in s)+'</sst>').encode()
parts["xl/worksheets/sheet1.xml"]=(f'<worksheet xmlns="{ns}"><dimension ref="A1:N1"/><sheetData><row r="1">'+''.join(cells)+'</row></sheetData><mergeCells count="1"><mergeCell ref="I1:J1"/></mergeCells></worksheet>').encode()
with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_DEFLATED) as z:
 for n,d in parts.items():z.writestr(n,d)
