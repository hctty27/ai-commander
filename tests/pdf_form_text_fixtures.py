"""Synthetic bounded Form-text test input; shared by native and frozen-reference gates."""
def literal(value):
    # Ordinary ASCII /Info strings; encode Unicode explicitly per PDF format.
    try:
        b = value.encode("ascii")
    except UnicodeEncodeError:
        return b"<" + (b"\xfe\xff" + value.encode("utf-16-be")).hex().upper().encode("ascii") + b">"
    return b"(" + b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"

def content_stream(data, extra=b""):
    return b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>\nstream\n" + data + b"\nendstream"

MAX_BYTES=1024*1024
import zlib

class PdfFixture:
    def __init__(self):
        self.objects=[None,None] # Catalog and Pages reserved.
        self.pages=[]
    def reserve(self):self.objects.append(None);return len(self.objects)
    def set(self,n,body):assert self.objects[n-1] is None;self.objects[n-1]=body
    def add(self,body):
        n=self.reserve();self.set(n,body);return n
    def font(self,base=b"Helvetica",encoding=True):
        return self.add(b"<< /Type /Font /Subtype /Type1 /BaseFont /"+base+(b" /Encoding /WinAnsiEncoding" if encoding else b"")+b" >>")
    def resources(self,fonts=None,xobjects=None):
        def entries(items): return b" ".join(b"/"+k.encode()+b" "+str(v).encode()+b" 0 R" for k,v in items.items())
        return (b"<< "+(b"/Font << "+entries(fonts)+b" >> " if fonts else b"")+
                (b"/XObject << "+entries(xobjects)+b" >> " if xobjects else b"")+b">>")
    def form(self,payload,resources,bbox=b"[0 0 612 792]",compressed=False,ref=None,invalid_filter=False):
        n=ref or self.reserve()
        extra=b"/Type /XObject /Subtype /Form /BBox "+bbox+b" /Resources "+resources
        if compressed:
            payload=zlib.compress(payload);extra+=b" /Filter /FlateDecode"
        if invalid_filter:extra+=b" /Filter /FlateDecode"
        self.set(n,content_stream(payload,extra))
        return n
    def page(self,payload,resources):
        p=self.reserve();content=self.add(content_stream(payload))
        self.set(p,b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources "+resources+b" /Contents "+str(content).encode()+b" 0 R >>")
        self.pages.append(p)
    def data(self):
        self.set(1,b"<< /Type /Catalog /Pages 2 0 R >>")
        self.set(2,(f"<< /Type /Pages /Kids [{' '.join(f'{p} 0 R' for p in self.pages)}] /Count {len(self.pages)} >>").encode())
        return serialize(self.objects)

def serialize(objects):
    data=bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");offsets=[0]
    for i,obj in enumerate(objects,1):
        assert obj is not None
        offsets.append(len(data));data.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(data);data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:data.extend(f"{off:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    assert len(data)<65536
    return bytes(data)

def run_text(text,x=72,y=700,size=12,font="F1"):
    return f"BT /{font} {size} Tf {x} {y} Td ".encode()+literal(text)+b" Tj ET"
def hex_text(text,x=72,y=700,size=12,font="Body"):
    return (f"q BT 0 0 0 rg /{font} {size} Tf 24 TL 1 0 0 1 {x} {y} Tm <".encode()
            +text.encode("ascii").hex().upper().encode()+b"> Tj T* ET Q")
def hex_report_payload(title="Service ticket summary", lines=None):
    lines=lines or ["Ticket code: R-41","Owner: local support","Closed: routine check","Result: service ready"]
    entries=[hex_text(title,y=710,size=18,font="Heading")]
    entries.extend(hex_text(line,y=y,font=font) for line,y,font in zip(lines,[675,657,621,585],["Body","Body","Body","Heading"]))
    return b"\n".join(entries)
def make_report_form(p,payload=None,bbox=b"[0 0 612 792]",outer=b"q 1 0 0 1 12 14 cm 0.95 0 0 0.95 0 0 cm /Report Do Q",extra_res=b"",crop=None,annots=None):
    body=p.font();heading=p.font(b"Helvetica-Bold")
    resources=p.resources({"Heading":heading,"Body":body})
    resources=resources[:-2]+b"/XObject <<>> "+(extra_res or b"/ExtGState <<>> ")+b">>"
    fm=p.form(payload or hex_report_payload(),resources,bbox=bbox,compressed=True)
    p.objects[fm-1]=p.objects[fm-1].replace(b"/BBox",b"/FormType 1 /Matrix [1 0 0 1 0 0] /BBox",1)
    p.page(outer,p.resources(xobjects={"Report":fm}))
    page=p.pages[-1];s=p.objects[page-1]
    s=s.replace(b"/Contents ",b"/Annots [] /Contents [",1)[:-2]+b"] >>"
    if crop is not None:s=s.replace(b"/MediaBox [0 0 612 792]",b"/MediaBox [0 0 612 792] /CropBox "+crop,1)
    if annots is not None:s=s.replace(b"/Annots []",b"/Annots "+annots,1)
    p.objects[page-1]=s
def form_only(p,xobjects,ops=b"q /Fm Do Q"):
    p.page(ops,p.resources(xobjects=xobjects))
def standard_form():
    # Byte-for-byte legacy form.pdf anchor from tests/pdf_blank_native.py.
    font=b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    fm=content_stream(b"BT /F1 12 Tf 72 700 Td (Nested form text) Tj ET",
        b"/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >>")
    return serialize([b"<< /Type /Catalog /Pages 2 0 R >>",b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> /XObject << /Fm 6 0 R >> >> /Contents 4 0 R >>",
        content_stream(b"q /Fm Do Q"),font,fm])

def make_cases():
    cases={}
    def add(name,p,n=1,group="control",marker=None):
        cases[name]={"bytes":p.data(),"pages":n,"group":group,"marker":marker}
    cases["form.pdf"]={"bytes":standard_form(),"pages":1,"group":"anchor","marker":"Nested form text"}
    p=PdfFixture();f=p.font();p.page(run_text("Direct page content"),p.resources({"F1":f}))
    add("direct.pdf",p,marker="Direct page content")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Template report header",y=700,size=18)+b"\n"+run_text("Total requests: 1234",y=665)+b"\n"+run_text("Service status: normal",y=647),p.resources({"F1":f}),compressed=True)
    form_only(p,{"Fm":fm});add("flat-report.pdf",p,group="pure-form",marker="Total requests: 1234")
    p=PdfFixture();make_report_form(p);add("hex-report.pdf",p,group="pure-form",marker="Result: service ready")
    p=PdfFixture();f=p.font();inner=p.form(run_text("Nested service metrics",font="Body")+b"\n"+run_text("Completed jobs: 42",y=680,font="Body"),p.resources({"Body":f}),compressed=True)
    outer=p.form(b"q 1 0 0 1 20 -30 cm /Leaf Do Q",p.resources(xobjects={"Leaf":inner}))
    form_only(p,{"Fm":outer});add("nested.pdf",p,group="pure-form",marker="Completed jobs: 42")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Repeated template entry"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm},b"q /Fm Do Q q 1 0 0 1 0 -100 cm /Fm Do Q")
    add("repeated.pdf",p,group="pure-form",marker="Repeated template entry")
    p=PdfFixture();f=p.font();symbol=p.font(b"Symbol",False)
    fm=p.form(run_text("Private font resource scope"),p.resources({"F1":f}))
    p.page(b"q /Fm Do Q",p.resources({"F1":symbol},{"Fm":fm}))
    add("resource-scope.pdf",p,group="pure-form",marker="Private font resource scope")
    p=PdfFixture();f=p.font();used=p.form(run_text("Invoked form label"),p.resources({"F1":f}))
    unused=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    form_only(p,{"Fm":used,"Unused":unused})
    add("invoked-vs-unused.pdf",p,group="pure-form",marker="Invoked form label")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Service request ready",font="Local"),p.resources({"Local":f}),compressed=True)
    p.objects[fm-1]=p.objects[fm-1].replace(b"/BBox",b"/Matrix [1 0 0 1 24 -20] /BBox",1)
    form_only(p,{"Report":fm},b"q 1 0 0 1 4 -6 cm /Report Do Q")
    add("transformed.pdf",p,group="pure-form",marker="Service request ready")
    p=PdfFixture();f=p.font();unused=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    p.page(run_text("Visible page without form"),p.resources({"F1":f},{"Unused":unused}))
    add("unused-only.pdf",p,marker="Visible page without form")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Embedded middle form",y=660),p.resources({"F1":f}))
    p.page(run_text("Direct heading")+b"\nq /Fm Do Q\n"+run_text("Direct footer",y=600),p.resources({"F1":f},{"Fm":fm}))
    add("direct-mixed.pdf",p,marker="Embedded middle form")
    p=PdfFixture();f=p.font();fm=p.form(run_text("CLIPPED_SYNTHETIC_CONTROL",y=700),p.resources({"F1":f}),bbox=b"[0 0 10 10]")
    form_only(p,{"Fm":fm});add("clipped.pdf",p,group="visibility-control")
    p=PdfFixture();f=p.font();fm=p.form(b"BT /F1 12 Tf 3 Tr 72 700 Td (INVISIBLE_SYNTHETIC_CONTROL) Tj ET",p.resources({"F1":f}))
    form_only(p,{"Fm":fm});add("invisible.pdf",p,group="visibility-control")
    p=PdfFixture();f=p.font();fm=p.form(run_text("Selected middle form text"),p.resources({"F1":f}))
    p.page(run_text("Selected first direct page"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm})
    p.page(run_text("Selected last direct page"),p.resources({"F1":f},{"Unused":fm}))
    add("selected.pdf",p,n=3,group="range",marker="Selected middle form text")
    p=PdfFixture();f=p.font()
    im=p.add(content_stream(bytes([255,0,0,0,255,0,0,0,255,255,255,255]),b"/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8"))
    fm=p.form(run_text("Form with actual image")+b"\nq 100 0 0 100 50 500 cm /Im Do Q",p.resources({"F1":f},{"Im":im}))
    form_only(p,{"Fm":fm});add("form-image.pdf",p,marker="Form with actual image")
    return cases

def make_native_controls():
    controls={}
    p=PdfFixture();f=p.font();fm=p.form(run_text("UNINVOKED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    form_only(p,{"Fm":fm},b"q /Missing Do Q");controls["missing.pdf"]=(p.data(),"missing")
    p=PdfFixture();n=p.reserve();p.form(b"q /Loop Do Q",p.resources(xobjects={"Loop":n}),ref=n)
    form_only(p,{"Fm":n});controls["cycle.pdf"]=(p.data(),"cycle")
    p=PdfFixture();f=p.font();n=p.form(run_text("DEEP_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}))
    for _ in range(10):n=p.form(b"q /Next Do Q",p.resources(xobjects={"Next":n}))
    form_only(p,{"Fm":n});controls["depth.pdf"]=(p.data(),"recursion")
    p=PdfFixture();f=p.font();fm=p.form(b" "*(MAX_BYTES+1)+run_text("EXPANDED_FORM_SENTINEL_SYNTHETIC"),p.resources({"F1":f}),compressed=True)
    form_only(p,{"Fm":fm});controls["expanded.pdf"]=(p.data(),"limit")
    p=PdfFixture();f=p.font();fm=p.form(b"not-valid-zlib",p.resources({"F1":f}),invalid_filter=True)
    form_only(p,{"Fm":fm});controls["bad-filter.pdf"]=(p.data(),"malformed")
    return controls


def make_visibility_controls():
    controls={}
    for label,template,bbox,outer in [
        ("parent-clip",run_text("HIDDEN_FORM_SENTINEL_SYNTHETIC"),b"[0 0 612 792]",b"q 0 0 10 10 re W n /Fm Do Q"),
        ("outside-page",run_text("HIDDEN_FORM_SENTINEL_SYNTHETIC"),b"[0 0 612 792]",b"q 1 0 0 1 0 1000 cm /Fm Do Q"),
        ("partial-glyphs",run_text("Hidden form marker",x=590),b"[0 0 612 792]",b"q /Fm Do Q"),
        ("after-paint",run_text("HIDDEN_FORM_SENTINEL_SYNTHETIC")+b"\n1 g 0 0 612 792 re f",b"[0 0 612 792]",b"q /Fm Do Q"),
        ("nested-clipped",run_text("HIDDEN_FORM_SENTINEL_SYNTHETIC"),b"[0 0 612 792]",b"q /Fm Do Q"),
        ("unknown-suffix",run_text("HIDDEN_FORM_SENTINEL_SYNTHETIC")+b"\n/Bad",b"[0 0 612 792]",b"q /Fm Do Q"),
    ]:
        # Use eligible lowercase ASCII strings so visibility/grammar,
        # not a sentinel capitalization or punctuation filter, is tested.
        template=template.replace(b"HIDDEN_FORM_SENTINEL_SYNTHETIC",b"Hidden form marker")
        p=PdfFixture();f=p.font();fm=p.form(template,p.resources({"F1":f}),bbox=bbox)
        if label=="nested-clipped":
            fm=p.form(b"q /Leaf Do Q",p.resources(xobjects={"Leaf":fm}),bbox=b"[0 0 10 10]")
        form_only(p,{"Fm":fm},outer);controls[label+".pdf"]=p.data()
    return controls


def make_report_visibility_controls():
    controls={}
    marker="Hidden form marker"
    payload=hex_report_payload(marker,["Hidden body label","Hidden item status","Hidden entry text","Hidden final value"])
    for label,opts in [
        ("report-partial-parent-crop",{"crop":b"[0 0 100 100]"}),
        ("report-partial-form-bbox",{"bbox":b"[0 0 92 792]"}),
        ("report-negative-scale",{"outer":b"q -0.95 0 0 -0.95 600 780 cm /Report Do Q"}),
        ("report-nonuniform",{"outer":b"q 0.95 0 0 0.8 0 0 cm /Report Do Q"}),
        ("report-rotation",{"outer":b"q 0 1 -1 0 700 0 cm /Report Do Q"}),
        ("report-opacity",{"extra_res":b"/ExtGState << /Transparent << /Type /ExtGState /ca 0 >> >> ","payload":payload.replace(b"BT 0 0 0 rg",b"BT /Transparent gs 0 0 0 rg")}),
        ("report-redaction-overlay",{"outer":b"q 0.95 0 0 0.95 0 0 cm /Report Do Q 0 g 0 0 612 792 re f"}),
        ("report-transparent-text-mode",{"payload":payload.replace(b"0 0 0 rg",b"0 0 0 rg 3 Tr",1)}),
        ("report-unknown-suffix",{"payload":payload+b"\n/Bad"}),
        ("report-extra-show",{"payload":payload.replace(b"Tj T* ET",b"Tj T* <48696464656E20666F726D206D61726B6572> Tj ET",1)}),
        ("report-invalid-decimal-precision",{"outer":b"q 0.95000 0 0 0.95000 0 0 cm /Report Do Q"}),
    ]:
        p=PdfFixture();make_report_form(p,**({"payload":payload,**opts}));controls[label+".pdf"]=p.data()
    p=PdfFixture();annot=p.add(b"<< /Type /Annot /Subtype /Square /Rect [0 0 612 792] /C [0 0 0] >>")
    make_report_form(p,payload=payload,annots=f"[{annot} 0 R]".encode());controls["report-annotation.pdf"]=p.data()
    return controls
