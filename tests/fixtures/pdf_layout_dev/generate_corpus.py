"""Rebuild one-page synthetic transport/lexical/legacy controls. Never read source PDFs.

This is a new fixture corpus. Historical counts are not targets for padding.
Expected transport flags come from independent Python zlib and explicit filter
structure; lexical flags are fixed by the finite grammar and historical parser
behavior (not by querying the Rust implementation).
"""
import argparse, hashlib, json, random, zlib
from pathlib import Path
from dataclasses import dataclass

@dataclass
class Stream:
    payload: bytes
    params: str = ""
    transport: str = "raw"
    def pdf(self):
        return (f"<< /Length {len(self.payload)} {self.params} >>\nstream\n".encode()
                + self.payload + b"\nendstream")
    def expected(self):
        if self.transport == "raw":
            return dict(kind="raw",strict=True,calls=0,valid_output=len(self.payload),input=len(self.payload))
        if self.transport == "legacy-only":
            return dict(kind="legacy-only",strict=False,calls=1,input=len(self.payload))
        assert self.transport=="single-flate"
        d=zlib.decompressobj()
        try:
            decoded=d.decompress(self.payload)
            strict=bool(self.payload) and d.eof and not d.unused_data and not d.unconsumed_tail
        except zlib.error:
            strict=False
            decoded=b""
        result=dict(kind="single-flate",strict=strict,calls=int(bool(self.payload)),input=len(self.payload))
        if strict: result["valid_output"]=len(decoded)
        return result

def raw(v): return Stream(v)
def flate(v, compressed=False, array=False):
    return Stream(v if compressed else zlib.compress(v),"/Filter [/FlateDecode]" if array else "/Filter /FlateDecode","single-flate")
def other(v,params): return Stream(v,params,"legacy-only")
F1=b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
BAD=b"<< /Type /Font /Subtype /Type0 /BaseFont /BadSynthetic /Encoding /Identity-H >>"
UNKNOWN=b"<< /Type /Font /Subtype /Type0 /BaseFont /BadSynthetic /Encoding /NotARealEncoding >>"
NO_TEXT=b"<< /Type /Font /Subtype /Type3 /BaseFont /NoText >>"
PREFIX=b"BT /F1 12 Tf 1 0 0 1 50 700 Tm "
GOOD=PREFIX+b"<0041> Tj ET"
def pdf(streams,fonts=None):
    if fonts is None: fonts={"F1":F1}
    objects=[]
    def add(b):
        objects.append(b)
        return len(objects)
    add(b"<< /Type /Catalog /Pages 2 0 R >>")
    add(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    add(b"")
    font_refs=" ".join(f"/{k} {add(v)} 0 R" for k,v in fonts.items())
    ids=[add(s.pdf()) for s in streams]
    contents="["+" ".join(f"{i} 0 R" for i in ids)+"]"
    objects[2]=(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /Font << {font_refs} >> >> /Contents {contents} >>").encode()
    return pack(objects)
def pack(objects):
    result=b"%PDF-1.4\n"; offsets=[]
    for i,o in enumerate(objects,1):
        offsets.append(len(result))
        result+=f"{i} 0 obj\n".encode()+o+b"\nendobj\n"
    xref=len(result)
    result+=f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    for off in offsets: result+=f"{off:010d} 00000 n \n".encode()
    return result+f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
def benchmark_pdf():
    stream=b"BT /F1 12 Tf 10 50 Td (SYNTHETIC PDF PAGE) Tj ET"
    return pack([b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length "+str(len(stream)).encode()+b" >>\nstream\n"+stream+b"\nendstream"])
def bad_checksum(v):
    return v[:-1]+bytes([v[-1]^1])
def rand(n): return random.Random(20261224+n).randbytes(n)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("output",type=Path);a=ap.parse_args()
    root=a.output; (root/"corpus").mkdir(parents=True,exist_ok=True)
    transport={}; lexical={}; inventory={}
    def write(name,streams,*,fonts=None,lex=None,status=False,exact=None):
        if isinstance(streams,bytes): streams=[raw(streams)]
        filename=name+".pdf"
        assert filename not in inventory and name.startswith(("status_","lex_"))==(status or lex is not None)
        data=exact if exact is not None else pdf(streams,fonts)
        assert len(data)<=1024*1024
        (root/"corpus"/filename).write_bytes(data)
        inventory[filename]=dict(pages=1,streams=len(streams),sha256=hashlib.sha256(data).hexdigest())
        if status: transport[filename]=[s.expected() for s in streams]
        if lex is not None: lexical[filename]=lex
    def l(name,content,expected=False,fonts=None):write("lex_"+name,content,fonts=fonts,lex=expected)
    def s(name,contents):write("status_"+name,contents,status=True)
    z=zlib.compress(GOOD)
    s("valid",[flate(GOOD)])
    s("empty_input",[flate(b"",True)])
    s("empty_zlib",[flate(b"")])
    s("bad_header",[flate(bytes([z[0]^127])+z[1:],True)])
    broken=zlib.compress(rand(255)); s("bad_body",[flate(broken[:6]+b"\xff"*8+broken[14:],True)])
    s("bad_checksum",[flate(bad_checksum(z),True)])
    s("no_checksum",[flate(z[:-4],True)])
    s("truncate",[flate(z[:len(z)//2],True)])
    s("trailing",[flate(z+b"tail",True)])
    s("concat",[flate(z+z,True)])
    s("filter_array",[flate(GOOD,array=True)])
    s("double_filter",[other(zlib.compress(z),"/Filter [/FlateDecode /FlateDecode]")])
    s("params_identity",[other(z,"/Filter /FlateDecode /DecodeParms << /Predictor 1 >>")])
    s("unknown",[other(GOOD,"/Filter /UnknownSyntheticFilter")])
    s("zero_filters",[other(GOOD,"/Filter []")])
    s("raw",[raw(GOOD)]); s("raw_empty",[raw(b"")])
    s("raw_flate_glue",[raw(b"B"),flate(b"T ET")])
    s("flate_flate_glue",[flate(b"B"),flate(b"T ET")])
    s("flate_flate_whitespace",[flate(b"BT "),flate(b"ET")])
    s("mixed_invalid",[raw(GOOD+b" "),flate(bad_checksum(z),True)])
    for n in (16383,16384,16385,32767,32768,32769):
        v=zlib.compress(b" "*n)
        s(f"expanded_{n}",[flate(v,True)]);s(f"expanded_{n}_bad_trailer",[flate(bad_checksum(v),True)])
    for n in (0,1,15,16,31,32,33,63,64,255,4096,8192,16384,32767,32768,32769,65536):
        v=zlib.compress(rand(n))
        s(f"random_{n}",[flate(v,True)])
        if n in (32,255,8192,16384,32768,65536):
            s(f"random_{n}_bad_trailer",[flate(bad_checksum(v),True)])
            s(f"random_{n}_truncated",[flate(v[:len(v)//2],True)])
    # Independent lexical expectations. NUL/FF inside operators are legal PDF
    # whitespace but old lopdf may stop parsing there; strict layout rejects them.
    pos={
      "valid_balanced_q":b"q "+GOOD+b" Q",
      "valid_decimal":b"BT /F1 12.5 Tf 1 0 0 1 50.5 700 Tm <0041> Tj ET",
      "valid_empty_array":PREFIX+b"[] TJ ET",
      "valid_empty_hex":PREFIX+b"<> Tj ET",
      "valid_hex":GOOD,
      "valid_lopdf_whitespace":b"\tBT \r/F1\t12 Tf\n1 0 0 1 50 700 Tm <0041> Tj ET \r\n",
      "valid_lowercase_hex":PREFIX+b"<00ab> Tj ET",
      "valid_multiflate_whitespace":[flate(PREFIX),flate(b"<0041> Tj ET")],
      "valid_multistream_whitespace":[raw(PREFIX),raw(b"<0041> Tj ET")],
      "valid_nested_q8":b"q "*8+GOOD+b" Q"*8,
      "valid_page_whitespace_only":b" \t\r\n",
      "valid_single_flate":[flate(GOOD)],
      "valid_tj_array":PREFIX+b"[<0041> -200 <0042> 0.5] TJ ET",
      "valid_trailing_nul_ff":GOOD+b"\x00\x0c",
    }
    for k,v in pos.items():l(k,v,True)
    neg={
      "BT_nested":b"BT "+GOOD+b" ET",
      "BT_unbalanced":GOOD[:-2],"ET_without_BT":b"ET","Q_underflow":b"Q",
      "TJ_invalid_name_child":PREFIX+b"[<0041> /Bad] TJ ET",
      "TJ_oversized_array":PREFIX+b"["+b"0 "*129+b"] TJ ET",
      "Tf_extra_operand":GOOD.replace(b"/F1 12 Tf",b"/F1 12 1 Tf"),
      "Tf_outside_BT":b"/F1 12 Tf",
      "Tj_before_Tf":b"BT 1 0 0 1 50 700 Tm <0041> Tj ET",
      "Tj_before_Tm":b"BT /F1 12 Tf <0041> Tj ET",
      "Tj_extra_operand":GOOD.replace(b"<0041> Tj",b"<0041> 1 Tj"),
      "Tm_missing_operand":GOOD.replace(b"50 700 Tm",b"50 Tm"),
      "bad_number_dotted":GOOD.replace(b"50 700",b"5..0 700"),
      "empty_name":GOOD.replace(b"/F1",b"/"),"font_zero_size":GOOD.replace(b"12 Tf",b"0 Tf"),
      "flate_bad_checksum":[flate(bad_checksum(z),True)],"flate_missing_checksum":[flate(z[:-4],True)],
      "flate_token_glue":[flate(b"B"),flate(b"T ET")],"flate_trailing":[flate(z+b"x",True)],
      "flate_valid_no_lexer":[flate(PREFIX+b"(A) Tj ET")],
      "font_size_overbound":GOOD.replace(b"12 Tf",b"3401 Tf"),
      "hex_garbage":PREFIX+b"<00GG> Tj ET",
      "hex_internal_whitespace":PREFIX+b"<00 41> Tj ET",
      "inline_image_truncated":b"BI /W 1 /H 1 /CS /RGB /BPC 8 ID x",
      "integer_out_of_range":GOOD.replace(b"50 700",b"3401 700"),
      "literal_string":PREFIX+b"(A) Tj ET",
      "long_number":GOOD.replace(b"50 700",b"000000000000000000000000050 700"),
      "middle_comment":PREFIX+b"% synthetic comment\n<0041> Tj ET",
      "middle_ff_subsequent_op":PREFIX+b"\x0c<0041> Tj ET",
      "middle_nul_subsequent_op":PREFIX+b"\x00<0041> Tj ET",
      "name_detached":GOOD.replace(b"/F1",b"/ F1"),
      "name_escaped":GOOD.replace(b"/F1",b"/F#31"),
      "nested_tj_array":PREFIX+b"[[<0041>]] TJ ET",
      "numeric_exponent":GOOD.replace(b"12 Tf",b"1e1 Tf"),
      "odd_cid_bytecount":PREFIX+b"<41> Tj ET","odd_hex_nibble":PREFIX+b"<004> Tj ET",
      "out_glyph_cap":PREFIX+b"<"+b"0041"*4097+b"> Tj ET",
      "out_page_byte_cap":GOOD+b" "*16384,
      "out_page_op_cap":b"q Q "*513+GOOD,
      "q_depth9":b"q "*9+GOOD+b" Q"*9,"q_unbalanced":b"q "+GOOD,
      "raw_operator_glue":[raw(b"B"),raw(b"T ET")],
      "raw_token_glue":[raw(PREFIX+b"<00"),raw(b"41> Tj ET")],
      "real_out_of_range":GOOD.replace(b"50 700",b"3400.5 700"),
      "trailing_comment":GOOD+b" %comment\n","trailing_hex_incomplete":GOOD+b" <01",
      "trailing_operand":GOOD+b" 42","unclosed_literal_suffix":GOOD+b" (open",
      "unknown_filter":[other(GOOD,"/Filter /UnknownSyntheticFilter")],
      "unknown_font":GOOD.replace(b"/F1",b"/Missing"),
      "unknown_operator":GOOD+b" 1 2 m",
      "unsupported_dictionary":PREFIX+b"[<< /A 1 >>] TJ ET",
      "valid_pdf_whitespace":b"\x00\x0cBT \t/F1 12 Tf 1 0 0 1 50 700 Tm <0041> Tj ET",
    }
    for k,v in neg.items():l(k,v)
    longname="F"+"A"*64
    l("font_name_length",GOOD.replace(b"/F1",b"/"+longname.encode()),fonts={longname:F1})
    # Legacy-only controls are independent of lexical expectations.
    invalid_image=b"BI /W 1 /H 1 /CS /RGB /BPC 8 ID x"
    profiles={
      "actual_decode_failure":invalid_image,
      "arrays_integer_real":PREFIX+b"[<0041> -120 0.5 [<0042> -200 <0043>]] TJ ET",
      "empty_stream":b"",
      "flate_and_raw_glue":[flate(b"B"),raw(b"T ET")],
      "flate_bad_checksum":[flate(bad_checksum(z),True)],
      "flate_invalid":[flate(b"not-zlib",True)],
      "flate_missing_checksum":[flate(z[:-4],True)],
      "flate_truncated_middle":[flate(z[:len(z)//2],True)],
      "flate_valid":[flate(GOOD)],
      "large_plain_ops_beyond_layout":b"BT ET "*1025,
      "missing_tf":b"BT Tf ET","nonname_tf":b"BT 7 12 Tf ET",
      "regenerated_blank":b"",
      "regenerated_lower":PREFIX+b"(small letters) Tj ET",
      "regenerated_multifont":[raw(PREFIX+b"(first font) Tj ET "),raw(b"BT /F2 18 Tf 1 0 0 1 50 680 Tm (SECOND) Tj ET")],
      "regenerated_paragraphs":[raw(PREFIX+b"(first paragraph) Tj ET "),raw(PREFIX.replace(b"700",b"640")+b"(second paragraph) Tj ET")],
      "regenerated_samefont_upper":PREFIX+b"(UPPER CASE) Tj ET",
      "regenerated_two_lines":[raw(PREFIX+b"(first line) Tj ET "),raw(PREFIX.replace(b"700",b"680")+b"(second line) Tj ET")],
      "regenerated_upper":PREFIX+b"(UPPER CASE) Tj ET",
      "tf_et_order":b"BT /F1 12 Tf (A) Tj /F1 14 Tf (B) Tj ET ET",
      "two_stream_bad_glue":[raw(GOOD+b" <00"),raw(b"xx> Tj")],
      "two_stream_glue":[raw(b"B"),raw(b"T ET")],
      "two_stream_whitespace":[raw(b"BT "),raw(b"ET")],
      "unknown_filter_raw_fallback":[other(GOOD,"/Filter /UnknownSyntheticFilter")],
      "unknown_operator_plain":GOOD+b" 1 0 0 1 0 0 cm",
      "unknown_resource":GOOD.replace(b"/F1",b"/Unknown"),
    }
    for k,v in profiles.items():write(k,v,fonts={"F1":F1,"F2":F1} if k=="regenerated_multifont" else None)
    for name,content,fonts in [
        ("bad_font_and_decode_failure",invalid_image,{"F1":BAD}),
        ("encoding_error",GOOD,{"F1":UNKNOWN}),
        ("font_error_superseded_by_actual_decode_failure",invalid_image,{"A":BAD,"F1":F1}),
        ("missing_tounicode",GOOD,{"F1":BAD}),
        ("no_text_font",GOOD,{"F1":NO_TEXT}),
        ("two_bad_fonts_sorted",GOOD,{"Z":UNKNOWN,"A":BAD,"F1":F1}),
        ("unused_bad_font",GOOD,{"F1":F1,"Unused":BAD}),
        ("unused_bad_font_and_missing_tf",b"BT Tf ET",{"F1":F1,"Unused":BAD}),
    ]:write(name,content,fonts=fonts)
    write("exact_benchmark",[raw(b"")],exact=benchmark_pdf())
    assert len(inventory)==165,(len(inventory),set(inventory))
    assert len(lexical)==68 and sum(lexical.values())==14
    assert len(transport)==62 and sum(map(len,transport.values()))==66
    total_strict=sum(o["strict"] for v in transport.values() for o in v)
    # The historical control expectation count was 35/31. Do not invent results
    # or tweak zlib bytes to hit it; report deviation for review before Rust tests.
    print("independent strict transport expectations",total_strict,66-total_strict)
    for name,value in [("transport-manifest.json",transport),("lexer-manifest.json",lexical),("generated-corpus.json",inventory)]:
        (root/name).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    print("generated one-page PDFs",len(inventory),"physical streams",sum(v["streams"] for v in inventory.values()))
if __name__=="__main__":main()
