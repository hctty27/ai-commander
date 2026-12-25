"""Independent physical PDF count and content hash verification of generated files."""
import argparse,hashlib,json
from pathlib import Path
import fitz
def main():
    p=argparse.ArgumentParser();p.add_argument("generated",type=Path);p.add_argument("historical_sha_manifest",type=Path);a=p.parse_args()
    root=a.generated
    corpus=json.loads((root/"generated-corpus.json").read_text())
    layout=json.loads((root/"generated-layout.json").read_text())
    all_meta={**{"corpus/"+k:v for k,v in corpus.items()},**layout}
    old_names={line.split("  ",1)[1] for line in a.historical_sha_manifest.read_text().splitlines()}
    actual={str(x.relative_to(root)) for x in root.rglob("*.pdf")}
    assert set(all_meta)==actual and old_names=={n for n in actual if not n.startswith("space-oracle/")}
    for name,meta in all_meta.items():
        file=root/name
        assert hashlib.sha256(file.read_bytes()).hexdigest()==meta["sha256"]
        with fitz.open(file) as doc:
            assert doc.page_count==meta["pages"] and sum(len(p.get_contents()) for p in doc)==meta["streams"],name
    primary=[m for n,m in all_meta.items() if n.startswith(("eligible/","corpus/"))]
    assert (len(primary),sum(m["pages"] for m in primary),sum(m["streams"] for m in primary))==(173,183,231)
    assert len(all_meta)==185
    transport=json.loads((root/"transport-manifest.json").read_text())
    lexical=json.loads((root/"lexer-manifest.json").read_text())
    flags=[m["strict"] for v in transport.values() for m in v]
    assert (len(transport),len(flags),sum(flags),len(lexical),sum(lexical.values()))==(62,66,35,68,14)
    print("Independent physical inventory: 173 primary PDFs, 183 pages, 231 streams; 185 files total; 66 transport and 68 lexical expectations.")
if __name__=="__main__":main()
