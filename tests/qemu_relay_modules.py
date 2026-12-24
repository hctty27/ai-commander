"""Extract only driver modules from the previously verified signed kernel RPM."""
import lzma,pathlib,re,subprocess,sys

source=pathlib.Path(sys.argv[1])
out=pathlib.Path(sys.argv[2])
def find_module(name):
    matches=list(source.rglob(name+".ko"))+list(source.rglob(name+".ko.xz"))
    assert len(matches)==1,(name,len(matches))
    return matches[0]
done=set()
processing=set()
order=[]
def extract(name):
    assert re.fullmatch(r"[A-Za-z0-9_-]+",name)
    if name in done:return
    assert name not in processing,"module dependency cycle"
    processing.add(name)
    f=find_module(name)
    payload=f.read_bytes()
    if f.suffix==".xz":payload=lzma.decompress(payload)
    target=out/(name+".ko")
    target.write_bytes(payload)
    depends=subprocess.check_output(["modinfo","-F","depends",str(target)],text=True).strip()
    for dependency in filter(None,depends.split(",")):
        extract(dependency.replace("-","_"))
    processing.remove(name)
    done.add(name)
    order.append(target.name)
extract("e1000")
(out/"module-order.txt").write_text("\n".join(order)+"\n")
print("Verified signed RPM modules:",", ".join(order))
