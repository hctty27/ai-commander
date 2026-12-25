"""Restore digest-verified frozen reference packages only, without npm install.

Run in a new private directory. No package lifecycle scripts, no source changes.
"""
import argparse,base64,hashlib,io,tarfile,urllib.request
from pathlib import Path
packages=[
("pdf2md","https://registry.npmjs.org/@opendocsg/pdf2md/-/pdf2md-0.3.6.tgz","bq6iZenVAcxZgVnQ/EJsQtBfgj9C+J9qYjvGwFyRTasbkCsN0ehzjhDQPmOmcHL4dN0l3yrrWRtENTp2/CMeDA=="),
("unpdf","https://registry.npmjs.org/unpdf/-/unpdf-1.9.1.tgz","nO1npM2kNyd4hj1fKzUVU6bvnWjDSxI97eycM/DgzI83dYyW+pNRI9NeMQVEfef8fI3Q06i9lkMeE1HxrQqKoA=="),
("enumify","https://registry.npmjs.org/enumify/-/enumify-1.0.4.tgz","5mwWXaVzJaqyUdOW/PDH5QySRgmQ8VvujmxmvXoXj9w0n+6omhVuyD56eI37FMqy/LxueJzsQ4DrHVQzuT/TXg==")]
def main():
    p=argparse.ArgumentParser();p.add_argument("output",type=Path);a=p.parse_args()
    root=a.output.resolve();root.mkdir(parents=True,exist_ok=False)
    for name,url,expected in packages:
        with urllib.request.urlopen(url,timeout=25) as r:data=r.read(12*1024*1024+1)
        assert len(data)<=12*1024*1024 and base64.b64encode(hashlib.sha512(data).digest()).decode()==expected,name
        dst=root/name;dst.mkdir()
        with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile(): continue
                path=Path(member.name)
                assert path.parts[0]=="package" and ".." not in path.parts
                output=dst/Path(*path.parts[1:])
                output.parent.mkdir(parents=True,exist_ok=True)
                output.write_bytes(tar.extractfile(member).read())
        print(name,"verified")
    deps=root/"pdf2md/node_modules";deps.mkdir()
    (deps/"unpdf").symlink_to(root/"unpdf",target_is_directory=True)
    (deps/"enumify").symlink_to(root/"enumify",target_is_directory=True)
if __name__=="__main__": main()
