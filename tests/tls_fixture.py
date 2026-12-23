"""Synthetic test CA and leaf certificates. No actual credentials."""
import pathlib,subprocess

def run(*args):
    subprocess.run(['openssl',*map(str,args)],check=True,capture_output=True)
def ca(root,name='fixture-ca'):
    root=pathlib.Path(root);key=root/(name+'.key');cert=root/(name+'.pem')
    run('req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-subj','/CN='+name,'-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    key.chmod(0o600);return cert,key
def leaf(root,ca_cert,ca_key,name='fixture-leaf',san='IP:127.0.0.1'):
    root=pathlib.Path(root);key=root/(name+'.key');cert=root/(name+'.pem');csr=root/(name+'.csr');ext=root/(name+'.ext')
    run('req','-newkey','rsa:2048','-nodes','-keyout',key,'-out',csr,'-subj','/CN='+name)
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName='+san+'\n')
    run('x509','-req','-in',csr,'-CA',ca_cert,'-CAkey',ca_key,'-CAcreateserial','-out',cert,'-days','1','-extfile',ext)
    key.chmod(0o600);return cert,key
