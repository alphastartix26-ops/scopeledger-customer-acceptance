"""Transfer release inputs solely to the temporary runner with a one-use recipient key."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request,urlopen
import zipfile
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

tmp=Path(os.environ["RUNNER_TEMP"])
tag=os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
if sys.argv[1]=="key":
    private=X25519PrivateKey.generate()
    os.umask(0o077)
    (tmp/"recipient.key").write_bytes(private.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
    print(private.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex())
    sys.exit(0)
private=X25519PrivateKey.from_private_bytes((tmp/"recipient.key").read_bytes())
url="https://api.github.com/repos/"+os.environ["GITHUB_REPOSITORY"]+"/contents/qa-transfer/"+tag+".json?ref=main"
deadline=time.monotonic()+600
while time.monotonic()<deadline:
    try:
        with urlopen(Request(url,headers={"User-Agent":"scopeledger-acceptance"}),timeout=15) as r:
            seal=json.loads(base64.b64decode(json.load(r)["content"]))
        break
    except HTTPError as e:
        if e.code!=404:raise
    time.sleep(8)
else: raise TimeoutError("No sealed delivery arrived")
shared=private.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(seal["sender"])))
key=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=tag.encode()).derive(shared)
plain=AESGCM(key).decrypt(bytes.fromhex(seal["nonce"]),base64.b64decode(seal["content"]),tag.encode())
root=tmp/"customer-build"
root.mkdir()
with zipfile.ZipFile(io.BytesIO(plain)) as payload:
    for n in payload.namelist():
        if n.startswith("/") or ".." in Path(n).parts:raise ValueError("unexpected release input")
    payload.extractall(root)
env=dict(os.environ,CGO_ENABLED="0",GOOS="linux",GOARCH="amd64",GOTOOLCHAIN="local",GOPROXY="off")
subprocess.run([str(tmp/"go/bin/go"),"build","-buildvcs=false","-trimpath","-ldflags","-s -w","-o","scopeledger","."],cwd=root,env=env,check=True)
archive=root/"ScopeLedger-Web-Guard-1.0.0-linux-amd64.zip"
subprocess.run(["python3","package.py","scopeledger",str(archive)],cwd=root,check=True)
actual=hashlib.sha256(archive.read_bytes()).hexdigest()
if actual!=seal["zip_sha256"]:raise ValueError("Customer ZIP differs from local delivery: "+actual)
print("MATCHED RELEASE ZIP SHA256",actual,flush=True)
subprocess.run(["/usr/bin/python3",str(root/"qa/acceptance.py"),str(archive)],check=True)
