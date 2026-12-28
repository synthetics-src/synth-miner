"""Only the enrolled receipt key opens a pending statement. A bank signature check is separate."""
import base64
import hashlib
import json
import subprocess
from pathlib import Path


def require(value):
    if not value:raise ValueError("Credit evidence held.")


def seal(statement, public):
    raw=json.dumps(statement,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
    require(0<len(raw)<=16384 and public.startswith("ssh-ed25519 ") and len(public.split())==2)
    p=subprocess.run(["/usr/bin/age","-r",public],input=raw,capture_output=True,timeout=10)
    require(p.returncode==0 and 0<len(p.stdout)<=24576)
    return base64.b64encode(p.stdout).decode("ascii")


def open_offer(tag, encrypted, receipt_identity):
    require(type(encrypted)is str and 0<len(encrypted)<=32768)
    path=Path(receipt_identity)
    require(path.resolve(strict=True)==path and not path.stat().st_mode&0o077)
    wire=base64.b64decode(encrypted,validate=True)
    p=subprocess.run(["/usr/bin/age","-d","-i",str(path)],input=wire,capture_output=True,timeout=10)
    require(p.returncode==0 and len(p.stdout)<=16384 and hashlib.sha256(p.stdout).hexdigest()==tag)
    return json.loads(p.stdout)
