"""Validate a worker public key."""
import hashlib,base64,struct,re
def digest(x):return hashlib.sha256(x).hexdigest()
def check(v,why):
    if not v:raise ValueError(why)
def key_id(public):
    alg,data=public.split(' ')
    raw=base64.b64decode(data,validate=True)
    check(alg=='ssh-ed25519' and len(raw)==51 and raw[:19]==b'\0\0\0\x0bssh-ed25519\0\0\0\x20' and
          base64.b64encode(raw).decode()==data,'malformed worker key')
    return digest(public.encode('ascii'))
