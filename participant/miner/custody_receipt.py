"""Check a private worker original and its acknowledgment, without persisting session AUTH."""
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from policy32 import key_id
from timed_ranges import proof_id, receipt_mac

def require(ok):
    if not ok:
        raise ValueError('Original proof receipt verification held.')

def hex32(s):
    return isinstance(s,str) and bool(re.fullmatch('[a-f0-9]{64}',s))

def number(n,low=0):
    return type(n) is int and low <= n < 2**63

def canonical(value):
    return json.dumps(value,separators=(',',':'),sort_keys=True,allow_nan=False).encode('ascii')

def decode(data):
    def unique(items):
        require(len(dict(items))==len(items))
        return dict(items)
    return json.loads(data,object_pairs_hook=unique)

def directory(p):
    st=p.lstat()
    require(p.is_absolute() and p.resolve(strict=True)==p and stat.S_ISDIR(st.st_mode)
            and st.st_uid==os.geteuid() and not st.st_mode & 0o077)
    for parent in p.parents:
        st=parent.lstat()
        require(st.st_uid in (0,os.geteuid()) and (not st.st_mode&0o022 or st.st_uid==0 and st.st_mode & stat.S_ISVTX))

def private_bytes(path,limit):
    directory(path.parent)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                and not st.st_mode & 0o077 and 0<st.st_size<=limit)
        data=f.read(limit+1)
        require(len(data)==st.st_size and os.fstat(f.fileno()).st_ctime_ns==st.st_ctime_ns)
        return data

def verified_binding(root,invitation):
    member=invitation['registration_id'];release=invitation['release']
    require(hex32(member) and hex32(release))
    raw=private_bytes(root/'registration-binding.json',16384)
    record=decode(raw);public=record['public']
    require(hashlib.sha256(canonical(record)).hexdigest()==member and record['release']==release
            and record['client_key_id']==key_id(public) and record['request_sha256']==invitation['request'])
    req=decode(private_bytes(root/'request.json',8192))
    require(hashlib.sha256(canonical(req)).hexdigest()==record['request_sha256'] and
            req['public']==public and req['receiver']==record['receiver'] and req['genesis']==record['genesis'])
    return public

def original(root,q,ident):
    require(hex32(ident) and hex32(q['release']))
    directory(root)
    path=root/('progress-'+q['release'])/'receipts'/ident
    raw=private_bytes(path,16384);packet=decode(raw)
    require(type(packet) is dict and set(packet)=={'body','seal'} and hex32(packet['seal']))
    body=packet['body'];require(type(body) is dict and set(body)=={'ack','original'})
    frame=body['original'];ack=body['ack']
    require(type(frame) is dict and set(frame)=={'job','schedule','generation','nonce','witness','proof_id'})
    require(number(frame['generation']) and number(frame['schedule'],1) and hex32(frame['job'])
            and hex32(frame['witness']) and isinstance(frame['nonce'],str)
            and re.fullmatch('0|[1-9][0-9]{0,77}',frame['nonce']) and int(frame['nonce'])<2**256)
    require(type(ack) is dict and set(ack)=={'generation','proof_id','receipt','mac'} and
            number(ack['generation']) and ack['generation']==frame['generation'] and
            number(ack['receipt'],1) and hex32(ack['mac']))
    expected=proof_id(frame['generation'],frame['schedule'],frame['job'],int(frame['nonce']),bytes.fromhex(frame['witness']))
    require(expected==ident==frame['proof_id']==ack['proof_id'])
    statement=canonical(dict(schema='synth-local-proof-check/1',membership=q['registration_id'],release=q['release'],
                             proof_id=ident,archive_sha256=hashlib.sha256(raw).hexdigest()))
    return packet,statement

def signature_ok(public,data,sig):
    with tempfile.TemporaryDirectory() as temp:
        t=Path(temp);(t/'allowed').write_text('worker '+public+'\n',encoding='ascii');(t/'signature').write_bytes(sig)
        r=subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-I','worker','-n','synth-local-proof-check',
                          '-f',str(t/'allowed'),'-s',str(t/'signature')],input=data,stdout=-3,stderr=-3,timeout=10)
        require(r.returncode==0)

def checked_ack(root,q,ident):
    public=verified_binding(root,q);packet,statement=original(root,q,ident)
    sig=private_bytes(root/'checked-proofs'/(ident+'.sig'),4096)
    signature_ok(public,statement,sig)
    return packet['body']['ack']

def attest(root,q,ident,auth):
    """Called only for the worker key received on the authenticated relay connection."""
    require(hex32(auth));secret=bytes.fromhex(auth);public=verified_binding(root,q)
    packet,statement=original(root,q,ident);body=packet['body'];ack=body['ack']
    seal=hmac.digest(secret,b'k2-p4-pending-v1\0'+canonical(body),'sha256').hex()
    require(hmac.compare_digest(seal,packet['seal']) and hmac.compare_digest(
        receipt_mac(secret,ident,ack['generation'],ack['receipt']),ack['mac']))
    folder=root/'checked-proofs';folder.mkdir(mode=0o700,exist_ok=True);directory(folder)
    dest=folder/(ident+'.sig')
    if os.path.lexists(dest):
        signature_ok(public,statement,private_bytes(dest,4096));return
    key=root/'worker'
    # Validate private file metadata without reading the SSH private key into Python.
    directory(key.parent);st=key.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_nlink==1)
    r=subprocess.run(['/usr/bin/ssh-keygen','-Y','sign','-f',str(key),'-n','synth-local-proof-check'],
                     input=statement,stdout=-1,stderr=-3,timeout=10,check=True)
    require(0<len(r.stdout)<=4096);signature_ok(public,statement,r.stdout)
    with tempfile.NamedTemporaryFile(dir=folder) as file:
        file.write(r.stdout);file.flush();os.fchmod(file.fileno(),0o400);os.fsync(file.fileno())
        try:os.link(file.name,dest)
        except FileExistsError:signature_ok(public,statement,private_bytes(dest,4096))
    fd=os.open(folder,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
