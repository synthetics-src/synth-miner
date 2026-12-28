"""Encrypt enrollment separately from the wallet. Restore original records without overwriting them."""
import base64
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from install import chain,fsync_dir

MAX_BYTES=96*1024*1024
JOURNAL={'session','claimed.json','setup.json','account.json','backup-check.json','receiver.json','registration.json',
         'packet.json','answer.json','connected.json','invitation.json','completed.json','receipt-key','receipt-key.pub','rebind-session','rebind-statement.json','rebind-result.json','active-session','rebind-pending.json'}
MINER={'worker','worker.pub','request.json','registration-binding.json','invitation.json','join-work-proof.json'}
def need(ok):
    if not ok:raise ValueError('Enrollment recovery held. Keep the original records.')
def allowed(role,n):
    if role=='journal':
        return n in JOURNAL or re.fullmatch(r'rebind-[0-9a-f]{64}\.json',n) or re.fullmatch(r'(credit|receipt-accepted)-[0-9a-f]{64}\.json',n)
    return n in MINER or re.fullmatch(r'progress-[0-9a-f]{64}/(unused|cursor|reservations\.sqlite(?:-journal|-wal|-shm)?|receipts/[0-9a-f]{64}|[0-9a-f]{64}\.pending)',n) or re.fullmatch(r'checked-proofs/[0-9a-f]{64}\.sig',n) or re.fullmatch(r'proof-receipts/[0-9a-f]{64}\.json',n)

@contextmanager
def locks(journal,miner):
    with ExitStack() as stack:
        for p in [journal,miner/'lock',*(sorted(miner.glob('progress-*')))]:
            if p!=journal and p.name!='lock' and not p.is_dir():continue
            if p==miner/'lock':
                fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            else:
                fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW)
            stack.callback(os.close,fd);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if p.name.startswith('progress-'):
                child=os.open('reservations.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=fd)
                stack.callback(os.close,child);st=os.fstat(child)
                need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and not st.st_mode&0o077)
                fcntl.flock(child,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield

def checked(p,limit):
    chain(p.parent);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1
                              and not s.st_mode & (0o022 if p.name.endswith('.pub') else 0o077)
                              and 0<s.st_size<=limit)
        data=f.read(s.st_size+1);need(len(data)==s.st_size and os.fstat(fd).st_ctime_ns==s.st_ctime_ns);return data

def inventory(journal,miner,require_session=True):
    result={};used=0
    for role,root in [('journal',journal),('miner',miner)]:
        for directory,dirs,files in os.walk(root):
            parent=Path(directory)
            dirs[:]=[n for n in dirs if role=='miner' and (
                (parent==root and (n in ('proof-receipts','checked-proofs') or re.fullmatch('progress-[0-9a-f]{64}',n))) or
                (parent.parent==root and re.fullmatch('progress-[0-9a-f]{64}',parent.name) and n=='receipts'))]
            for name in sorted(files):
                path=parent/name;n=path.relative_to(root).as_posix()
                if not allowed(role,n):continue
                data=checked(path,MAX_BYTES//2 if name.startswith('reservations.sqlite') else 1<<18);used+=len(data);need(used<=MAX_BYTES//2)
                result[role+'/'+n]=base64.b64encode(data).decode('ascii')
    need(not require_session or 'journal/session' in result)
    return result

def check_keys(data):
    for marker,required in [('miner/request.json','miner/worker'),('journal/registration.json','journal/receipt-key'),
                            ('journal/packet.json','miner/worker'),('journal/completed.json','miner/invitation.json')]:
        if marker in data:need(required in data)
    for path in data:
        if path.endswith('/cursor'):
            cursor=json.loads(base64.b64decode(data[path]))
            if isinstance(cursor.get('body'),dict) and cursor['body'].get('version')==2:
                need(path.rsplit('/',1)[0]+'/reservations.sqlite' in data)
    if 'journal/registration.json' in data:
        row=json.loads(base64.b64decode(data['journal/registration.json']))
        request=json.loads(base64.b64decode(data['miner/request.json']))
        need(row['request']==request and row['receipt_public']!=request['public'])
        for label,expected in [('journal/receipt-key',row['receipt_public']),('miner/worker',request['public'])]:
            with tempfile.NamedTemporaryFile() as key:
                key.write(base64.b64decode(data[label],validate=True));key.flush()
                proc=subprocess.run(['/usr/bin/ssh-keygen','-y','-f',key.name],stdin=-3,capture_output=True,timeout=10)
                need(proc.returncode==0 and ' '.join(proc.stdout.decode('ascii').split()[:2])==expected)
    if 'miner/invitation.json' in data:
        q=json.loads(base64.b64decode(data['miner/invitation.json']))
        need(any(k in data for k in ('miner/progress-'+q['release']+'/cursor','miner/progress-'+q['release']+'/unused')))

def export(journal,miner,network,path,recipient):
    chain(path.parent);need(not os.path.lexists(path) and re.fullmatch('age1[a-z0-9]{58}',recipient))
    miner.mkdir(parents=True,mode=0o700,exist_ok=True);chain(miner);need(miner.stat().st_uid==os.geteuid() and not miner.stat().st_mode&0o077)
    with locks(journal,miner):
        data=inventory(journal,miner);check_keys(data)
        raw=json.dumps({'schema':1,'network':network,'files':data},sort_keys=True,separators=(',',':')).encode()
        with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
            subprocess.run(['/usr/bin/age','-r',recipient],input=raw,stdout=temp,stderr=-3,check=True,timeout=90)
            temp.flush();os.fsync(temp.fileno());os.link(temp.name,path)
    fsync_dir(path.parent)
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def restore(journal,miner,network,path,identity,digest):
    enc=checked(path,MAX_BYTES);need(hashlib.sha256(enc).hexdigest()==digest)
    with tempfile.TemporaryFile() as f:
        subprocess.run(['/usr/bin/age','-d','-i',str(identity)],input=enc,stdout=f,stderr=-3,check=True,timeout=90)
        f.seek(0);raw=f.read(MAX_BYTES+1);need(len(raw)<=MAX_BYTES);obj=json.loads(raw)
    need(set(obj)=={'schema','network','files'} and obj['schema']==1 and obj['network']==network)
    files=obj['files'];check_keys(files)
    for root in [journal,miner]:
        root.mkdir(mode=0o700,exist_ok=True,parents=True);chain(root);need(root.stat().st_uid==os.geteuid() and not root.stat().st_mode&0o077)
    with locks(journal,miner):
        existing=inventory(journal,miner,False)
        need(all(files.get(k)==v for k,v in existing.items()))
        # Check every conflict before publishing the first member. Repeat the same
        # restore after interruption. A session is published last to gate the first join.
        rows=[]
        for k in sorted(files,key=lambda k:(k=='journal/session',k)):
            role,n=k.split('/',1);need(role in ('journal','miner') and allowed(role,n))
            dst=(journal if role=='journal' else miner)/n
            limit=MAX_BYTES//2 if Path(n).name.startswith('reservations.sqlite') else 1<<18
            data=base64.b64decode(files[k],validate=True);need(0<len(data)<=limit)
            if os.path.lexists(dst):need(checked(dst,limit)==data)
            else:rows.append((dst,data))
        # Block joining or mining after a partial import until this exact archive is complete.
        for root in [journal,miner]:
            guard=root/'restore-pending'
            if guard.exists():need(checked(guard,128)==digest.encode())
            else:write(guard,digest.encode())
        for dst,data in rows:
            dst.parent.mkdir(mode=0o700,exist_ok=True);chain(dst.parent);write(dst,data)
        need(inventory(journal,miner)==files)
        for directory in miner.glob('progress-*'):
            chain(directory)
            fence=directory/'restored'
            if fence.exists():need(checked(fence,128)==b'park-prior-ranges-v2')
            else:write(fence,b'park-prior-ranges-v2')
        for root in [miner,journal]:(root/'restore-pending').unlink();fsync_dir(root)
def write(dst,data):
    with tempfile.NamedTemporaryFile(dir=dst.parent) as temp:
        temp.write(data);temp.flush();os.fsync(temp.fileno());os.link(temp.name,dst)
    fsync_dir(dst.parent)
