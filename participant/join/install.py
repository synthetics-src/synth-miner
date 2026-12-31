"""Install and run one independently pinned participant release."""
import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

def need(ok):
    if not ok:raise ValueError('Release verification failed. Keep the original installation.')
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def chain(path):
    need(path.is_absolute() and '..' not in path.parts)
    for p in (*reversed(path.parents),path):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid in (0,os.geteuid()) and
             (not s.st_mode&0o022 or (s.st_uid==0 and s.st_mode&stat.S_ISVTX)))
def fsync_dir(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def paths(files):
    for n,(digest,mode,size) in files.items():
        p=Path(n)
        need(p.as_posix()==n and p.parts and not p.is_absolute() and '..' not in p.parts and
             re.fullmatch('[a-f0-9]{64}',digest) and mode in (0o444,0o555) and type(size)==int and size>=0)
def verify(root,manifest):
    chain(root)
    for role in ('wallet','miner','join'):
        desc=manifest['artifacts'][role];files=desc['files'];paths(files)
        folder=root/role;chain(folder)
        actual=set()
        for p in folder.rglob('*'):
            s=p.lstat();need(s.st_uid==os.geteuid() and not s.st_mode&0o022)
            if stat.S_ISDIR(s.st_mode):continue
            n=p.relative_to(folder).as_posix();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and n in files)
            digest,mode,size=files[n];need(stat.S_IMODE(s.st_mode)==mode and s.st_size==size and sha(p)==digest);actual.add(n)
        need(actual==set(files))
def install(base,manifest,digest,assets):
    for p in [base.parent,base]:
        p.mkdir(mode=0o700,parents=True,exist_ok=True);chain(p);need(p.stat().st_uid==os.geteuid() and not p.stat().st_mode&0o077)
    dest=base/digest
    fd=os.open(base,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if not os.path.lexists(dest):
            with tempfile.TemporaryDirectory(dir=base) as t:
                stage=Path(t)/'release';stage.mkdir(mode=0o700)
                for role,desc in manifest['artifacts'].items():
                    files=desc['files'];paths(files);folder=stage/role;folder.mkdir(mode=0o700)
                    # Hash and extract from the same descriptor; reject links and unexpected members.
                    with (assets/(role+'.tar')).open('rb') as stream:
                        need(hashlib.file_digest(stream,'sha256').hexdigest()==desc['sha256']);stream.seek(0)
                        with tarfile.open(fileobj=stream,mode='r:') as tfile:
                            members=tfile.getmembers();need(len(members)==len(files) and {m.name for m in members}==set(files))
                            for member in members:
                                h,mode,size=files[member.name];need(member.isfile() and member.size==size)
                                p=folder/member.name;p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                                with tfile.extractfile(member) as src,p.open('xb') as f:
                                    import shutil
                                    shutil.copyfileobj(src,f);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
                verify(stage,manifest)
                for d in sorted((p for p in stage.rglob('*') if p.is_dir()),key=lambda p:-len(p.parts)):fsync_dir(d)
                fsync_dir(stage);os.rename(stage,dest);fsync_dir(base)
        verify(dest,manifest)
        return dest
    finally:os.close(fd)

def selected_bootstrap(path, expected_sha256, manifest, dest):
    """Join uses the exact public envelope verified for these two installed products."""
    if path is None:
        need(expected_sha256 is None and manifest['network']=='kallima')
        return None
    need(isinstance(expected_sha256,str) and re.fullmatch('[0-9a-f]{64}',expected_sha256))
    with path.open('rb') as stream:
        raw=stream.read(96*1024+1)
    need(0<len(raw)<=96*1024 and raw.isascii() and hashlib.sha256(raw).hexdigest()==expected_sha256)
    envelope=json.loads(raw)
    need(set(envelope)=={'descriptor','attestation'})
    descriptor=envelope['descriptor']
    sources={role:'synthetics-src/synth-'+role+'@'+manifest['revisions'][role] for role in ('miner','wallet')}
    need(descriptor['sources']==sources)
    for role in ('miner','wallet'):
        index_sha=sha(dest/role/'FILES.json')
        need(descriptor[role+'_index_sha256']==index_sha==manifest['artifacts'][role]['files']['FILES.json'][0])
    return raw.decode('ascii')

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--manifest',required=True,type=Path);p.add_argument('--sha256',required=True)
    p.add_argument('--bootstrap-descriptor',type=Path);p.add_argument('--assets',type=Path);p.add_argument('--network',choices=['mainnet','kallima'],required=True)
    p.add_argument('--bootstrap-sha256')
    p.add_argument('command',choices=['install','join','wallet','miner']);p.add_argument('arguments',nargs=argparse.REMAINDER)
    args=p.parse_args();raw=args.manifest.read_bytes()
    need(os.getuid()==os.geteuid()!=0 and hashlib.sha256(raw).hexdigest()==args.sha256)
    m=json.loads(raw);need(m.get('state')=='release' and m['network']==args.network and set(m['artifacts'])=={'wallet','miner','join'} and m['installer']==sha(Path(__file__)))
    need(set(m['revisions'])=={'miner','wallet'} and all(re.fullmatch('[0-9a-f]{40}',v) for v in m['revisions'].values()))
    need(os.uname().machine=='x86_64' and platform.freedesktop_os_release()['VERSION_ID']=='24.04' and platform.freedesktop_os_release()['ID']=='ubuntu')
    need(all(os.access('/usr/bin/'+n,os.X_OK) for n in ('openssl','ssh-keygen','age','python3')) and sys.version_info>=(3,11))
    root=Path.home()/'.local/share/synth-tools'/args.network
    if args.command=='install':
        need(args.assets is not None)
        dest=install(root,m,args.sha256,args.assets)
    else:
        dest=root/args.sha256;verify(dest,m)
    selected=None
    offline_enrollment=args.command=='join' and args.arguments[:1] in (['enrollment-backup'],['enrollment-restore'])
    if (args.command=='install' or (args.command=='join' and not offline_enrollment)
            or args.bootstrap_descriptor is not None or args.bootstrap_sha256 is not None):
        selected=selected_bootstrap(args.bootstrap_descriptor,args.bootstrap_sha256,m,dest)
    os.environ.pop('SYNTH_BOOTSTRAP_DESCRIPTOR',None)
    os.environ.pop('SYNTH_VERIFIED_BOOTSTRAP',None)
    if args.command=='install':
        print('Verified release installed.');return
    if selected is not None and args.command=='join':
        os.environ['SYNTH_VERIFIED_BOOTSTRAP']=selected
    journal=Path.home()/'.local/share'/(args.network+'-join')
    if args.command=='miner' and args.arguments==['start']:need(not (journal/'rebind-pending.json').exists() and not (journal/'restore-pending').exists())
    script=dest/args.command/{'join':'join.py','wallet':'participant.py','miner':'client.py'}[args.command]
    os.execv('/usr/bin/python3',['python3','-IB',str(script),*args.arguments])
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,TypeError,KeyError,tarfile.TarError):sys.exit('Installation or release verification held. Restore the exact approved files or install the selected release.')
