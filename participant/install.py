#!/usr/bin/python3 -IB
"""Install exactly the verified local distribution under the current account."""
from pathlib import Path
import shlex,hashlib,sys,shutil,json,os,stat,subprocess,tempfile
def need(v,msg):
    if not v:raise SystemExit(msg)
def check(p,record):
    need(p.resolve()==p and p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==record,'File verification failed. Download a fresh copy.')
def main():
    root=Path(__file__).resolve().parent
    need(os.geteuid()>0 and sys.platform=='linux' and os.uname().machine=='x86_64' and sys.version_info>=(3,10),'Use an ordinary account on Ubuntu x86-64 with Python 3.10 or later.')
    need(len(sys.argv)==1,'Run the installer without arguments.')
    os.umask(0o077)
    data=(root/'files.json').read_bytes()
    spec=json.loads(data);tool=spec['name']
    need(tool in ('kallima-miner','kallima-wallet'),'Unknown application.')
    prefix=Path.home()/'.local'
    folder=prefix/'share'/('programs-'+tool)
    out=prefix/'bin'
    for d in (folder,out):
        d.mkdir(mode=0o700,parents=True,exist_ok=True)
        need(d.resolve()==d and d.stat().st_uid==os.getuid() and d.stat().st_mode&0o022==0,'Install only in your own private account.')
    release=folder/hashlib.sha256(data).hexdigest()
    name='client.py' if tool=='kallima-miner' else 'wallet.py'
    for key,digest in spec['files'].items():
        need(Path(key).parts[0]=='app' and '..' not in Path(key).parts,'Unexpected file path.')
        check(root/key,digest)
    if tool=='kallima-miner':
        need(all(Path('/usr/bin',item).is_file() for item in ('ssh','ssh-keygen')),'Install openssh-client and try again.')
    need(os.access('/dev/shm',os.W_OK),'Shared memory is unavailable.')
    if not release.exists():
        with tempfile.TemporaryDirectory(dir=folder) as work:
            dest=Path(work)/'release'
            for key,digest in spec['files'].items():
                target=dest/key
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(root/key,target)
                target.chmod(0o400 if target.suffix=='.py' else 0o500)
                check(target,digest)
            os.rename(dest,release)
    for key,digest in spec['files'].items():check(release/key,digest)
    entry=release/'app'/name
    subprocess.run(['/usr/bin/python3','-IB',name,'--help'],cwd=entry.parent,env={'TZ':'UTC','PATH':'/usr/bin:/bin'},close_fds=True,check=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    final=out/tool
    old=final.read_text() if final.is_file() and not final.is_symlink() else ''
    need(not os.path.lexists(final) or (old.startswith('#!/bin/sh\n# Kallima V2 local launcher\n') and final.stat().st_uid==os.getuid()),'A different program is already installed here.')
    suffix=release.relative_to(Path.home()).as_posix()
    command="""try:
    import pathlib,hashlib,runpy,sys,os,stat
    root=pathlib.Path.home() / %r
    files=%r
    if root.resolve(strict=True)!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:raise ValueError()
    actual=set()
    for p in root.rglob('*'):
        st=p.lstat()
        if st.st_uid!=os.getuid() or st.st_mode&0o077:raise ValueError()
        if stat.S_ISDIR(st.st_mode):continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError()
        path=p.relative_to(root).as_posix()
        if path not in files or hashlib.sha256(p.read_bytes()).hexdigest()!=files[path]:raise ValueError()
        actual.add(path)
    if actual!=set(files):raise ValueError()
    runpy.run_path(str(root/'app'/%r),run_name='__main__')
except (SystemExit,GeneratorExit):
    raise
except KeyboardInterrupt:
    raise SystemExit('Cancelled.') from None
except BaseException:
    raise SystemExit('Installation check failed. Restore the verified package.') from None
"""%(suffix,spec['files'],name)
    with tempfile.NamedTemporaryFile(dir=out,delete=False,mode='w') as f:
        f.write('#!/bin/sh\n# Kallima V2 local launcher\nexec /usr/bin/python3 -IBu -c '+shlex.quote(command)+' "$@"\n')
        f.flush();os.fchmod(f.fileno(),0o500);os.fsync(f.fileno())
    os.replace(f.name,final)
    fd=os.open(out,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    print('Installed',tool)
if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:sys.exit('Cancelled.')
    except Exception:sys.exit('Installation failed. Check account permissions and package integrity.')
