"""Paced field worker on its own CPU. Only work headers, proofs and telemetry use the stream."""
import json
import hashlib
import hmac
import tempfile
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time
import stat
from collections import OrderedDict

BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE))
from timed_ranges import Assignment, proof_id, receipt_mac, valid_job_counters
from paced_worker import PacedSearch
from session import hex32, warm_key


AUTH=None

def emit(kind, **fields):
    print(json.dumps(dict(kind=kind,auth=AUTH,**fields),separators=(',',':')),flush=True)


class Pending:
    """Hold original evidence until its durable receipt is authenticated."""
    MAX_RECORDS = 64
    MAX_RECORD_BYTES = 4096
    REPLAY_BATCH = 4
    RETRY_SECONDS = 1

    def __init__(self,directory=None):
        self.frames=OrderedDict()
        self.older_backlog=False
        self.next_retry=0
        self.directory=directory
        if directory is not None:
            if not directory.is_dir() or directory.stat().st_uid!=os.geteuid() or directory.stat().st_mode&0o077:
                raise PermissionError('wrong worker proof directory')

    @staticmethod
    def seal(frame):
        raw=json.dumps(frame,sort_keys=True,separators=(',',':')).encode()
        return hmac.new(bytes.fromhex(AUTH),b'k2-p4-pending-v1\0'+raw,hashlib.sha256).hexdigest()

    def sync(self):
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    @property
    def has_capacity(self):
        return not self.older_backlog and len(self.frames)<self.MAX_RECORDS

    def persist(self,frame):
        if not self.has_capacity:
            raise ValueError('pending proof limit reached')
        data=json.dumps(dict(frame=frame,seal=self.seal(frame)),sort_keys=True).encode()
        if len(data)>self.MAX_RECORD_BYTES:
            raise ValueError('pending proof exceeds record limit')
        if self.directory is None:return
        path=self.directory/(frame['proof_id']+'.pending')
        with tempfile.NamedTemporaryFile(dir=self.directory) as out:
            out.write(data);out.flush();os.fchmod(out.fileno(),0o400);os.fsync(out.fileno())
            os.link(out.name,path)
        self.sync()

    def reopen(self,*,announce=True):
        if self.directory is None:return
        if self.frames:raise ValueError('pending page is still in use')
        self._fill_window()
        if announce:self.replay()

    def _fill_window(self):
        self.older_backlog=False
        # One delayed receipt must not block the next original from being sent.
        # A pass skips at most MAX_RECORDS loaded files and admits only free slots.
        with os.scandir(self.directory) as entries:
            other=0
            for entry in entries:
                if not entry.name.endswith('.pending'):
                    other+=1
                    if other>self.MAX_RECORDS:raise ValueError('unexpected progress directory contents')
                    continue
                if entry.name[:-len('.pending')] in self.frames:
                    continue
                if len(self.frames)==self.MAX_RECORDS:
                    self.older_backlog=True
                    break
                fd=os.open(entry.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'rb') as source:
                    info=os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size>self.MAX_RECORD_BYTES:
                        raise ValueError('unexpected pending file')
                    raw=source.read(self.MAX_RECORD_BYTES+1)
                    if len(raw)!=info.st_size:raise ValueError('pending proof changed')
                row=json.loads(raw)
                frame=row['frame']
                if not hmac.compare_digest(self.seal(frame),row['seal']):
                    raise ValueError('pending proof outside this session')
                digest=proof_id(frame['generation'],frame['schedule'],frame['job'],int(frame['nonce']),bytes.fromhex(frame['witness']))
                if digest!=frame['proof_id'] or entry.name!=digest+'.pending':
                    raise ValueError('pending identity mismatch')
                self.frames[digest]=(frame,float('-inf'))

    def replay(self):
        self.retry(time.monotonic())

    def add(self,generation,a,nonce,witness):
        digest=proof_id(generation,a.schedule,a.job_id,nonce,bytes.fromhex(witness))
        frame=dict(proof_id=digest,generation=generation,job=a.job_id,
                   schedule=a.schedule,nonce=str(nonce),witness=witness)
        self.persist(frame)
        self.frames[digest]=(frame,time.monotonic())
        emit('proof',retry=False,**frame)

    def retry(self,now):
        if now<self.next_retry:return
        for _ in range(min(len(self.frames),self.REPLAY_BATCH)):
            digest=next(iter(self.frames))
            frame,last=self.frames[digest]
            if now-last<self.RETRY_SECONDS:break
            self.frames[digest]=(frame,now)
            self.frames.move_to_end(digest)
            self.next_retry=now+self.RETRY_SECONDS
            emit('proof',retry=True,**frame)

    def acknowledge(self,q):
        digest=q['proof_id']
        if digest not in self.frames:return
        original,_=self.frames[digest]
        r=q['receipt']
        expected=receipt_mac(bytes.fromhex(AUTH),digest,original['generation'],r)
        if (type(r) is not int or r<=0 or q['generation']!=original['generation']
                or not secrets.compare_digest(expected,q['mac'])):
            raise ValueError('unauthenticated proof receipt')
        emit('proof-received',proof_id=digest,receipt=r)
        if self.directory is not None:
            (self.directory/(digest+'.pending')).unlink()
            self.sync()
        del self.frames[digest]
        if self.older_backlog:
            self._fill_window()


def set_native_epoch(native,key):
    if not hex32(key):raise ValueError('invalid native epoch')
    reply=native('epoch '+key)
    if type(reply) is not dict or set(reply)!={'ready'} or reply['ready'] is not True:
        raise ValueError('unexpected native epoch reply')
    return key


def warm_worker(native,frame,current_key,enrolled):
    if enrolled or current_key is not None:raise ValueError('warm-up already completed')
    return set_native_epoch(native,warm_key(frame))

class Cursor:
    """Persist the upper end of the current chunk before native hashing. Skip any uncertain remainder after a crash."""
    MAX_BYTES = 1024
    def __init__(self,pending):
        self.pending=pending
        self.path=pending.directory/'cursor'
        self.bound=0
        self.subject=None
        self.unused=self.path.parent/'unused'
        if not self.path.exists():
            if self.unused.is_symlink() or self.unused.read_bytes()!=b'unused':raise ValueError('no progress')
        else:
            if self.path.is_symlink() or self.path.stat().st_size>self.MAX_BYTES:raise ValueError('bad cursor')
            row=json.loads(self.path.read_bytes())
            if not hmac.compare_digest(pending.seal(row['body']),row['seal']):raise ValueError('wrong session cursor')
            self.subject,self.bound=row['body']
            if self.unused.exists():self.unused.unlink();self.pending.sync()
    def resume(self,job,offset,device,total):
        subject=[job,device,total]
        if self.subject and self.subject[0]==job and self.subject!=subject:raise ValueError('changed stride')
        if self.subject!=subject:self.bound=0;self.subject=subject
        return max(offset,self.bound)
    def reserve(self,start,n,step,limit):
        if start+n*step<=self.bound:return
        next_stop=start+max(n,32)*step
        bound=min(next_stop,limit+(start-limit)%step)
        body=[self.subject,bound]
        data=json.dumps(dict(body=body,seal=self.pending.seal(body))).encode()
        if len(data)>self.MAX_BYTES:raise ValueError('cursor exceeds storage limit')
        with tempfile.NamedTemporaryFile(dir=self.path.parent,delete=False) as f:
            f.write(data)
            f.flush();os.fsync(f.fileno())
        os.replace(f.name,self.path);self.pending.sync()
        self.bound=bound
        if self.unused.exists():
            self.unused.unlink()
            self.pending.sync()


def main():
    global AUTH
    if os.geteuid()==0 or len(os.sched_getaffinity(0))!=1:raise RuntimeError('wrong worker principal or CPU')
    inbox=queue.Queue(128)
    def listen():
        # The listener can be blocked when a clean stop returns. It must not lock
        # the interpreter-owned stdin buffer during finalization.
        reader=os.fdopen(os.dup(0),"rb")
        try:
            while True:
                line=reader.readline(16385)
                if not line or len(line)>16384 or not line.endswith(b'\n'):break
                inbox.put(json.loads(line))
        finally:
            reader.close()
            inbox.put(dict(op='eof'))
    threading.Thread(target=listen,daemon=True).start()
    with subprocess.Popen(['./hot-search'],cwd=BASE,close_fds=True,stderr=subprocess.DEVNULL,env={'TZ':'UTC'},stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as p:
        def native(line):
            p.stdin.write(line+'\n');p.stdin.flush()
            return json.loads(p.stdout.readline())
        runner=None
        key=None
        phase=None
        frame=None
        pending=Pending(Path(os.environ['CACHE_DIRECTORY']))
        draining=None
        frozen=False
        lease=None
        pulse=0
        def record(kind):
            if phase:emit(kind,**phase)
        emit('ready',utc=time.time_ns())
        while True:
            now=time.monotonic()
            pending.retry(now)
            if draining is not None:
                if not pending.frames:break
                if now>=draining:raise RuntimeError('unacknowledged proof at stop')
            elif phase is not None:
                if runner and now>=lease:
                    # A stale path cannot keep hashing past the relay's 30s lease.
                    # Wait for a new assignment with the original cursor and credit.
                    runner=None
                    frozen=True
                    record('frozen')
                    pulse=now+3
                elif now>=pulse:
                    if frozen:record('frozen')
                    elif runner:record('pulse')
                    pulse=now+3
            wait=.25 if runner is None or not pending.has_capacity else 0
            if frame is None:
                try:frame=inbox.get(timeout=wait)
                except queue.Empty:pass
            if frame is not None:
                q,frame=frame,None
                op=q['op']
                if op=='enroll':
                    if AUTH is not None or len(bytes.fromhex(q['auth']))!=32:raise ValueError('invalid enrollment')
                    AUTH=q['auth'];pending.reopen(announce=False);cursor=Cursor(pending)
                    emit('enrolled');pending.replay();continue
                if op=='eof':raise EOFError('worker transport lost')
                if op=='proof-ack':
                    pending.acknowledge(q)
                    continue
                if draining is not None:continue
                if op=='stop':
                    record('round')
                    runner=phase=None
                    draining=time.monotonic()+10
                    continue
                if op=='warm':
                    key=warm_worker(native,q,key,AUTH is not None)
                    emit('warm',key=key);continue
                if op=='freeze':
                    if phase and (phase['job'],phase['schedule'])==(q['job'],q['schedule']):
                        frozen=True
                        runner=None
                        record('frozen')
                        pulse=time.monotonic()+3
                    continue
                if op=='pause':
                    record('paused');runner=None;phase=None;continue
                if op=='ack':
                    if runner and (q['job'],q['schedule'])==(runner.assignment.job_id,runner.assignment.schedule):
                        lease=time.monotonic()+24
                        runner.acknowledge_progress(q['schedule'],q['count'],time.monotonic_ns())
                    continue
                if op!='job':raise ValueError('unknown worker command')
                if AUTH is None:raise ValueError('enroll before accepting jobs')
                record('round')
                v=dict(q['assignment'])
                if not valid_job_counters(v,q['generation']):raise ValueError('invalid job counters')
                v['prefix']=bytes.fromhex(v['prefix']);v['epoch_key']=bytes.fromhex(v['epoch_key'])
                if (len(v['prefix'])!=108 or len(v['epoch_key'])!=32 or
                    v['job_id']!=hashlib.sha256(hashlib.sha256(v['epoch_key']+v['prefix']+bytes(32)).digest()).hexdigest()):
                    raise ValueError('invalid job identity')
                a=Assignment(**v)
                received=time.monotonic_ns()
                generation=q['generation']
                lease=time.monotonic()+24
                frozen=False
                pulse=time.monotonic()+3
                offset=q.get('offset',0)
                device,total=q.get('device',0),q.get('devices',1)
                if not (type(total) is int and type(device) is int and type(offset) is int and
                        type(a.count) is int and 0<=device<total<=a.count<=100000 and 0<=offset<a.count):
                    raise ValueError('invalid device')
                runner=PacedSearch(a,received,device=device,devices=total,next_offset=offset)
                resume_pending=True
                phase=dict(job=a.job_id,schedule=a.schedule,segment=a.segment,start=str(a.start),next_offset=offset,
                           origin=offset,attempts=0,first_utc=None,first_done_utc=None,delivery_utc=time.time_ns(),native_ns=0,last_utc=None)
                continue
            # Keep receiving receipts and lease updates while the store is full.
            # Only one current assignment is retained. Reserve no work until
            # its proof could be saved, even if every counted nonce is a win.
            if runner is None or not pending.has_capacity:continue
            if resume_pending:
                runner.next_offset=cursor.resume(a.job_id+':'+str(a.segment),runner.next_offset,runner.device,runner.devices)
                phase['origin']=phase['next_offset']=runner.next_offset
                resume_pending=False
            if a.epoch_key.hex()!=key:
                key=set_native_epoch(native,a.epoch_key.hex())
            def search(a,start,count):
                cursor.reserve(start-a.start,count,runner.devices,a.count)
                header=a.prefix+start.to_bytes(32,'little')
                ans=native('search '+header.hex()+' '+format(int.from_bytes(a.prefix[104:108],'little'),'08x')+' '+str(count))
                n=ans['attempts']
                last=start+n-1
                if not 1<=n<=count or ans['last_header']!=(a.prefix+last.to_bytes(32,'little')).hex():
                    raise ValueError('incorrect native search receipt')
                first=phase['first_utc'] is None
                if first:
                    phase['first_utc']=ans['first_utc_ns']
                    phase['first_done_utc']=time.time_ns()
                phase['attempts']+=n;phase['native_ns']+=ans['end_ns']-ans['start_ns']
                phase['next_offset']=last+runner.devices-a.start;phase['last_utc']=time.time_ns()
                if ans['found']:
                    pending.add(generation,a,last,ans['witness'])
                    if first:record('first')
                    return True
                if first:record('first')
            delay,won=runner.step(time.monotonic_ns(),search,max_batch=8)
            if won or delay is None:
                record('waiting');runner=None
            elif delay:
                try:frame=inbox.get(timeout=min(.1,delay/1e9))
                except queue.Empty:pass
        p.stdin.close()
        if p.wait(timeout=5):raise RuntimeError('native search failed')


if __name__=='__main__':
    try:
        import stat
        if any(not stat.S_ISFIFO(os.fstat(i).st_mode) for i in (0,1)):raise SystemExit(2)
        main()
    except Exception:raise SystemExit(2)
