"""Unprivileged, outbound-only Mainnet worker CLI. No wallet access required."""
from pathlib import Path
import json as _json
from pathlib import Path as _Path
P=_json.loads(_Path(__file__).with_name('participant-network.json').read_bytes())
import base64
import ssl
import getpass
import sys,os,subprocess,hashlib,json,stat,time,fcntl,asyncio,ipaddress,re,resource,tempfile
H=Path(__file__).resolve().parent
sys.path.insert(0,str(H))
from session import parse,encode,hex32,Channel,unique,warm_key
from custody_receipt import attest as attest_custody, checked_ack
from policy32 import key_id
from timed_ranges import valid_job_counters
D=Path.home()/'.local/share'/P['miner_state']
GEN=P['genesis']
PROFILE=P['profile']
DELEGATED=P.get('join_protocol')==P['name']+'-standing-join/1'
class UserMessage(Exception):pass
def hidden_input(prompt):
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error',getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning:
        raise UserMessage('Hidden input unavailable. Use a different private terminal.') from None
def need(v,message):
    if not v:raise UserMessage(message)
def private_field(prompt,pipe):
    if pipe:
        need(stat.S_ISFIFO(os.fstat(0).st_mode) and os.readlink('/proc/self/fd/0').startswith('pipe:['),'Supply input through a protected pipe.')
        raw=sys.stdin.buffer.readline(4097)
        need(0<len(raw)<4097,'Missing or oversized input.')
        return raw.decode('ascii').strip()
    need(sys.stdin.isatty() and sys.stderr.isatty(),'Use a private terminal.')
    return hidden_input(prompt).strip()
def sha(data):return hashlib.sha256(data).hexdigest()
def save(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent) as f:
        os.fchmod(f.fileno(),0o600);f.write(data);f.flush();os.fsync(f.fileno())
        os.link(f.name,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
def read_file(path, limit):
    p=Path(path).expanduser().absolute()
    need(p.resolve()==p and p.is_file(),'Choose a valid local file.')
    with p.open('rb') as f:
        raw=f.read(limit+1)
    need(len(raw)<=limit,'Choose a valid local file.')
    return raw
def load(path, limit=8192):
    return json.loads(read_file(path,limit),object_pairs_hook=unique)
def canon(row):return json.dumps(row,sort_keys=True,separators=(',',':')).encode()
def directory():
    need(os.getuid()>0 and sys.platform=='linux' and os.uname().machine=='x86_64','Run on x86-64 Linux as an ordinary user.')
    D.mkdir(mode=0o700,parents=True,exist_ok=True)
    need(D.resolve()==D and D.stat().st_mode&0o077==0 and D.stat().st_uid==os.getuid(),'The worker folder must be private.')
def enroll(address):
    need(re.fullmatch(P['receiver_prefix']+'[a-z0-9]{40,240}',address),'Use your the selected network Ironwood receiving address.')
    q=subprocess.run(['./check-recipient'],input=address.encode('ascii'),cwd=H,stdout=-1,stderr=subprocess.DEVNULL,close_fds=True,timeout=10,env={'TZ':'UTC'})
    need(q.returncode==0 and json.loads(q.stdout)['address_sha256']==sha(address.encode()),'The receiving address is invalid for the selected network.')
    key=D/'worker'
    if not os.path.lexists(key):
        need(not any((D/n).exists() for n in ('request.json','worker.pub','registration-binding.json','invitation.json')), 'Restore the original work key before continuing.')
        subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-C',P['miner_schema']+'-worker','-N','','-f','worker'],cwd=D,env={'TZ':'UTC','PATH':'/usr/bin:/bin'},close_fds=True,check=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    need(key.is_file() and key.resolve()==key and key.stat().st_mode&0o077==0,'Private worker key required.')
    public=' '.join(subprocess.check_output(['/usr/bin/ssh-keygen','-y','-f','worker'],cwd=D,env={'TZ':'UTC','PATH':'/usr/bin:/bin'},close_fds=True,text=True,stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL).split()[:2])
    row=dict(schema=P['miner_schema']+'-worker-request/1',genesis=GEN,receiver=address,public=public,credential=key_id(public))
    path=D/'request.json'
    if not path.exists():save(path,canon(row))
    need(load(path)==row,'This worker is already bound to a different address. Stop and contact the operator.')
    return row

def enrollment():
    join=Path(__file__).resolve().parent.parent/'join'
    if str(join) not in sys.path:sys.path.insert(0,str(join))
    import enrollment_recovery
    if Path(enrollment_recovery.__file__)!=join/'enrollment_recovery.py':
        raise ValueError('Different installed enrollment reader.')
    return enrollment_recovery

def approved_access(q):
    return DELEGATED and enrollment().approved_access(Path.home()/'.local/share'/(P['name']+'-join'),q,int(time.time()))

def legacy_invitation(q,request):
    need(isinstance(q,dict) and q.get('schema')==P['miner_schema']+'-worker-invitation/2',
         'A current registered invitation is required.')
    fields={'schema','genesis','registration_id','worker','request','release','profile','rate',
            'server','port','certificate','not_before','expires'}
    need(set(q)==fields and q['genesis']==GEN and q['profile']==PROFILE and q['request']==sha(canon(request))
         and all(hex32(q[k]) for k in ('registration_id','release','profile'))
         and re.fullmatch('[a-z][a-z0-9-]{1,31}',q['worker'])
         and q['rate']==60 and type(q['rate']) is int and type(q['port']) is int and 0<q['port']<=65535
         and isinstance(q['server'],str) and str(ipaddress.ip_address(q['server']))==q['server']
         and type(q['certificate']) is str and 0<len(q['certificate'])<=16384
         and type(q['not_before']) is type(q['expires']) is int
         and 0<=q['not_before']<q['expires'] and q['not_before']<=time.time() and (time.time()<q['expires'] or approved_access(q)), 'Invalid or expired invitation.')
    record=load(D/'registration-binding.json')
    need(q['registration_id']==sha(canon(record)) and
         all(record[k]==q[k] for k in ('worker','genesis','release','profile','not_before','expires')) and
         record['request_sha256']==q['request'] and record['receiver']==request['receiver'],
         'Invitation differs from the locally attested membership.')
    der=base64.b64decode(q['certificate'],validate=True)
    need(base64.b64encode(der).decode('ascii')==q['certificate'],'Invalid certificate encoding.')
    return q
def validate(q,request):
    if not isinstance(q,dict) or q.get('schema')!=P['miner_schema']+'-worker-invitation/3':
        return legacy_invitation(q,request)
    fields={'schema','genesis','registration_id','worker','request','release','profile','rate',
            'server','port','tls_identity_sha256','not_before','lifecycle'}
    need(set(q)==fields and q['genesis']==GEN and q['profile']==PROFILE and q['request']==sha(canon(request))
         and all(hex32(q[k]) for k in ('registration_id','release','profile','tls_identity_sha256'))
         and type(q['worker']) is str and re.fullmatch('[a-z][a-z0-9-]{1,31}',q['worker'])
         and type(q['rate']) is int and q['rate']==60 and type(q['port']) is int and 0<q['port']<=65535
         and isinstance(q['server'],str) and str(ipaddress.ip_address(q['server']))==q['server']
         and type(q['not_before']) is int and 0<=q['not_before']<=time.time()
         and q['lifecycle']=='until-withdrawn','Invalid standing invitation.')
    record=load(D/'registration-binding.json')
    need(record.get('schema')=='synth-pool-registration/2' and q['registration_id']==sha(canon(record))
         and all(record[k]==q[k] for k in ('worker','genesis','release','profile','not_before','lifecycle','tls_identity_sha256'))
         and record['request_sha256']==q['request'] and record['receiver']==request['receiver'],
         'Invitation differs from the locally attested membership.')
    return q

def attest(packet_path, output_path, fingerprint):
    """Write just the work-key proof for the operator's pending registration."""
    raw=read_file(packet_path,8192)
    need(hex32(fingerprint) and sha(raw)==fingerprint,'The verified registration packet digest does not match.')
    packet=json.loads(raw,object_pairs_hook=unique)
    need(set(packet)=={'registration','context','box'},'Wrong registration packet.')
    record,context,box=packet['registration'],packet['context'],packet['box']
    fields={'schema','network','genesis','profile','release','person','worker','receiver','receiver_sha256',
            'route','public','client_key_id','receipt_public','receipt_key_id','request_sha256','not_before','expires'}
    is_standing=isinstance(record,dict) and record.get('schema')=='synth-pool-registration/2'
    if is_standing:
        fields=(fields-{'expires'})|{'lifecycle','tls_identity_sha256'}
    need(type(record) is dict and set(record)==fields and hex32(record['release'])
         and all(type(record[k]) is str and re.fullmatch('[a-z][a-z0-9-]{1,31}',record[k]) for k in ('person','worker'))
         and key_id(record['receipt_public'])==record['receipt_key_id']!=record['client_key_id']
         and type(record['not_before']) is int and
         ((record['lifecycle']=='until-withdrawn' and hex32(record['tls_identity_sha256'])) if is_standing
          else type(record['expires']) is int),'Wrong registration record.')
    need(type(box) is dict and set(box)=={'rho','cmx','epk','ciphertext'}
         and all(hex32(box[k]) for k in ('rho','cmx','epk'))
         and type(box['ciphertext']) is str and re.fullmatch('[0-9a-f]{1160}',box['ciphertext']),
         'Wrong receiver challenge.')
    req=load(D/'request.json')
    need(set(context)=={'schema','membership','nonce','expires'} and
         context['schema']=='synth-receiver-challenge/1' and
         context['membership']==sha(canon(record)) and hex32(context['nonce']) and
         (is_standing or record['schema']=='synth-pool-registration/1') and record['network']==P['network'] and
         record['genesis']==GEN and record['profile']==PROFILE and record['request_sha256']==sha(canon(req)) and
         record['client_key_id']==req['credential'] and record['public']==req['public'] and
         record['route']=='ironwood' and record['receiver']==req['receiver'] and
         record['receiver_sha256']==sha(req['receiver'].encode('ascii')) and
         type(context['expires']) is int and record['not_before']<=time.time()<context['expires'] and (DELEGATED or is_standing or context['expires']<=record['expires']),
         'Registration expired or different from the work request.')
    deadline=context['expires']
    if DELEGATED:
        deadline=enrollment().authorize_challenge(packet,int(time.time()))
    binding=D/'registration-binding.json'
    if os.path.lexists(binding):
        need(read_file(binding,8192)==canon(record),'A different membership is already bound.')
    output=Path(output_path)
    out=(D/output if len(output.parts)==1 else output).absolute()
    reserved={'worker','worker.pub','request.json','invitation.json',binding.name,'status.json','lock','activity'}
    need(out.parent==D and out.resolve()==out and out.name not in reserved and not out.name.startswith('progress-'),
         'Choose a proof file in the private worker folder.')
    existing=None
    if os.path.lexists(out):
        existing=load(out)
        need(type(existing) is dict and set(existing)=={'context','work_signature'} and existing['context']==context,
             'Choose a fresh proof file.')
    need((D/'worker').is_file() and enroll(req['receiver'])==req,'Original work key required.')
    need(time.time()<deadline,'Challenge expired. Resume with the original session.')
    signed=subprocess.run(['/usr/bin/ssh-keygen','-Y','sign','-f',str(D/'worker'),
                           '-n','synth-pool-work'],input=canon(context),stdout=-1,stderr=-3,check=True,timeout=5)
    proof=dict(context=context,work_signature=signed.stdout.decode('ascii'))
    if existing is None:
        save(out,canon(proof))
    else:
        need(canon(existing)==canon(proof),'Existing proof differs.')
    if not binding.exists():save(binding,canon(record))
    print('Registration work proof saved.')

def activate(path,checksum):
    src=Path(path).expanduser().absolute()
    q=load(src,24576)
    need(hex32(checksum) and sha(canon(q))==checksum and src.read_bytes()==canon(q),'The operator fingerprint does not match the invitation.')
    req=enroll(load(D/'request.json')['receiver'])
    validate(q,req)
    target=D/'invitation.json'
    if not target.exists():
        # Only the original activation may establish unstarted local progress.
        store=D/('progress-'+q['release'])
        store.mkdir(mode=0o700,exist_ok=True)
        need(store.resolve()==store and store.stat().st_uid==os.getuid() and not store.stat().st_mode&0o077,'Private progress required.')
        if not any(store.iterdir()):save(store/'unused',b'unused')
        fd=os.open(store,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        save(target,canon(q))
    need(load(target)==q,'Already connected to another invitation.')
EVENTS={'Connecting to pool','Work received','Waiting for fresh work','Frozen','Waiting for hash progress','Worker drain unresolved','Proof backlog','Hashing','Round finished',
        'Proof recorded by pool. Confirmation pending.','Disconnected. Retrying in five seconds.'}
def status_check(row):
    need(set(row)<={'state','at','job','hashes'} and row['state'] in EVENTS and type(row['at']) is int,
         'Unknown status. Reconnect the miner.')
    if 'job' in row:need(re.fullmatch('[0-9a-f]{12}',row['job']),'Invalid job.')
    if 'hashes' in row:need(type(row['hashes']) is int and 0<=row['hashes']<=100000,'Invalid work counter.')
def status(event,**x):
    row=dict(state=event,at=int(time.time()),**x)
    status_check(row)
    with tempfile.NamedTemporaryFile(dir=D,delete=False) as f:f.write(canon(row))
    os.replace(f.name,D/'status.json')
    print(event,' '.join(str(v) for v in x.values()),flush=True)
def verify_job(x,req,q):
    a=x['assignment']
    need(valid_job_counters(a,x.get('generation')),'Invalid job counters.')
    need(a['receiver']==req['receiver'] and a['route']=='ironwood','Payout destination mismatch. Mining paused.')
    need(a['rate']==q['rate'] and type(a['count']) is int and a['count']==100000 and
        type(a['start']) is int and 0<=a['start']<2**256-a['count'] and type(a['schedule']) is int and a['schedule']>0
        and type(a['vested_units']) is int and 0<=a['vested_units']<=100000*10**9,'Check the work allowance.')
    need(hex32(a['epoch_key']) and len(a['prefix'])==216,'Bad work header.')
    first=hashlib.sha256(bytes.fromhex(a['epoch_key']+a['prefix'])+bytes(32)).digest()
    need(sha(first)==a['job_id'],'Incorrect job digest.')
def check_progress(fd,managed):
    st=os.fstat(fd)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077,'Private progress required.')
    # Directory listings can be stale when the child replaces the cursor.
    # Look up the exact current entry relative to the verified descriptor.
    try:c=os.stat('cursor',dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:
        need(not managed,'Saved progress missing. Reconcile before restarting.')
        try:marker=os.stat('unused',dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:raise UserMessage('Saved progress missing. Reconcile before restarting.') from None
        need(stat.S_ISREG(marker.st_mode) and marker.st_nlink==1 and marker.st_uid==os.getuid() and marker.st_size==6,'Invalid first run.')
        return
    need(stat.S_ISREG(c.st_mode) and c.st_nlink==1 and c.st_uid==os.getuid() and not c.st_mode&0o077 and 0<c.st_size<=1024,'Invalid progress.')
async def verify_prior_receipts(invitation,auth):
    folder=D/('progress-'+invitation['release'])/'receipts'
    if not folder.exists():return
    with os.scandir(folder) as entries:
        for entry in entries:
            ident=entry.name
            if not hex32(ident) or (D/'checked-proofs'/(ident+'.sig')).exists():continue
            try:
                await asyncio.to_thread(attest_custody,D,invitation,ident,auth)
            except (OSError,ValueError,subprocess.SubprocessError):
                # An individual unverified original remains unavailable for offline readback.
                continue

async def work(stream,req,q,cache_fd,managed):
    check_progress(cache_fd,managed)
    proc=await asyncio.create_subprocess_exec(sys.executable,'-IBu','worker_room.py',cwd=H,close_fds=True,
        pass_fds=(cache_fd,),stdin=-1,stdout=-1,stderr=subprocess.DEVNULL,
        env=dict(PATH='/usr/bin:/bin',TZ='UTC',CACHE_DIRECTORY='/proc/self/fd/'+str(cache_fd)),limit=16384)
    schedule=None;last=None;frozen=False
    wire_auth=None
    backfill=None
    async def incoming():
        nonlocal schedule,last,frozen,wire_auth,backfill
        while raw:=await stream.reader.readline():
            need(len(raw)<=16384 and raw.endswith(b'\n'),'Invalid message from pool.')
            x=json.loads(raw,object_pairs_hook=unique)
            need(x['op'] in ('enroll','warm','ack','freeze','pause','job','proof-ack','stop'),'Unrecognized pool message.')
            if x['op']=='enroll':
                need(wire_auth is None and hex32(x.get('auth')), 'Invalid session enrollment.')
                wire_auth=x['auth']
                # Historical sealed originals are qualified once, using this member's current wire key.
                backfill=asyncio.create_task(verify_prior_receipts(q,wire_auth))
            elif x['op']=='job':
                verify_job(x,req,q)
                a=x['assignment'];schedule=(a['job_id'],a['schedule'],a['segment']);last=None;frozen=False
                status('Work received',job=x['assignment']['job_id'][:12])
            elif x['op']=='warm':
                warm_key(x)
            elif x['op'] in ('pause','freeze'):
                frozen=True;status('Frozen' if x['op']=='freeze' else 'Waiting for fresh work')
            proc.stdin.write(raw);await proc.stdin.drain()
    async def outgoing():
        nonlocal last,frozen
        while raw:=await proc.stdout.readline():
            v=parse(raw);k=v['kind']
            if k in ('first','pulse','round','waiting','frozen','paused'):
                key=(v['job'],v['schedule'],v['segment'])
                if key==schedule:
                    count=v['attempts']
                    advanced=type(count) is int and (count>0 if last is None else count>last)
                    last=count
                    if k in ('frozen','paused'):frozen=True
                    backlog=sum(1 for n in os.listdir(cache_fd) if n.endswith('.pending'))
                    event=('Frozen' if frozen else 'Round finished' if k in ('waiting','round') else 'Proof backlog' if backlog>=64 else 'Hashing' if advanced else 'Waiting for hash progress')
                    status(event,job=v['job'][:12],hashes=count)
            elif k=='proof-received':
                ident=v['proof_id'];need(hex32(ident),'Invalid proof receipt.')
                need(wire_auth is not None, 'Missing authenticated work enrollment.')
                await asyncio.to_thread(attest_custody,D,q,ident,wire_auth)
                receipt_dir=D/'proof-receipts';receipt_dir.mkdir(mode=0o700,exist_ok=True)
                path=receipt_dir/(ident+'.json');data=canon({'id':ident,'receipt':v['receipt']})
                if path.exists():need(read_file(path,8192)==data,'Conflicting proof receipt.')
                else:save(path,data)
                status('Proof recorded by pool. Confirmation pending.')
            stream.writer.write(raw);await stream.writer.drain()
    tasks=[asyncio.create_task(outgoing()),asyncio.create_task(incoming())]
    try:
        done,pending=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        for t in done:t.result()
        if tasks[0] in done:need(await proc.wait()==0,'Local hash worker stopped.')
    finally:
        for t in tasks:t.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
        if backfill is not None:
            backfill.cancel()
            await asyncio.gather(backfill,return_exceptions=True)
        if proc.returncode is None:
            # Disconnect never acknowledges custody. Keep the original process, stdout
            # reader and reservation lock until the last native step reaches durable state.
            proc.stdin.close()
            async def drain():
                while await proc.stdout.read(16384):pass
                return await proc.wait()
            task=asyncio.create_task(drain())
            done,_=await asyncio.wait([task],timeout=5)
            if not done:status('Worker drain unresolved')
            await asyncio.shield(task)
async def connect(req,q,*,existing_progress=None):
    managed=existing_progress is not None
    fd=existing_progress if managed else os.open(D/('progress-'+q['release']),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        # Both paths lock this exact directory. The child keeps the same open
        # file description so killing the parent cannot release a live writer.
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise UserMessage('Progress already in use.') from None
        check_progress(fd,managed)
        await registered_work(req,q,fd,managed)
    finally:
        if not managed:os.close(fd)
async def registered_work(req, q, cache_fd, managed):
    """Authenticate the pool and prove possession of this request's work key."""
    validate(q,req)
    standing=q['schema']==P['miner_schema']+'-worker-invitation/3'
    ongoing=standing or approved_access(q)
    if ongoing:
        from standing_tls import connect as verified_connection, public_key_digest
        key_pin=(q['tls_identity_sha256'] if standing else public_key_digest(base64.b64decode(q['certificate'],validate=True)))
    else:
        deadline=time.monotonic()+max(0,q['expires']-time.time())
        def pilot_remaining():
            return max(0,min(deadline-time.monotonic(),q['expires']-time.time()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cadata=base64.b64decode(q['certificate'],validate=True))
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        pin = sha(base64.b64decode(q['certificate'],validate=True))
    while (ongoing or pilot_remaining()>0) and time.time()>=q['not_before']:
        status('Connecting to pool')
        writer = None
        try:
            if ongoing:
                reader,writer=await verified_connection(q['server'],q['port'],key_pin)
                pin=(sha(writer.get_extra_info('ssl_object').getpeercert(binary_form=True))
                     if P['network']=='KallimaV2' else key_pin)
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(
                    q['server'], q['port'], ssl=context, server_hostname=q['server'], limit=16384), 12)
                need(sha(writer.get_extra_info('ssl_object').getpeercert(binary_form=True)) == pin,
                     'Pool identity changed.')
            stream = Channel(reader,writer)
            await stream.send(dict(kind='join', registration_id=q['registration_id']))
            challenge = await asyncio.wait_for(stream.receive(),10)
            if challenge is None:
                raise ConnectionError('incomplete handshake')
            need(challenge!=dict(kind='refused',registration_id=q['registration_id']),'Work access refused.')
            need(challenge.get('kind')=='challenge' and hex32(challenge.get('nonce')),'Invalid pool challenge.')
            binding = dict(kind='challenge',registration_id=q['registration_id'],request=q['request'],
                           release=q['release'],server=pin,nonce=challenge['nonce'])
            need(challenge==binding,'Work request changed.')
            proof=subprocess.run(['/usr/bin/ssh-keygen','-Y','sign','-f',str(D/'worker'),
                                  '-n','synth-miner-session'],input=canon(binding),stdout=-1,stderr=-3,timeout=5,check=True)
            await stream.send(dict(kind='authenticate', signature=base64.b64encode(proof.stdout).decode('ascii')))
            answer=await asyncio.wait_for(stream.receive(),10)
            if answer is None:
                raise ConnectionError('incomplete authentication')
            need(answer==dict(kind='accepted',registration_id=q['registration_id']),'Work access refused.')
            if ongoing:
                await work(stream,req,q,cache_fd,managed)
            else:
                await asyncio.wait_for(work(stream,req,q,cache_fd,managed), pilot_remaining())
        except ssl.SSLCertVerificationError:
            raise UserMessage('Pool identity check failed.') from None
        except ssl.SSLEOFError:
            pass
        except ssl.SSLError:
            raise UserMessage('Secure pool connection failed.') from None
        except (ConnectionError,OSError,asyncio.TimeoutError):
            pass
        finally:
            if writer is not None:
                writer.close()
                try: await asyncio.wait_for(writer.wait_closed(),2)
                except (ConnectionError,OSError,asyncio.TimeoutError): pass
        if ongoing or pilot_remaining()>0:
            status('Disconnected. Retrying in five seconds.')
            await asyncio.sleep(5 if ongoing else min(5,pilot_remaining()))
    raise UserMessage('Invitation expired.')

def main(args):
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if not args or args==['--help']:
        print('the selected network miner   setup | activate | destination | start | status')
        print('Use a private terminal. For unattended setup or activation use --stdin with protected input.')
        print('Use attest PACKET OUTPUT [--stdin]. Verify the packet digest with the operator separately.')
        print('Stop with Ctrl+C. Start again with the same command to resume.')
        return
    directory()
    need(not (D/'restore-pending').exists(),'Finish the original enrollment restore first.')
    if args==['receipts']:
        need(sys.stdout.isatty(),'Read proof receipts in a private terminal.')
        binding=load(D/'invitation.json',24576)
        folder=D/('progress-'+binding['release'])/'receipts'
        if folder.is_dir():
            for p in sorted(folder.iterdir()):
                need(hex32(p.name),'Unexpected archived proof filename.')
                try:ack=checked_ack(D,binding,p.name)
                except FileNotFoundError:
                    raise UserMessage('Receipt verification pending. Reconnect the original miner before reading this receipt.') from None
                print(json.dumps({'proof_id':p.name,'receipt':ack['receipt'],'custody':'recorded','generation':ack['generation']},separators=(',',':')))
        return
    if args==['status']:
        # An observer must never contest the start lock or delay another observer.
        with (D/'activity').open('a') as f:
            try:fcntl.flock(f,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:
                state=load(D/'status.json')
                status_check(state)
                if state['state']=='Hashing' and not 0<=int(time.time())-state['at']<=15:state['state']='No recent hash progress'
                print(' '.join(str(state[k]) for k in ('state','job','hashes') if k in state),'updated',int(time.time())-state['at'],'s ago')
            else:
                fcntl.flock(f,fcntl.LOCK_UN)
                print('Stopped')
            return
    with (D/'lock').open('a') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise UserMessage('A miner is already using this account.') from None
        if args in (['setup'],['setup','--stdin']):
            enroll(private_field('Public receiving address. ',len(args)==2))
            print('Worker request saved. Give only request.json to the approved operator.')
            return
        if args in (['activate'],['activate','--stdin']):
            pipe=len(args)==2
            invitation=private_field('Invitation file. ',pipe)
            fingerprint=private_field('Verified invitation digest. ',pipe)
            activate(invitation,fingerprint)
            print('Invitation verified. Use the verified launcher to start mining.')
            return
        if args[0]=='attest' and (len(args)==3 or (len(args)==4 and args[3]=='--stdin')):
            fingerprint=private_field('Independently verified registration packet SHA-256. ',len(args)==4)
            attest(args[1],args[2],fingerprint);return
        if args==['destination']:
            need(sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty(),'Use a private terminal.')
            req=enroll(load(D/'request.json')['receiver'])
            print(P['title']+' receiving address')
            print(req['receiver'])
            return
        need(args==['start'],'See miner --help.')
        need((D/'invitation.json').exists(),'Access is closed. Wait for the matching invitation.')
        req=enroll(load(D/'request.json')['receiver']);q=validate(load(D/'invitation.json',24576),req)
        print('Starting with the enrolled destination.',flush=True)
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        with (D/'activity').open('a') as state:
            status('Connecting to pool')
            fcntl.flock(state,fcntl.LOCK_EX)
            asyncio.run(connect(req,q))
if __name__=='__main__':
    try:main(sys.argv[1:])
    except KeyboardInterrupt:print('Stopped')
    except UserMessage as e:sys.exit(e.args[0])
    except Exception:sys.exit('Could not start. Check installation, invitation and file permissions.')
