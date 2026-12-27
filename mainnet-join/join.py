#!/usr/bin/env -S python3 -IB
"""Join the Mainnet pool from the released Linux wallet and miner on one computer."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import pty
import re
import resource
import secrets
import select
import socket
import ssl
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import warnings

ORIGIN = 'join-mainnet.synthetics.money'
JOIN_ATTESTOR = '86a0f3a34bc032e1cffd55127e0799b494b718de1e8b78d71f95c9ae7b02f396'
WALLET_NAMES = ('BACKUP-RESTORE.md', 'README.txt', 'client.py', 'configure_client.py', 'credit_schema.py', 'licenses/combined-notices.tar.gz', 'licenses/librustsynth/LICENSE-APACHE', 'licenses/librustsynth/LICENSE-MIT', 'licenses/syallet/LICENSE-APACHE', 'licenses/syallet/LICENSE-MIT', 'licenses/sybra/LICENSE-APACHE', 'licenses/sybra/LICENSE-MIT', 'opening/H1.bin', 'opening/H2.bin', 'participant.py', 'profile.json', 'receiver-input', 'wallet_cli.py', 'zallet', 'zallet-synth-mainnet', 'zebrad-synth-mainnet')
MINER_INDEX = 'b493103d987a50cab1968ffba2e20755b2d5847adf36d7e88a08711724b58843'
GENESIS = '7a996eb8f90c4cd99ce103ef61cd1689f48cd149e11a82b4aeb18870f45a844b'
PROFILE = 'b2de66bda7ec9fb6aedd0de17d1f20f60040a07681945105b09337b71e62d5c4'
PHASES = {'setup': {'wallet_setup'}, 'registering': set(), 'challenge': {'packet'},
          'approving': set(), 'ready': {'invitation', 'connected_setup', 'fingerprint','attestation'}, 'held': set()}
ENV = {'PATH':'/usr/bin:/bin', 'HOME':str(Path.home()), 'LC_ALL':'C', 'TZ':'UTC'}
LIMIT = 96 * 1024


class Stop(Exception):
    pass


class Unavailable(Stop):
    pass


def need(condition, message='Enrollment held. Keep your existing wallet, keys and session.'):
    if not condition:
        raise Stop(message)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result)
            result[key] = value
        return result
    need(0 < len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=unique)


def durable(path, data):
    """Install one complete, private immutable original; repeated calls must agree."""
    if path.exists():
        need(private_read(path) == data)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)
    fd=os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def private_dir(path):
    s = path.lstat()
    need(stat.S_ISDIR(s.st_mode) and path.resolve()==path and s.st_uid==os.getuid() and not s.st_mode & 0o077)


def private_read(path):
    private_dir(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as source:
        s = os.fstat(source.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode & 0o077 and s.st_nlink==1)
        raw = source.read(LIMIT+1)
        need(len(raw)<=LIMIT)
        return raw


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    need(path.resolve()==path and path.is_file(), 'Prepare the verified v1.0.0 tools from the Mainnet quickstart.')
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def local_preflight(home):
    need(sys.platform=='linux' and platform.machine()=='x86_64' and os.getuid()==os.geteuid()!=0 and
         sys.version_info>=(3,11), 'Use an ordinary account on Ubuntu 24.04 x86-64 with Python 3.11 or later.')
    release = platform.freedesktop_os_release()
    need(release.get('ID')=='ubuntu' and release.get('VERSION_ID')=='24.04', 'Use the supported Ubuntu 24.04 x86-64 system.')
    need(all(os.access('/usr/bin/'+n, os.X_OK) for n in ('python3','ssh-keygen','age')),
         'Install python3, age and openssh-client before joining.')
    runtime=home/'mainnet/synth-wallet/run';miner=home/'mainnet/synth-miner/run'
    desc=descriptor()
    for directory,expected in ((runtime,desc['wallet_index_sha256']),(miner,MINER_INDEX)):
        index=directory/'FILES.json'
        need(file_hash(index)==expected,'The runtime inventory differs from the Mainnet release.')
        files=decode(index.read_bytes());actual=set()
        if directory==runtime:need(set(files)==set(WALLET_NAMES),'Unexpected Mainnet wallet inventory.')
        need(all(type(key) is str and digest_hex(value) for key,value in files.items()),'Invalid runtime inventory.')
        for path in directory.rglob('*'):
            need(not path.is_symlink(),'Unexpected linked runtime file.')
            if path.is_file():actual.add(str(path.relative_to(directory)))
        need(actual==set(files)|{'FILES.json'},'Unexpected files in the Mainnet runtime.')
        for n,digest in files.items():need(file_hash(directory/n)==digest,'Mainnet runtime file changed.')
    return runtime, miner


def descriptor():
    envelope=decode(Path(__file__).resolve().with_name('release.json').read_bytes());need(set(envelope)=={'descriptor','attestation'})
    v=envelope['descriptor'];proof=envelope['attestation']
    need(set(proof)=={'public','signature'} and sha(proof['public'].encode('ascii'))==JOIN_ATTESTOR and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}',proof['public']) and len(proof['signature'])<4096)
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp);signers=folder/'signers';sig=folder/'signature';signers.write_text('mainnet-release '+proof['public']+'\n',encoding='ascii');sig.write_text(proof['signature'],encoding='ascii')
        run_command(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers),'-I','mainnet-release','-n','synth-mainnet-bootstrap-descriptor','-s',str(sig)],canonical(v))
    hash_fields={'release','join_attestor_sha256','work_tls_identity_sha256','wallet_index_sha256','miner_index_sha256'}
    keys=hash_fields|{'schema','network','genesis','profile','join_origin','sources'}
    need(set(v)==keys and v['schema']=='synth-mainnet-participant-release/1' and
         v['join_attestor_sha256']==JOIN_ATTESTOR and all(digest_hex(v[k]) and v[k]!='0'*64 for k in hash_fields) and
         (v['network'],v['genesis'],v['profile'],v['join_origin'])==('SynthMainnet',GENESIS,PROFILE,'https://'+ORIGIN) and
         v['sources']=={'wallet':'synthetics-src/synth-wallet@mainnet-v1.0.0','miner':'synthetics-src/synth-miner@mainnet-v1.0.0'} and v['miner_index_sha256']==MINER_INDEX,'Verify the Mainnet release descriptor and tool downloads.')
    return v

def hidden_words():
    need(sys.stdin.isatty() and sys.stderr.isatty(), 'Run join in a private, unrecorded terminal.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try: text = getpass.getpass('Mainnet invitation words (hidden): ')
        except getpass.GetPassWarning: raise Stop('Hidden input unavailable. Use a private terminal.') from None
    words=text.split()
    need(len(words)==10 and all(re.fullmatch(r'[a-z]{4,8}',w) for w in words), 'Enter the ten lowercase invitation words.')
    return words


def connect_ipv4(address, timeout, source_address=None):
    host, port = address
    endpoints = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    last_error = OSError('No IPv4 route to the invitation service.')
    for _, _, _, _, endpoint in endpoints:
        try:
            # The numeric IPv4 endpoint selects the TCP route only. HTTPSConnection
            # retains the original hostname for SNI and certificate verification.
            return socket.create_connection(endpoint, timeout, source_address)
        except OSError as error:
            last_error = error
    raise last_error


def service(action, payload):
    need(action in ('claim','status','register','answer','credits','credit-confirm'))
    conn=http.client.HTTPSConnection(ORIGIN, timeout=25, context=ssl.create_default_context())
    conn._create_connection=connect_ipv4
    try:
        conn.request('POST','/v1/'+action,canonical(payload),headers={'Content-Type':'application/json','Accept':'application/json'})
        response=conn.getresponse()
        if response.status==403:
            raise Unavailable('This invitation or network connection is unavailable. Keep your original session.')
        if response.status==409:
            raise Stop('The service already has different enrollment data. Keep the original wallet and session.')
        if response.status in (429,503):
            raise Stop('The join service is busy or unavailable. Run join again later from this same connection.')
        need(response.status==200 and response.getheader('Content-Type','').split(';')[0].lower()=='application/json',
             'The join service could not verify this request. Run join again from the same connection.')
        row=decode(response.read(LIMIT+1))
        if action in ('credits','credit-confirm'):return row
        phase=row['phase'];need(phase in PHASES and set(row)=={'phase'}|PHASES[phase])
        return row
    finally:
        conn.close()


def run_command(args, data=None, timeout=90, failure='A local Mainnet command held. Keep its original files and run join again.'):
    try:
        proc=subprocess.run(args, input=data, stdin=subprocess.DEVNULL if data is None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, env=ENV, close_fds=True)
    except (OSError, subprocess.TimeoutExpired):
        raise Stop(failure) from None
    need(proc.returncode==0 and len(proc.stdout)<=LIMIT, failure)
    return proc.stdout


def destination(launcher):
    """Run the released TTY-only comparison on a private PTY. Nothing is forwarded."""
    master,slave=pty.openpty()
    try:
        proc=subprocess.Popen(['/usr/bin/python3','-IB',str(launcher),'destination'],stdin=slave,stdout=slave,stderr=slave,env=ENV,close_fds=True)
        os.close(slave);slave=None
        try:
            deadline=time.monotonic()+20;result=bytearray()
            while time.monotonic()<deadline:
                if not select.select([master],[],[],max(0,deadline-time.monotonic()))[0]:break
                try: block=os.read(master,512)
                except OSError as error:
                    if error.errno==errno.EIO:break
                    raise
                if not block:break
                result.extend(block);need(len(result)<1024)
            need(proc.wait(timeout=max(0.1,deadline-time.monotonic()))==0)
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
    finally:
        if slave is not None:os.close(slave)
        os.close(master)
    lines=result.decode('ascii').splitlines()
    need(len(lines)==2 and lines[0]=='SYNTH Mainnet receiving address')
    return lines[1]


def digest_hex(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[0-9a-f]{64}',value))


class Participant:
    def __init__(self, home, runtime, installer):
        self.home=home
        self.runtime=runtime
        self.installer=installer
        self.journal=home/'.local/share/mainnet-join'
        self.wallet=home/'mainnet-wallet'
        self.miner=home/'.local/share/synth-mainnet-miner'
        self.launcher=installer/'client.py'

    def record(self,name,value):
        durable(self.journal/name,canonical(value))

    def original(self,name):
        return decode(private_read(self.journal/name))

    def wallet_call(self, command, data=None, extra=()):
        cmd=['/usr/bin/python3','-IB',str(self.runtime/'participant.py'),'--home',str(self.wallet),command,*extra]
        return decode(run_command(cmd, canonical(data) if data is not None else None, 180,
                                  'The wallet '+command+' command did not complete. Keep the original wallet and run join again.'))

    def status(self):
        try: return self.wallet_call('status')
        except Stop: return {}

    def guide(self, command):
        raise Stop('In another private terminal run: python3 -IB "$HOME/mainnet/synth-wallet/run/participant.py" '
                   '--home "$HOME/mainnet-wallet" '+command+'\nKeep the service running, then run join again.')

    def wallet_ready(self, setup):
        need(setup=={'scope':{'network':'SynthMainnet','genesis':GENESIS,'profile':PROFILE,'release':descriptor()['release']},'bootstrap':None}, 'The wallet setup differs from the approved Mainnet release.')
        self.record('setup.json',setup)
        need(setup.get('bootstrap') is None and isinstance(setup.get('scope'),dict))
        if not self.wallet.exists():
            result=self.wallet_call('configure',setup)
            need(result.get('configured') is True)
        private_dir(self.wallet)
        need(decode(private_read(self.wallet/'scope.json'))==setup['scope'],
             'The existing wallet has different setup details. Keep its original files.')
        status=self.status()
        if 'height' not in status:self.guide('start-node')
        need(self.wallet_call('opening').get('opening_verified')==2)
        folder=self.wallet/'wallet';private_dir(folder)
        records=[folder/name for name in ('wallet.db','encryption-identity.txt','backup.age')]
        if not any(path.exists() for path in records):
            need(self.wallet_call('create-wallet').get('encrypted_seed_backup') is True)
        need(all(p.is_file() and p.resolve()==p for p in records),
             'Wallet creation was interrupted. Recover the original wallet before continuing.')
        db=records[0]
        need(db.stat().st_uid==os.getuid() and db.stat().st_nlink==1 and not db.stat().st_mode&0o077)
        with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as read:
            confirmations=read.execute('SELECT backup_confirmed FROM ext_zallet_keystore_mnemonics LIMIT 2').fetchall()
        need(len(confirmations)==1, 'Check the existing wallet and its recovery backup before continuing.')
        if confirmations!=[(1,)]:
            print('In your private terminal, save your recovery words in your own backup. Keep them out of chat and logs.')
            print('age --decrypt -i "$HOME/mainnet-wallet/wallet/encryption-identity.txt" "$HOME/mainnet-wallet/wallet/backup.age"')
            print('python3 -IB "$HOME/mainnet/synth-wallet/run/participant.py" --home "$HOME/mainnet-wallet" confirm-backup')
            raise Stop('Complete the wallet word check locally, then run join again.')
        if not status.get('wallet_available'):self.guide('start-wallet')
        if not (self.journal/'account.json').exists():
            account=self.wallet_call('account')
            need(account.get('account_zero') is True)
            self.record('account.json',True)
            raise Stop('Stop only the wallet service with Ctrl+C. Restart it with start-wallet in its terminal, then run join again.')
        status=self.status()
        need(status.get('synchronized') is True, 'Wait for the wallet to sync with the local opening blocks, then run join again.')
        address=self.wallet_call('address')['receiver']
        need(re.fullmatch(r'sy1[a-z0-9]{40,240}',address))
        backup=self.journal/'wallet-backup'
        if not backup.exists():
            need(self.wallet_call('backup',extra=('--archive',str(backup))).get('database_checked') is True)
        checked=self.wallet_call('check-backup',extra=('--archive',str(backup)))
        need(checked.get('database_checked') is True and checked.get('seed_fingerprint_matched') is True and
             digest_hex(checked.get('archive_sha256')))
        self.record('backup-check.json',{'archive_sha256':checked['archive_sha256']})
        self.record('receiver.json',address)
        return address

    def registration(self,address):
        self.record('miner-installed.json',{'sha256':file_hash(self.launcher)})
        run_command(['/usr/bin/python3','-IB',str(self.launcher),'setup','--stdin'],(address+'\n').encode('ascii'))
        request=decode(private_read(self.miner/'request.json'))
        need(request['receiver']==address)
        key=self.journal/'receipt-key';public=key.with_suffix('.pub')
        if not key.exists() and not public.exists():
            run_command(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','mainnet-receipt','-f',str(key)])
        need(key.resolve()==key and public.resolve()==public and key.stat().st_uid==os.getuid()
             and not key.stat().st_mode&0o077 and public.stat().st_size<512)
        fields=public.read_text('ascii').split()
        need(len(fields)>=2 and fields[0]=='ssh-ed25519')
        receipt=' '.join(fields[:2])
        derived=run_command(['/usr/bin/ssh-keygen','-y','-f',str(key)]).decode('ascii').split()
        need(derived[:2]==fields[:2] and receipt!=request['public'])
        registration={'request':request,'receipt_public':receipt}
        self.record('registration.json',registration)
        return registration

    def miner_ready(self):
        need(file_hash(self.launcher)==self.original('miner-installed.json')['sha256'],
             'The installed miner changed. Preserve its original files.')

    def challenge(self,packet):
        self.miner_ready()
        registration=self.original('registration.json')
        self.record('packet.json',packet)
        context=packet['context'];record=packet['registration']
        need(context['membership']==sha(canonical(record)) and record['release']==descriptor()['release'] and record['tls_identity_sha256']==descriptor()['work_tls_identity_sha256'] and record['schema']=='synth-pool-registration/2' and record['receipt_public']==registration['receipt_public'] and
             record['receiver']==self.original('receiver.json') and record['request_sha256']==sha(canonical(registration['request'])))
        work=self.miner/'join-work-proof.json'
        if not work.exists():
            run_command(['/usr/bin/python3','-IB',str(self.launcher),'attest',str(self.journal/'packet.json'),work.name,'--stdin'],(sha(canonical(packet))+'\n').encode('ascii'))
        proof=decode(private_read(work));need(proof['context']==context)
        if not (self.journal/'answer.json').exists():
            answer=self.wallet_call('challenge',{'packet':packet,'request':registration['request'],'work_proof':proof,
                                                'receipt_key':str(self.journal/'receipt-key')})
            need(answer['context']==context)
            self.record('answer.json',{'membership':context['membership'],'answer':answer})
        reply=self.original('answer.json');need(reply['membership']==context['membership'] and reply['answer']['context']==context)
        return reply

    def finish(self,row):
        accepted=self.original('answer.json')
        registration=self.original('registration.json')
        setup=self.original('setup.json')
        connected=row['connected_setup'];invitation=row['invitation'];fingerprint=row['fingerprint']
        need(invitation.get('registration_id')==accepted['membership'] and
             invitation.get('request')==sha(canonical(registration['request'])),
             'The approval refers to a different enrollment. Preserve the original session.')
        session=private_read(self.journal/'session')
        attestation=row['attestation'];need(set(attestation)=={'public','signature'})
        public=attestation['public'];signature=attestation['signature']
        need(isinstance(public,str) and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+',public) and
             sha(public.encode('ascii'))==descriptor()['join_attestor_sha256'], 'The approval signing identity is incorrect.')
        need(isinstance(signature,str) and len(signature)<4096)
        approved={'schema':'mainnet-join-ready/1','session_hash':sha(b'session\x00'+session),
                  'invitation':invitation,'connected_setup':connected,'fingerprint':fingerprint}
        with tempfile.TemporaryDirectory(dir=self.journal) as stage:
            signers=Path(stage)/'signers';proof=Path(stage)/'proof'
            signers.write_text('mainnet-join '+public+'\n',encoding='ascii')
            proof.write_text(signature,encoding='ascii')
            run_command(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers),'-I','mainnet-join',
                         '-n','synth-mainnet-join-ready','-s',str(proof)],canonical(approved))
        need(connected.get('scope')==setup['scope'] and connected.get('bootstrap') is not None and
             digest_hex(fingerprint) and sha(canonical(invitation))==fingerprint)
        self.miner_ready()
        first_peer_setup = not (self.journal/'connected.json').exists()
        self.record('connected.json',connected);self.record('invitation.json',invitation)
        complete = (self.journal/'completed.json').exists()
        if not complete:
            need(self.wallet_call('set-bootstrap',connected).get('bootstrap_configured') is True,
                 'The node peer configuration was not confirmed. Keep the existing setup and run join again.')
        restart = ('Your node peer is configured. In the terminal running start-node, stop only the node with Ctrl+C '
                   'and start it again:\n'
                   'python3 -IB "$HOME/mainnet/synth-wallet/run/participant.py" --home "$HOME/mainnet-wallet" start-node\n'
                   'Keep the wallet running. If you already restarted the node for this invite, leave it running. '
                   'Run join again in your original join terminal as the node syncs.')
        if first_peer_setup:
            raise Stop(restart)
        status = self.status()
        if type(status.get('height')) is not int or status['height'] <= 2:
            raise Stop(restart + '\nWaiting for the node to sync past the two opening blocks.')
        if not status.get('wallet_available'):
            self.guide('start-wallet')
        need(status.get('synchronized') is True,
             'The node is syncing. Keep the node and wallet running. When wallet status shows synchronized: true, run join again.')
        current=self.wallet_call('address')['receiver']
        need(current==self.original('receiver.json'),
             'The wallet address differs from the registered destination. Keep the miner stopped.')
        if not complete:
            activation=(str(self.journal/'invitation.json')+'\n'+fingerprint+'\n').encode('ascii')
            run_command(['/usr/bin/python3','-IB',str(self.launcher),'activate','--stdin'],activation,
                        failure='Miner invitation activation did not complete. Keep the original invitation and run join again.')
        need(current==destination(self.launcher),
             'The wallet and miner destinations differ. Keep the miner stopped.')
        self.record('completed.json',{'fingerprint':fingerprint})
        print('Destination matched. Keep the node and wallet running.')
        print('Start mining with python3 -IB "$HOME/mainnet/synth-miner/run/client.py" start. Use status in a second terminal to check work.')
        print('Keep your wallet-backup, its independently saved digest, and your keys safe. See the Mainnet wallet backup guide.')


def join(participant, post=service, prompt=hidden_words, pause=time.sleep):
    participant.journal.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_dir(participant.journal)
    session_file=participant.journal/'session'
    lock=os.open(participant.journal,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Stop('A join is already running.') from None
        fresh=not session_file.exists()
        if fresh:durable(session_file,secrets.token_hex(32).encode('ascii'))
        session=private_read(session_file).decode('ascii');need(digest_hex(session))
        payload={'session':session}
        if fresh:
            state=post('claim',{'words':prompt(),**payload})
        else:
            try:state=post('status',payload)
            except Unavailable:
                if (participant.journal/'claimed.json').exists():raise
                state=post('claim',{'words':prompt(),**payload})
        participant.record('claimed.json',True)
        waited=0
        while True:
            phase=state['phase']
            if phase=='setup':
                address=participant.wallet_ready(state['wallet_setup'])
                state=post('register',{**participant.registration(address),**payload})
            elif phase=='challenge':
                answer=participant.challenge(state['packet'])
                state=post('answer',{'answer':answer,**payload})
            elif phase=='ready':
                participant.finish(state);return
            elif phase in ('registering','approving'):
                if waited==0:print('Waiting for your enrollment. You can interrupt and resume with join.')
                need(waited<120,'Enrollment is still pending. Run join again later from this connection.')
                pause(3);waited+=3;state=post('status',payload)
            else:
                raise Stop('Enrollment is on hold. Keep the original session and contact the person who invited you.')
    finally:
        os.close(lock)


def credit(participant, post=service, pause=time.sleep):
    descriptor()
    session=private_read(participant.journal/'session').decode('ascii');need(digest_hex(session))
    registered=participant.original('packet.json')['registration'];member=sha(canonical(registered))
    need(registered['release']==descriptor()['release'] and registered['receiver']==participant.original('receiver.json') and participant.original('invitation.json')['registration_id']==member)
    pending=[]
    for path in participant.journal.glob('credit-*.json'):
        name=path.name
        if not re.fullmatch(r'credit-[0-9a-f]{64}\.json',name):continue
        ident=name[7:-5]
        if not (participant.journal/('receipt-accepted-'+ident+'.json')).exists():pending.append((ident,path))
    if pending:
        ident,path=sorted(pending)[0];prior=decode(private_read(path));row={'offer_id':ident,'statement':prior['statement'],'state':'queued'}
    else:
        row=post('credits',{'session':session})
        if row=={'state':'empty'}:
            print('No wallet receipt is pending. Check balance with your running Mainnet wallet.');return
        need(set(row)=={'state','offer_id','statement'} and row['state'] in ('offer','queued'))
    q=row['statement'];ident=sha(canonical(q))
    need(row['offer_id']==ident and q['membership']==member and q['release']==registered['release'] and q['receiver_sha256']==registered['receiver_sha256'])
    output=participant.journal/('credit-'+ident+'.json')
    with lock_credit(participant.journal):
        if output.exists():
            answer=decode(private_read(output));need(answer['statement']==q)
        else:
            answer=participant.wallet_call('receipt',{'statement':q,'registration':registered,'receipt_key':str(participant.journal/'receipt-key')})
            need(set(answer)=={'statement','signature'} and answer['statement']==q and isinstance(answer['signature'],str))
            durable(output,canonical(answer))
    for attempt in range(4):
        result=post('credit-confirm',{'session':session,'offer_id':ident,'answer':answer})
        need(set(result)=={'state','offer_id'} and result['offer_id']==ident and result['state'] in ('queued','accepted'))
        if result['state']=='accepted':
            durable(participant.journal/('receipt-accepted-'+ident+'.json'),canonical({'offer_id':ident,'accepted':True}))
            print('The payer accepted your wallet receipt. Your wallet holds the original payment.');return
        if attempt<3:pause(2)
    print('Your wallet receipt is queued. Run credit again to check the original confirmation.')

@contextmanager
def lock_credit(path):
    private_dir(path);fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    except BlockingIOError:raise Stop('A join or receipt check is already running.') from None
    finally:os.close(fd)

class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2,'Run join, check or credit. Enter invitation words only at the hidden prompt.\n')

def main():
    parser=Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('command',nargs='?',choices=('join','check','credit'),default='join')
    args=parser.parse_args()
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    home=Path.home();runtime,installer=local_preflight(home)
    if args.command=='check':
        print('Mainnet wallet and miner runtime verified.');return
    participant=Participant(home,runtime,installer)
    if args.command=='credit':credit(participant);return
    join(participant)


if __name__=='__main__':
    try:main()
    except Stop as exc:sys.exit(str(exc))
    except KeyboardInterrupt:sys.exit('Stopped. Run join again with the same wallet and connection.')
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,subprocess.SubprocessError,http.client.HTTPException):
        sys.exit('Join unavailable. Keep your original wallet and session, then run join again.')
