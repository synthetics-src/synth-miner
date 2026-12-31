#!/usr/bin/env -S python3 -IB
"""Join the selected pool from the released Linux wallet and miner on one computer."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import getpass
import hashlib
import http.client
import json
import base64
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

P=json.loads(Path(__file__).with_name('participant-network.json').read_bytes())
ORIGIN=P['origin']
JOIN_ATTESTOR=P['attestor']
GENESIS=P['genesis']
PROFILE=P['profile']
sys.path.insert(0,str(Path(__file__).resolve().parent))
import enrollment_recovery
DELEGATED = P.get('join_protocol') == P['name']+'-standing-join/1'
if DELEGATED:
    import join_trust

PHASES = {'setup': {'wallet_setup'}, 'registering': set(), 'challenge': {'packet'},
          'approving': set(), 'ready': {'invitation', 'connected_setup', 'fingerprint','attestation'}, 'held': set()}
if DELEGATED:
    PHASES['challenge']={'packet','standing','original_packet'}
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
    need(path.resolve()==path and path.is_file(), 'Use the verified participant tools for this release.')
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def local_preflight(home):
    need(sys.platform=='linux' and platform.machine()=='x86_64' and os.getuid()==os.geteuid()!=0 and
         sys.version_info>=(3,11), 'Use an ordinary account on Ubuntu 24.04 x86-64 with Python 3.11 or later.')
    release = platform.freedesktop_os_release()
    need(release.get('ID')=='ubuntu' and release.get('VERSION_ID')=='24.04', 'Use the supported Ubuntu 24.04 x86-64 system.')
    need(all(os.access('/usr/bin/'+n,os.X_OK) for n in ('openssl','ssh-keygen','age','python3')), 'Install python3, openssl, age and openssh-client before joining.')
    root=Path(__file__).resolve().parent.parent
    # The trusted release runner verifies this entire installation on every invocation.
    need(digest_hex(root.name),'Start join through the verified release runner.')
    return root/'wallet',root/'miner'


def descriptor():
    control=os.environ.get('SYNTH_VERIFIED_BOOTSTRAP')
    if control is None:
        need(bool(P['legacy_setup']), 'Supply the authorized network bootstrap descriptor.')
        envelope={'legacy_setup_sha256':P['legacy_setup']}
    else:
        envelope=decode(control.encode('ascii'))
    if P['legacy_setup'] and envelope=={'legacy_setup_sha256':P['legacy_setup']}:
        return {'join_attestor_sha256':JOIN_ATTESTOR,'legacy_setup_sha256':P['legacy_setup']}
    need(set(envelope)=={'descriptor','attestation'})
    v=envelope['descriptor'];proof=envelope['attestation']
    need(set(proof)=={'public','signature'} and sha(proof['public'].encode('ascii'))==JOIN_ATTESTOR
         and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}',proof['public']) and len(proof['signature'])<4096)
    role=P['name']+'-release'
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp);signers=folder/'signers';sig=folder/'signature'
        signers.write_text(role+' '+proof['public']+'\n',encoding='ascii');sig.write_text(proof['signature'],encoding='ascii')
        run_command(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers),'-I',role,'-n','synth-'+P['name']+'-bootstrap-descriptor','-s',str(sig)],canonical(v))
    hashes={'release','join_attestor_sha256','work_tls_identity_sha256','wallet_index_sha256','miner_index_sha256'}
    need(set(v)==hashes|{'schema','network','genesis','profile','join_origin','sources'}
         and v['schema']=='synth-'+P['name']+'-participant-release/1' and v['join_attestor_sha256']==JOIN_ATTESTOR
         and all(digest_hex(v[k]) and v[k]!='0'*64 for k in hashes)
         and (v['network'],v['genesis'],v['profile'],v['join_origin'])==(P['network'],GENESIS,PROFILE,'https://'+ORIGIN))
    if P.get('enrollment_release'):
        need(v['release']==P['enrollment_release'],'The signed bootstrap selects a different enrollment origin.')
    return v

def hidden_words():
    need(sys.stdin.isatty() and sys.stderr.isatty(), 'Run join in a private, unrecorded terminal.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try: text = getpass.getpass('Invitation words (hidden): ')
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
    need(action in ('claim','status','register','answer','credits','credit-confirm','history','proof-status','rebind-challenge','rebind-apply'))
    conn=http.client.HTTPSConnection(ORIGIN, timeout=25, context=ssl.create_default_context())
    conn._create_connection=connect_ipv4
    try:
        conn.request('POST','/v1/'+action,canonical(payload),headers={'Content-Type':'application/json','Accept':'application/json'})
        response=conn.getresponse()
        if DELEGATED and response.status==426:
            raise Stop('Install the updated join helper, then resume with the original wallet and session.')
        if response.status==403:
            raise Unavailable('This invitation or network connection is unavailable. Keep your original session.')
        if response.status==409:
            raise Stop('The service already has different enrollment data. Keep the original wallet and session.')
        if response.status==429:
            raise Stop('Join service rate limit. Wait 15 seconds before resuming the same request.')
        if response.status==503:
            raise Stop('The join service is busy or unavailable. Run join again later from this same connection.')
        need(response.status==200 and response.getheader('Content-Type','').split(';')[0].lower()=='application/json',
             'The join service could not verify this request. Run join again from the same connection.')
        row=decode(response.read(LIMIT+1))
        if action in ('credits','credit-confirm','history','proof-status','rebind-challenge','rebind-apply'):return row
        phase=row['phase'];need(phase in PHASES and set(row)=={'phase'}|PHASES[phase])
        return row
    finally:
        conn.close()


def run_command(args, data=None, timeout=90, failure='A local participant command held. Keep its original files and run join again.'):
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
    need(len(lines)==2 and lines[0]==P['title']+' receiving address')
    return lines[1]


def digest_hex(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[0-9a-f]{64}',value))


class Participant:
    def __init__(self, home, runtime, installer):
        self.home=home
        self.runtime=runtime
        self.installer=installer
        self.journal=home/'.local/share'/(P['name']+'-join')
        self.wallet=home/(P['name']+'-wallet')
        self.miner=home/'.local/share'/P['miner_state']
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
        raise Stop('In another terminal run: run_synth wallet --home "$WALLET_HOME" '+command+'. Keep it running, then resume join.')

    def wallet_ready(self, setup):
        desc=descriptor()
        if 'legacy_setup_sha256' in desc:need(sha(canonical(setup))==desc['legacy_setup_sha256'])
        else:need(setup=={'scope':{'network':P['network'],'genesis':GENESIS,'profile':PROFILE,'release':desc['release']},'bootstrap':None})
        self.record('setup.json',setup)
        need(setup.get('bootstrap') is None and isinstance(setup.get('scope'),dict))
        if not (self.wallet/'scope.json').exists():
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
        if not all(path.exists() for path in records):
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
            print('Use age --decrypt with the original wallet encryption identity and wallet/backup.age in your private terminal.')
            print('Run wallet confirm-backup with the same wallet home.')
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
        need(re.fullmatch(P['receiver_prefix']+'[a-z0-9]{40,240}',address))
        backup=self.journal/'wallet-backup'
        need(self.wallet_call('backup',extra=('--archive',str(backup))).get('database_checked') is True)
        checked=self.wallet_call('check-backup',extra=('--archive',str(backup)))
        need(checked.get('database_checked') is True and checked.get('seed_fingerprint_matched') is True and
             digest_hex(checked.get('archive_sha256')))
        check={'archive_sha256':checked['archive_sha256']}
        if (self.journal/'backup-check.json').exists() and self.original('backup-check.json')!=check:
            self.record('backup-check-'+checked['archive_sha256']+'.json',check)
        else:self.record('backup-check.json',check)
        self.record('receiver.json',address)
        return address

    def registration(self,address):
        self.record('runtime-'+self.runtime.parent.name+'.json',{'sha256':file_hash(self.launcher)})
        run_command(['/usr/bin/python3','-IB',str(self.launcher),'setup','--stdin'],(address+'\n').encode('ascii'))
        request=decode(private_read(self.miner/'request.json'))
        need(request['receiver']==address)
        key=self.journal/'receipt-key';public=key.with_suffix('.pub')
        if not key.exists() and (self.journal/'registration.json').exists():raise Stop('Restore the original receipt key.')
        if key.exists() and not public.exists():
            self.record_public_key(key,public)
        if not key.exists() and not public.exists():
            run_command(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','pool-receipt','-f',str(key)])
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

    def record_public_key(self,key,public):
        derived=run_command(['/usr/bin/ssh-keygen','-y','-f',str(key)]).decode('ascii').split()
        need(len(derived)>=2 and derived[0]=='ssh-ed25519')
        durable(public,(' '.join(derived[:2])+'\n').encode('ascii'))

    def miner_ready(self):
        registration=self.original('registration.json')
        request=decode(private_read(self.miner/'request.json'))
        public=run_command(['/usr/bin/ssh-keygen','-y','-f',str(self.miner/'worker')]).decode('ascii').split()[:2]
        need(registration['request']==request and request['receiver']==self.original('receiver.json') and
             request['public']==' '.join(public),'Restore the original work identity and wallet.')
        self.record('runtime-'+self.runtime.parent.name+'.json',{'sha256':file_hash(self.launcher)})

    def challenge(self,packet,standing=None,original_packet=None):
        self.miner_ready()
        registration=self.original('registration.json')
        context=packet['context'];record=packet['registration']
        desc=descriptor();setup=self.original('setup.json')
        need(context['membership']==sha(canonical(record)) and record['release']==setup['scope']['release']
             and record['network']==P['network'] and record['receipt_public']==registration['receipt_public']
             and record['receiver']==self.original('receiver.json') and record['request_sha256']==sha(canonical(registration['request'])))
        need(record['schema']==P['registration_schema'])
        if record['schema']=='synth-pool-registration/2':
            need(record['tls_identity_sha256']==desc['work_tls_identity_sha256'])
        packet_file='packet.json';work_name='join-work-proof.json';answer_name='answer.json'
        if DELEGATED:
            packet_id=enrollment_recovery.bound_challenge(self.journal,packet,original_packet,standing,int(time.time()))
            self.record('packet.json',original_packet)
            packet_file='packet-'+packet_id+'.json'
            self.record('standing-'+packet_id+'.json',standing)
            work_name='join-work-proof-'+packet_id+'.json'
            answer_name='answer-'+packet_id+'.json'
        self.record(packet_file,packet)
        work=self.miner/work_name
        if not work.exists() or (DELEGATED and not (self.miner/'registration-binding.json').exists()):
            run_command(['/usr/bin/python3','-IB',str(self.launcher),'attest',str(self.journal/packet_file),work.name,'--stdin'],(sha(canonical(packet))+'\n').encode('ascii'))
        proof=decode(private_read(work));need(proof['context']==context)
        if not (self.journal/answer_name).exists():
            answer=self.wallet_call('challenge',{'packet':packet,'request':registration['request'],'work_proof':proof,
                                                'receipt_key':str(self.journal/'receipt-key')})
            need(answer['context']==context)
            self.record(answer_name,{'membership':context['membership'],'answer':answer})
        reply=self.original(answer_name);need(reply['membership']==context['membership'] and reply['answer']['context']==context)
        if DELEGATED:
            need(time.time()<min(context['expires'],standing['delegation']['scope']['expires']),
                 'Challenge expired. Run join again with the same session.')
        return reply

    def finish(self,row):
        if DELEGATED and not (self.journal/'answer.json').exists():
            member=sha(canonical(self.original('packet.json')['registration']))
            for path in sorted(self.journal.glob('answer-*.json')):
                identity=path.name[7:-5]
                need(digest_hex(identity))
                packet=self.original('packet-'+identity+'.json')
                answer=self.original(path.name)
                if (sha(canonical(packet))==identity and packet['context']['membership']==answer['membership']==member
                        and answer['answer']['context']==packet['context']):
                    accepted=answer
                    break
            else:raise Stop('Restore the enrollment answer for this membership.')
        else:
            accepted=self.original('answer.json')
        registration=self.original('registration.json')
        setup=self.original('setup.json')
        connected=row['connected_setup'];invitation=row['invitation'];fingerprint=row['fingerprint']
        need(invitation.get('registration_id')==accepted['membership'] and
             invitation.get('request')==sha(canonical(registration['request'])),
             'The approval refers to a different enrollment. Preserve the original session.')
        session=private_read(self.journal/'session') # original approval attestation, independent of later source rebind
        attestation=row['attestation']
        retained_record=None
        if DELEGATED and 'delegation' in attestation:
            ready=dict(invitation=invitation,fingerprint=fingerprint,connected_setup=connected)
            session_hash=sha(b'session\x00'+session)
            retained_record={'sha256':sha(canonical([session_hash,ready,attestation]))}
            cached=self.journal/'verified-delegated-join.json'
            retained=cached.exists() and self.original(cached.name)==retained_record
            try:
                join_trust.verify_ready(ready,session_hash,attestation,descriptor()['join_attestor_sha256'],
                                        setup['scope']['release'],int(time.time()),retained=retained)
            except (ValueError,TypeError,KeyError,subprocess.SubprocessError):
                raise Stop('The delegated enrollment approval could not be verified. Keep your original session.') from None
        else:
            attestation=row['attestation'];need(set(attestation)=={'public','signature'})
            public=attestation['public'];signature=attestation['signature']
            need(isinstance(public,str) and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+',public) and
                 sha(public.encode('ascii'))==descriptor()['join_attestor_sha256'], 'The approval signing identity is incorrect.')
            need(isinstance(signature,str) and len(signature)<4096)
            approved={'schema':P['name']+'-join-ready/1','session_hash':sha(b'session\x00'+session),
                      'invitation':invitation,'connected_setup':connected,'fingerprint':fingerprint}
            with tempfile.TemporaryDirectory(dir=self.journal) as stage:
                signers=Path(stage)/'signers';proof=Path(stage)/'proof'
                signers.write_text(P['name']+'-join '+public+'\n',encoding='ascii')
                proof.write_text(signature,encoding='ascii')
                run_command(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers),'-I',P['name']+'-join',
                             '-n','synth-'+P['name']+'-join-ready','-s',str(proof)],canonical(approved))
        need(connected.get('scope')==setup['scope'] and connected.get('bootstrap') is not None and
             digest_hex(fingerprint) and sha(canonical(invitation))==fingerprint)
        selected=descriptor()
        if 'work_tls_identity_sha256' in selected:
            if P['registration_schema']=='synth-pool-registration/1':
                der=base64.b64decode(invitation['certificate'],validate=True)
                need(0<len(der)<=8192)
                pem=run_command(['/usr/bin/openssl','x509','-inform','DER','-pubkey','-noout'],der)
                key_der=run_command(['/usr/bin/openssl','pkey','-pubin','-outform','DER'],pem)
                observed=sha(key_der)
            else:
                observed=invitation['tls_identity_sha256']
            need(observed==selected['work_tls_identity_sha256'],'The work endpoint differs from the signed bootstrap.')
        # Bind an upgrade to the original wallet and work request before using the new verified launcher.
        need(decode(private_read(self.miner/'request.json'))==registration['request'])
        self.record('runtime-'+self.runtime.parent.name+'.json',{'sha256':file_hash(self.launcher)})
        self.miner_ready()
        if retained_record is not None:self.record('verified-delegated-join.json',retained_record)
        first_peer_setup = not (self.journal/'connected.json').exists()
        self.record('connected.json',connected);self.record('invitation.json',invitation)
        if DELEGATED:
            active=self.miner/'invitation.json'
            need(not os.path.lexists(active) or decode(private_read(active))==invitation)
            self.record('standing-ready.json',{k:row[k] for k in ('invitation','connected_setup','fingerprint','attestation')})
        complete = (self.journal/'completed.json').exists()
        need(self.wallet_call('set-bootstrap',connected).get('bootstrap_configured') is True,
             'The node peer configuration was not confirmed. Resume with the existing setup.')
        restart='Restart only the node through the verified wallet launcher (start-node). Keep the wallet running, then resume join.'
        if first_peer_setup:
            raise Stop(restart)
        status = self.status()
        if type(status.get('height')) is not int or status['height'] <= 2:
            raise Stop(restart + '\nWaiting for the node to sync past the two opening blocks.')
        if not status.get('wallet_available'):
            self.guide('start-wallet')
        need(status.get('approved_peer_connected') is True,'Waiting for the authorized wallet-sync peer.')
        need(status.get('synchronized') is True,
             'The node is syncing. Keep the node and wallet running. When wallet status shows synchronized: true, run join again.')
        current=self.wallet_call('address')['receiver']
        need(current==self.original('receiver.json'),
             'The wallet address differs from the registered destination. Keep the miner stopped.')
        activation=(str(self.journal/'invitation.json')+'\n'+fingerprint+'\n').encode('ascii')
        run_command(['/usr/bin/python3','-IB',str(self.launcher),'activate','--stdin'],activation,
                        failure='Miner invitation activation did not complete. Keep the original invitation and run join again.')
        need(current==destination(self.launcher),
             'The wallet and miner destinations differ. Keep the miner stopped.')
        self.record('completed.json',{'fingerprint':fingerprint})
        print('Destination matched. Keep the node and wallet running.')
        print('Start mining through the verified miner launcher. Run miner status in a second terminal.')
        print('Keep your wallet-backup, its independently saved digest, and your keys safe. See the wallet backup guide.')


def join(participant, post=service, prompt=hidden_words, pause=time.sleep):
    need(not (participant.journal/'restore-pending').exists() and not (participant.miner/'restore-pending').exists(),'Finish the original enrollment restore first.')
    participant.journal.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_dir(participant.journal)
    session_file=participant.journal/'session'
    lock=os.open(participant.journal,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Stop('A join is already running.') from None
        fresh=not session_file.exists()
        if fresh and DELEGATED:
            previous=('claimed.json','setup.json','registration.json','packet.json','answer.json','standing-ready.json',
                      'active-session','invitation.json','completed.json')
            need(not any(os.path.lexists(participant.journal/name) for name in previous)
                 and not any(os.path.lexists(participant.miner/name) for name in ('registration-binding.json','invitation.json')),
                 'Restore the original enrollment session from your private enrollment backup.')
        if fresh:durable(session_file,secrets.token_hex(32).encode('ascii'))
        session=current_session(participant).decode('ascii');need(digest_hex(session))
        payload={'session':session}
        status_request=dict(payload,join_protocol=join_trust.CLAIM) if DELEGATED else payload
        if fresh:
            state=post('claim',{'words':prompt(),**status_request})
        else:
            try:state=post('status',status_request)
            except Unavailable:
                if (participant.journal/'claimed.json').exists():raise
                state=post('claim',{'words':prompt(),**status_request})
        participant.record('claimed.json',True)
        waited=0
        while True:
            phase=state['phase']
            if phase=='setup':
                address=participant.wallet_ready(state['wallet_setup'])
                state=post('register',{**participant.registration(address),**payload})
            elif phase=='challenge':
                if DELEGATED:
                    answer=participant.challenge(state['packet'],state['standing'],state['original_packet'])
                else:
                    answer=participant.challenge(state['packet'])
                state=post('answer',{'answer':answer,**payload})
            elif phase=='ready':
                participant.finish(state);return
            elif phase in ('registering','approving'):
                if waited==0:print('Waiting for your enrollment. You can interrupt and resume with join.')
                need(waited<120,'Enrollment is still pending. Run join again later from this connection.')
                pause(3);waited+=3;state=post('status',status_request)
            else:
                raise Stop('Enrollment is on hold. Keep the original session and contact the person who invited you.')
    finally:
        os.close(lock)


def credit(participant, post=service, pause=time.sleep):
    need(P['credit_protocol'] or 'release' in descriptor(),'Use private history. This enrollment service does not request a personal wallet receipt.')
    desc=descriptor()
    session=current_session(participant).decode('ascii');need(digest_hex(session))
    registered=participant.original('packet.json')['registration'];member=sha(canonical(registered))
    need(registered['release']==participant.original('setup.json')['scope']['release'] and registered['receiver']==participant.original('receiver.json') and participant.original('invitation.json')['registration_id']==member)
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
            print('No wallet receipt is pending. Check balance with your running wallet.');return
        need(set(row)=={'state','offer_id','statement_age'} and row['state'] in ('offer','queued'))
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        from credit_envelope import open_offer
        row['statement']=open_offer(row['offer_id'],row.pop('statement_age'),participant.journal/'receipt-key')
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
    # Keep the payment statement in the wallet journal. The broker verifies
    # delivery authority, the bank verifies the original receipt independently.
    signature=answer['signature']
    delivery=canonical(dict(membership=member,offer_id=ident,signature=signature))
    envelope=run_command(['/usr/bin/ssh-keygen','-Y','sign','-f',str(participant.journal/'receipt-key'),
                          '-n','synth-pool-receipt-delivery'],delivery).decode('ascii')
    for attempt in range(4):
        result=post('credit-confirm',dict(session=session,offer_id=ident,
                                         answer=dict(signature=signature,authorization=envelope)))
        need(set(result)=={'state','offer_id'} and result['offer_id']==ident and result['state'] in ('queued','accepted'))
        if result['state']=='accepted':
            durable(participant.journal/('receipt-accepted-'+ident+'.json'),canonical({'offer_id':ident,'accepted':True}))
            print('The payer accepted your wallet receipt. Check history and your synced wallet for current credit.');return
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

def proof_status(participant,ident,post=service):
    need(digest_hex(ident),'Choose a proof ID from miner receipts in your private terminal.')
    q=participant.original('invitation.json')
    # Both commands use the same verifier in the checked miner kit. The join
    # process receives only the public work key and the original scoped ACK.
    public_record=participant.original('packet.json')['registration']
    need(sha(canonical(public_record))==q['registration_id'] and public_record['release']==q['release'])
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'miner'))
    from custody_receipt import checked_ack
    need(q==decode(private_read(participant.miner/'invitation.json')))
    try:ack=checked_ack(participant.miner,q,ident)
    except FileNotFoundError:
        raise Stop('Receipt verification pending. Reconnect the original miner and resume.') from None
    reply=post('proof-status',{'session':current_session(participant).decode('ascii'),'ack':ack})
    need(reply['proof_id']==ident)
    if reply.get('state') in ('requested','busy','refused'):
        need(set(reply)=={'state','proof_id'})
        print({'requested':'Proof status requested. Check this original receipt again later.','busy':'Another original status request is pending. Resume later.','refused':'The service could not match this original receipt.'}[reply['state']]);return
    need(set(reply)=={'state','proof_id','custody','decision','submission','award_id'} and reply['state']=='observed'
         and reply['custody']=='recorded' and all(isinstance(reply[k],str) and re.fullmatch(r'[a-z][a-z0-9_-]{0,40}',reply[k]) for k in ('decision','submission'))
         and (reply['award_id'] is None or digest_hex(reply['award_id'])))
    print(json.dumps({k:reply[k] for k in ('custody','decision','submission','award_id')},separators=(',',':')))


def current_session(participant):
    active=participant.journal/'active-session'
    return private_read(active if active.exists() else participant.journal/'session')

def history(participant,details,post=service):
    record=participant.original('packet.json')['registration'];member=sha(canonical(record))
    session=current_session(participant).decode('ascii')
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from credit_envelope import open_offer
    after=None;seen=set();rows=[];counts={}
    while True:
        page=post('history',{'session':session,'after':after})
        need(set(page)=={'rows','after','complete'} and type(page['complete']) is bool and
             isinstance(page['rows'],list) and len(page['rows'])<=32)
        previous=after or ''
        for item in page['rows']:
            need(set(item)=={'ref','tag','envelope'} and digest_hex(item['ref']) and digest_hex(item['tag'])
                 and item['ref']>previous,'Payment history is out of order. Retry with the original enrollment.')
            body=open_offer(item['tag'],item['envelope'],participant.journal/'receipt-key')
            need(set(body)=={'salt','row'} and digest_hex(body['salt']))
            row=body['row']
            previous=sha(canonical(['history-award',member,row['award_id']]))
            need(previous==item['ref'] and row['membership']==member and row['receiver_sha256']==record['receiver_sha256']
                 and digest_hex(row['award_id']) and row['award_id'] not in seen)
            seen.add(row['award_id'])
            state=row['state']
            base={'membership','receiver_sha256','award_id','earned_height','state'}
            funded=base|{'gross_zat'}
            paid=funded|{'fee_zat','net_zat','txid','inclusion_height','inclusion_block','wallet_confirmation'}
            need(type(row['earned_height']) is int and row['earned_height']>0)
            projection={k:row[k] for k in ('award_id','earned_height','state')}
            if state=='held-predecessor-attribution':
                need(set(row)==base)
            else:
                need(state in ('reserved','mature-unreserved','paid') and set(row)==(paid if state=='paid' else funded))
                need(type(row['gross_zat']) is int and row['gross_zat']>0)
                projection['gross_zat']=row['gross_zat']
            if state=='paid':
                need(type(row['fee_zat']) is int and type(row['net_zat']) is int and row['fee_zat']>=0 and row['net_zat']>=0 and
                     row['net_zat']+row['fee_zat']==row['gross_zat'] and digest_hex(row['txid']) and digest_hex(row['inclusion_block'])
                     and type(row['inclusion_height']) is int and row['inclusion_height']>=0
                     and row['wallet_confirmation'] in ('unconfirmed','signed-participant-receipt','incoming-reader-receipt'))
                projection.update({k:row[k] for k in ('fee_zat','net_zat','txid','inclusion_height','inclusion_block','wallet_confirmation')})
                try:
                    comparison=participant.wallet_call('compare-height',{'height':row['inclusion_height'],'hash':row['inclusion_block']})
                    projection['local_inclusion']=('agrees' if comparison['agrees'] else 'differs' if comparison['available'] else 'unavailable')
                except Stop:projection['local_inclusion']='unavailable'
                if projection['local_inclusion']!='agrees':state='awaiting-local-inclusion-check'
            counts[state]=counts.get(state,0)+1
            if details:rows.append(projection)
        if page['complete']:
            need(page['after'] is None);break
        need(page['rows'] and page['after']==previous and after!=page['after']);after=page['after']
    if details:need(sys.stdout.isatty(),'Detailed earnings are for your private terminal.')
    print(json.dumps(rows if details else {'recorded_awards':len(seen),'states':counts},separators=(',',':')))

def replace_private(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as file:
        tmp=Path(file.name)
        try:
            file.write(data);file.flush();os.fsync(file.fileno())
            os.replace(tmp,path)
        finally:tmp.unlink(missing_ok=True)
    enrollment_recovery.fsync_dir(path.parent)

def rebind(participant,source,post=service):
    # The observed ingress must match the destination independently selected by the participant.
    import ipaddress
    need(str(ipaddress.IPv4Address(source))==source)
    record=participant.original('packet.json')['registration'];member=sha(canonical(record))
    need(record['receiver']==participant.original('receiver.json'))
    journal=participant.journal;pending=journal/'rebind-pending.json'
    if pending.exists():
        req=decode(private_read(pending))
    else:
        session=secrets.token_hex(32)
        response=post('rebind-challenge',{'membership':member,'receiver_sha256':record['receiver_sha256'],'session':session})
        need(set(response)=={'statement'})
        req={'membership':member,'session':session,'statement':response['statement']}
    s=req['statement']
    need(set(s)=={'schema','network','release','membership','receiver_sha256','source_ipv4','session_sha256','generation','nonce','expires'}
         and s['schema']=='synth-member-rebind/1' and s['source_ipv4']==source and s['network']==P['network']
         and s['release']==record['release'] and s['membership']==member and s['receiver_sha256']==record['receiver_sha256']
         and s['session_sha256']==sha(b'session\x00'+req['session'].encode('ascii'))
         and digest_hex(s['nonce']) and type(s['generation']) is int and s['generation']>0 and type(s['expires']) is int)
    if not pending.exists():
        need(time.time()<s['expires']<=time.time()+605)
        for name,key,field,role in [('work_signature',participant.miner/'worker','public','work'),('receipt_signature',journal/'receipt-key','receipt_public','receipt')]:
            pub=' '.join(run_command(['/usr/bin/ssh-keygen','-y','-f',str(key)]).decode('ascii').split()[:2])
            need(pub==record[field])
            req[name]=run_command(['/usr/bin/ssh-keygen','-Y','sign','-f',str(key),'-n','synth-pool-'+role],canonical(s)).decode('ascii')
        durable(pending,canonical(req))
    result=post('rebind-apply',req)
    need(set(result)=={'rebound','route_pending'} and result['rebound'] is True and type(result['route_pending']) is bool)
    replace_private(journal/'active-session',req['session'].encode('ascii'))
    if result['route_pending']:raise Stop('Original source move recorded. Credit and history use the new session. Resume rebind before mining.')
    durable(journal/('rebind-'+sha(canonical(s))+'.json'),canonical(req))
    pending.unlink();enrollment_recovery.fsync_dir(journal)
    print('Original enrollment moved. Resume join and compare the full receiver before starting the miner.')

def main():
    parser=Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('command',nargs='?',choices=('join','check','credit','history','proof-status','rebind','enrollment-backup','enrollment-restore'),default='join')
    parser.add_argument('--archive',type=Path);parser.add_argument('--identity',type=Path)
    parser.add_argument('--recipient');parser.add_argument('--digest');parser.add_argument('--details',action='store_true')
    parser.add_argument('--wallet-home',type=Path)
    parser.add_argument('--proof-id')
    args=parser.parse_args()
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    home=Path.home();runtime,installer=local_preflight(home)
    if args.command not in ('enrollment-backup','enrollment-restore') or 'SYNTH_VERIFIED_BOOTSTRAP' in os.environ:
        descriptor()
    if args.command=='check':
        print('Wallet and miner runtime verified.');return
    participant=Participant(home,runtime,installer)
    if args.wallet_home:
        need(args.wallet_home.is_absolute() and args.wallet_home.resolve()==args.wallet_home)
        participant.wallet=args.wallet_home
    if args.command=='enrollment-backup':
        need(args.archive and args.recipient)
        print('Encrypted enrollment digest',enrollment_recovery.export(participant.journal,participant.miner,P['network'],args.archive.absolute(),args.recipient));return
    if args.command=='enrollment-restore':
        need(args.archive and args.identity and digest_hex(args.digest))
        enrollment_recovery.restore(participant.journal,participant.miner,P['network'],args.archive.absolute(),args.identity.absolute(),args.digest)
        print('Enrollment restored. Keep the old worker stopped. Reconcile the original source before starting again.');return
    if args.command=='proof-status':
        need(sys.stdout.isatty(),'View a proof status in your private terminal.');proof_status(participant,args.proof_id);return
    if args.command=='history':history(participant,args.details);return
    if args.command=='rebind':
        with lock_credit(participant.journal):
            need(sys.stdin.isatty())
            rebind(participant,getpass.getpass('Current public IPv4 (hidden): ').strip())
        return
    if args.command=='credit':credit(participant);return
    need(not (participant.journal/'rebind-pending.json').exists(),'Finish the original source rebind before mining.')
    join(participant)


if __name__=='__main__':
    try:main()
    except Stop as exc:sys.exit(str(exc))
    except KeyboardInterrupt:sys.exit('Stopped. Run join again with the same wallet and connection.')
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,subprocess.SubprocessError,http.client.HTTPException):
        sys.exit('Join unavailable. Keep your original wallet and session, then run join again.')
