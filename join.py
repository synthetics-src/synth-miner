#!/usr/bin/env -S python3 -IB
"""Join the Kallima pool from the released Linux wallet and miner on one computer."""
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

ORIGIN = 'join-kallima.synthetics.money'
SIGNED_SETUP = '2ee4e2d3d4c6a05cdddbe7d15f9ac817d7cc8c59f02cf959549a68df473f4043'
RECEIPT_SIGNER_SHA256 = '7d024b1ee8f8a2b4b428593dd904efaab193c666429d3113cbd77e218b421264'
WALLET_INDEX = '5d8ce7e3381c287789bf64da39e90937cb102bba51703d69b095bac3fe04156c'
MINER_INDEX = 'bc85076e4f978c6c9ccb22586548bfc82ecea473ae11b2f540d9d6b42b49c3c1'
INSTALLER = 'c6a107e2ba271dfc8af6767813ee3a7b443de7537007ef0d2bdce106eff904f4'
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
    need(path.resolve()==path and path.is_file(), 'Prepare the verified v1.0.0 tools from the Kallima quickstart.')
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def local_preflight(home):
    need(sys.platform=='linux' and platform.machine()=='x86_64' and os.getuid()==os.geteuid()!=0 and
         sys.version_info>=(3,11), 'Use an ordinary account on Ubuntu 24.04 x86-64 with Python 3.11 or later.')
    release = platform.freedesktop_os_release()
    need(release.get('ID')=='ubuntu' and release.get('VERSION_ID')=='24.04', 'Use the supported Ubuntu 24.04 x86-64 system.')
    need(all(os.access('/usr/bin/'+n, os.X_OK) for n in ('python3','ssh-keygen','age')),
         'Install python3, age and openssh-client before joining.')
    runtime=home/'kallima/synth-wallet/run'
    miner=home/'kallima/synth-miner/run/kallima-miner'
    for directory, name, expected in ((runtime,'FILES.json',WALLET_INDEX),(miner,'files.json',MINER_INDEX)):
        index=directory/name
        need(file_hash(index)==expected, 'The prepared runtime differs from the approved Kallima release.')
        inventory=json.loads(index.read_bytes())
        files=inventory if name=='FILES.json' else inventory['files']
        allowed=set(files)|{name}
        if name=='files.json':
            allowed.update(('README.md','install.py'))
            need(file_hash(directory/'README.md')=='ad303ee2c02b7f34259f502b1ed2c66710d4bd2b9a0ad429f75aa2f198cad50d')
        actual=set()
        for file in directory.rglob('*'):
            need(not file.is_symlink(),'The prepared runtime contains a symbolic link.')
            if not file.is_dir():
                need(file.is_file())
                actual.add(file.relative_to(directory).as_posix())
        need(actual==allowed,'Unexpected files in the prepared Kallima runtime. Use a fresh verified copy.')
        for filename,pin in files.items():
            need(file_hash(directory/filename)==pin, 'The prepared runtime differs from the approved Kallima release.')
    need(file_hash(miner/'install.py')==INSTALLER)
    return runtime, miner


def hidden_words():
    need(sys.stdin.isatty() and sys.stderr.isatty(), 'Run join in a private, unrecorded terminal.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try: text = getpass.getpass('Kallima invitation words (hidden): ')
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
    need(action in ('claim','status','register','answer'))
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
        phase=row['phase'];need(phase in PHASES and set(row)=={'phase'}|PHASES[phase])
        return row
    finally:
        conn.close()


def run_command(args, data=None, timeout=90, failure='A local Kallima command held. Keep its original files and run join again.'):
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
        proc=subprocess.Popen([str(launcher),'destination'],stdin=slave,stdout=slave,stderr=slave,env=ENV,close_fds=True)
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
    need(len(lines)==2 and lines[0]=='Kallima V2 receiving address')
    return lines[1]


def digest_hex(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[0-9a-f]{64}',value))


class Participant:
    def __init__(self, home, runtime, installer):
        self.home=home
        self.runtime=runtime
        self.installer=installer
        self.journal=home/'.local/share/kallima-join'
        self.wallet=home/'kallima-wallet'
        self.miner=home/'.local/share/kallima-miner'
        self.launcher=home/'.local/bin/kallima-miner'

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
        raise Stop('In another private terminal run: python3 -IB "$HOME/kallima/synth-wallet/run/participant.py" '
                   '--home "$HOME/kallima-wallet" '+command+'\nKeep the service running, then run join again.')

    def wallet_ready(self, setup):
        need(sha(canonical(setup))==SIGNED_SETUP, 'The wallet setup differs from the approved Kallima release.')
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
            print('age --decrypt -i "$HOME/kallima-wallet/wallet/encryption-identity.txt" "$HOME/kallima-wallet/wallet/backup.age"')
            print('python3 -IB "$HOME/kallima/synth-wallet/run/participant.py" --home "$HOME/kallima-wallet" confirm-backup')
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
        need(re.fullmatch(r'syk21[a-z0-9]{40,240}',address))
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
        installer=self.installer/'install.py'
        if not (self.journal/'miner-installed.json').exists():
            run_command(['/usr/bin/python3','-IB',str(installer)])
            need(self.launcher.resolve()==self.launcher and os.access(self.launcher,os.X_OK))
            self.record('miner-installed.json',{'sha256':file_hash(self.launcher)})
        need(self.original('miner-installed.json')=={'sha256':file_hash(self.launcher)})
        run_command([str(self.launcher),'setup','--stdin'],(address+'\n').encode('ascii'))
        request=decode(private_read(self.miner/'request.json'))
        need(request['receiver']==address)
        key=self.journal/'receipt-key';public=key.with_suffix('.pub')
        if not key.exists() and not public.exists():
            run_command(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','kallima-receipt','-f',str(key)])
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
        need(context['membership']==sha(canonical(record)) and record['receipt_public']==registration['receipt_public'] and
             record['receiver']==self.original('receiver.json') and record['request_sha256']==sha(canonical(registration['request'])))
        work=self.miner/'join-work-proof.json'
        if not work.exists():
            run_command([str(self.launcher),'attest',str(self.journal/'packet.json'),work.name])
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
             sha(public.encode('ascii'))==RECEIPT_SIGNER_SHA256, 'The approval signing identity is incorrect.')
        need(isinstance(signature,str) and len(signature)<4096)
        approved={'schema':'kallima-join-ready/1','session_hash':sha(b'session\x00'+session),
                  'invitation':invitation,'connected_setup':connected,'fingerprint':fingerprint}
        with tempfile.TemporaryDirectory(dir=self.journal) as stage:
            signers=Path(stage)/'signers';proof=Path(stage)/'proof'
            signers.write_text('kallima-join '+public+'\n',encoding='ascii')
            proof.write_text(signature,encoding='ascii')
            run_command(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signers),'-I','kallima-join',
                         '-n','synth-kallima-join-ready','-s',str(proof)],canonical(approved))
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
                   'python3 -IB "$HOME/kallima/synth-wallet/run/participant.py" --home "$HOME/kallima-wallet" start-node\n'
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
            run_command([str(self.launcher),'activate','--stdin'],activation,
                        failure='Miner invitation activation did not complete. Keep the original invitation and run join again.')
        need(current==destination(self.launcher),
             'The wallet and miner destinations differ. Keep the miner stopped.')
        self.record('completed.json',{'fingerprint':fingerprint})
        print('Destination matched. Keep the node and wallet running.')
        print('Start mining with "$HOME/.local/bin/kallima-miner" start. Use status in a second terminal to check work.')
        print('Keep your wallet-backup, its independently saved digest, and your keys safe. See the Kallima wallet backup guide.')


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


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2,'Run join or check. Enter invitation words only at the hidden prompt.\n')

def main():
    parser=Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('command',nargs='?',choices=('join','check'),default='join')
    args=parser.parse_args()
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    home=Path.home();runtime,installer=local_preflight(home)
    if args.command=='check':
        print('Kallima wallet and miner runtime verified.');return
    join(Participant(home,runtime,installer))


if __name__=='__main__':
    try:main()
    except Stop as exc:sys.exit(str(exc))
    except KeyboardInterrupt:sys.exit('Stopped. Run join again with the same wallet and connection.')
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,subprocess.SubprocessError,http.client.HTTPException):
        sys.exit('Join unavailable. Keep your original wallet and session, then run join again.')
