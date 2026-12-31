"""Verify enrollment signatures against the selected network's public trust profile."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

_profile = json.loads(Path(__file__).with_name('participant-network.json').read_bytes())
NETWORK = _profile['network']
NAME = _profile['name']
GENESIS = _profile['genesis']
PROFILE = _profile['profile']
BOOTSTRAP = _profile['attestor']
OWNER = 'synth-'+NAME+'-invitation-decision-v1'
DELEGATION = 'synth-'+NAME+'-join-delegation-v1'
READY = 'synth-'+NAME+'-delegated-join-ready-v1'
CLAIM = NAME+'-standing-join/1'

def need(value):
    if not value:
        raise ValueError('Enrollment authority held.')

def fields(value, names):
    need(isinstance(value,dict) and set(value)==set(names.split()))

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(value):
    return hash_bytes(canonical(value))

def hex64(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None

def key_id(public):
    need(type(public) is str and re.fullmatch('ssh-ed25519 [A-Za-z0-9+/]{68}',public))
    blob=base64.b64decode(public.split()[1],validate=True)
    need(len(blob)==51 and int.from_bytes(blob[:4],'big')==11 and blob[4:15]==b'ssh-ed25519'
         and int.from_bytes(blob[15:19],'big')==32)
    return hash_bytes(public.encode('ascii'))

def signature(text):
    need(type(text) is str and len(text)<2048 and re.fullmatch(
        '-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END SSH SIGNATURE-----\n?',text))

def ssh(args,data):
    result=subprocess.run(['/usr/bin/ssh-keygen',*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=12,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},close_fds=True)
    need(result.returncode==0 and len(result.stdout)<4096)
    return result.stdout

def verify(public,domain,data,sig):
    key_id(public)
    signature(sig)
    with tempfile.TemporaryDirectory() as name:
        root=Path(name)
        (root/'allowed').write_text(NAME+' '+public+'\n',encoding='ascii')
        (root/'proof').write_text(sig,encoding='ascii')
        ssh(['-Y','verify','-f',str(root/'allowed'),'-I',NAME,'-n',domain,'-s',str(root/'proof')],canonical(data))

def certificate(value,bootstrap,delegate,grant):
    fields(value,'scope public signature')
    body=value['scope']
    fields(body,'schema network genesis profile grant purpose delegate owner not_before expires')
    need(body['schema']==NAME+'-join-delegation/2' and body['purpose']=='enrollment-challenge-and-ready'
         and (body['network'],body['genesis'],body['profile'])==(NETWORK,GENESIS,PROFILE)
         and hex64(grant) and body['grant']==grant and body['delegate']==key_id(delegate)
         and hex64(body['owner']) and key_id(value['public'])==bootstrap==BOOTSTRAP
         and (_profile.get('enrollment_release') is None or grant==_profile['enrollment_release'])
         and len({bootstrap,body['delegate'],body['owner']})==3
         and type(body['not_before']) is int and type(body['expires']) is int
         and 0<=body['not_before']<body['expires'])
    verify(value['public'],DELEGATION,body,value['signature'])
    return body

def ready_body(ready,session,issued_at,delegation,authority):
    return dict(schema=NAME+'-delegated-join-ready/1',session_hash=session,
                issued_at=issued_at,delegation=digest(delegation),authority=authority,**ready)

def verify_ready(ready,session,attestation,bootstrap,grant,now,*,retained=False):
    fields(ready,'invitation connected_setup fingerprint')
    fields(attestation,'public signature delegation issued_at authority')
    need(hex64(attestation['authority']))
    need(hex64(session) and ready['fingerprint']==digest(ready['invitation']))
    scope=certificate(attestation['delegation'],bootstrap,attestation['public'],grant)
    fields(ready['connected_setup'],'scope bootstrap')
    linked=ready['connected_setup']['scope']
    fields(linked,'network genesis profile release')
    need((linked['network'],linked['genesis'],linked['profile'],linked['release'])==
         (NETWORK,GENESIS,PROFILE,grant) and ready['invitation']['release']==grant
         and ready['invitation']['genesis']==GENESIS and ready['invitation']['profile']==PROFILE)
    stamp=attestation['issued_at']
    need(type(stamp) is int and scope['not_before']<=stamp<scope['expires'] and stamp<=now
         and (retained or now<scope['expires']))
    verify(attestation['public'],READY,ready_body(ready,session,stamp,attestation['delegation'],attestation['authority']),attestation['signature'])

STANDING_CHALLENGE = 'synth-'+NAME+'-standing-challenge-v1'
def verify_challenge(packet,session,proof,now,*,retained=False):
    fields(packet,'registration context box')
    fields(proof,'body public signature delegation')
    context=packet['context']
    fields(context,'schema membership nonce expires')
    grant=packet['registration'];origin=grant['release']
    need(grant['schema']==_profile['registration_schema'] and
         (grant['network'],grant['genesis'],grant['profile'])==(NETWORK,GENESIS,PROFILE))
    if grant['schema']=='synth-pool-registration/2':
        need(grant['lifecycle']=='until-withdrawn' and hex64(grant['tls_identity_sha256']))
    need(hex64(origin) and hex64(session) and type(now) is int and type(context['expires']) is int)
    need(context['schema']=='synth-receiver-challenge/1' and hex64(context['nonce'])
         and digest(grant)==context['membership'])
    scope=certificate(proof['delegation'],BOOTSTRAP,proof['public'],origin)
    body=proof['body']
    issued=context['expires']-3600
    need(type(body['issued_at']) is int and type(body['expires']) is int and hex64(body['original']))
    need(body==dict(schema=NAME+'-standing-challenge/1',network=NETWORK,origin=origin,
         lifecycle='until-withdrawn',membership=context['membership'],session_hash=session,packet=digest(packet),
         original=body['original'],issued_at=issued,expires=context['expires'],delegation=digest(proof['delegation'])))
    need(scope['not_before']<=issued<scope['expires'] and issued<=now and
         (retained or now<min(context['expires'],scope['expires'])))
    verify(proof['public'],STANDING_CHALLENGE,body,proof['signature'])
    return body
