"""Durable reservations for authenticated jobs. Reservations are not completed work."""
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile

MAX_BYTES=1024
JOB=re.compile(r'[0-9a-f]{64}:(0|[1-9][0-9]{0,18})')

def file_row(path):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    with os.fdopen(os.open(path,flags),'rb') as source:
        info=os.fstat(source.fileno())
        if not (stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and
                not info.st_mode&0o077 and info.st_size<=MAX_BYTES):
            raise ValueError('unsafe progress file')
        return source.read(MAX_BYTES+1)

class Cursor:
    MAX_BYTES=MAX_BYTES
    def __init__(self,pending):
        self.pending=pending
        self.path=pending.directory/'cursor'
        self.unused=pending.directory/'unused'
        self.subject=None
        self.bound=0
        self.may_search=False
        database=pending.directory/'reservations.sqlite'
        self.lock=os.fdopen(os.open(pending.directory/'reservations.lock',
                os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'rb')
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        restored=pending.directory/'restored'
        recovery=os.path.lexists(restored)
        if recovery and file_row(restored)!=b'park-prior-ranges-v2':raise ValueError('invalid restoration fence')
        legacy=None
        expected_store=None
        if os.path.lexists(self.path):
            row=json.loads(file_row(self.path))
            if not hmac.compare_digest(pending.seal(row['body']),row['seal']):
                raise ValueError('wrong session cursor')
            if isinstance(row['body'],list):
                legacy=row['body']
                self.migrated=True
            else:
                if row['body'].get('version')!=2 or type(row['body'].get('legacy')) is not bool or not database.is_file():
                    raise ValueError('missing reservation history')
                expected_store=row['body'].get('store')
                if type(expected_store)is not str or not re.fullmatch('[a-f0-9]{32}',expected_store):
                    raise ValueError('missing reservation store identity')
                self.migrated=row['body']['legacy']
        else:
            if file_row(self.unused)!=b'unused':raise ValueError('missing progress origin')
            self.migrated=False
        fd=os.open(database,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not (stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and not info.st_mode&0o077):
                raise ValueError('unsafe reservation history')
        finally:os.close(fd)
        self.db=sqlite3.connect(database)
        self.db.execute('PRAGMA synchronous=FULL')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            if expected_store is None:
                self.db.execute('CREATE TABLE IF NOT EXISTS store_origin(id INTEGER PRIMARY KEY CHECK(id=1), nonce TEXT NOT NULL, seal TEXT NOT NULL)')
                origin=self.db.execute('SELECT nonce,seal FROM store_origin WHERE id=1').fetchone()
                if origin is None:
                    nonce=secrets.token_hex(16)
                    self.db.execute('INSERT INTO store_origin VALUES(1,?,?)',(nonce,pending.seal(['store',nonce])))
            origin=self.db.execute('SELECT nonce,seal FROM store_origin WHERE id=1').fetchone()
            if not origin or not hmac.compare_digest(origin[1],pending.seal(['store',origin[0]])) or (
                    expected_store is not None and origin[0]!=expected_store):
                raise ValueError('changed reservation store identity')
            self.db.execute('CREATE TABLE IF NOT EXISTS reservations(job TEXT PRIMARY KEY, device INTEGER, stride INTEGER, high INTEGER, seal TEXT NOT NULL)')
            self.db.execute('CREATE TABLE IF NOT EXISTS retired_cursor(job TEXT PRIMARY KEY)')
            if legacy:
                subject,high=legacy
                self._validate(subject,high)
                self._store(subject,high)
            if recovery:
                self.db.execute('INSERT OR IGNORE INTO retired_cursor SELECT job FROM reservations')
                self.migrated=True
        marker={'version':2,'legacy':self.migrated,'store':origin[0]}
        with tempfile.NamedTemporaryFile(dir=pending.directory,delete=False) as f:
            f.write(json.dumps(dict(body=marker,seal=pending.seal(marker))).encode());f.flush();os.fsync(f.fileno())
        os.replace(f.name,self.path);pending.sync()
        if recovery:restored.unlink();pending.sync()
        if self.unused.exists():self.unused.unlink();pending.sync()

    def _validate(self,s,bound):
        job,device,stride=s
        if not (isinstance(job,str) and JOB.fullmatch(job) and type(device) is type(stride) is type(bound) is int
                and 0<=device<stride<=100000 and device<=bound<100000+stride and bound%stride==device):
            raise ValueError('invalid range reservation')

    def _store(self,subject,bound):
        self._validate(subject,bound)
        row=self.db.execute('SELECT device,stride,high,seal FROM reservations WHERE job=?',(subject[0],)).fetchone()
        if row:
            self._check_row(subject,row)
            if bound<=row[2]:return
        self.db.execute('INSERT OR REPLACE INTO reservations VALUES(?,?,?,?,?)',
            (*subject,bound,self.pending.seal([subject,bound])))

    def _check_row(self,subject,row):
        if list(row[:2])!=subject[1:] or not hmac.compare_digest(row[3],self.pending.seal([subject,row[2]])):
            raise ValueError('changed range reservation')
        self._validate(subject,row[2])

    def resume(self,job,offset,device,total,*,fresh_range=False):
        subject=[job,device,total];self._validate(subject,offset)
        row=self.db.execute('SELECT device,stride,high,seal FROM reservations WHERE job=?',(job,)).fetchone()
        self.subject=subject
        self.bound=offset
        if row:
            self._check_row(subject,row);self.bound=max(offset,row[2])
        # The old single cursor cannot prove an absent historical job was unsearched.
        retired=self.db.execute('SELECT 1 FROM retired_cursor WHERE job=?',(job,)).fetchone()
        self.may_search=not retired and (bool(row) or not self.migrated or fresh_range is True)
        return self.bound

    def reserve(self,start,n,step,limit):
        if not self.may_search or self.subject is None or step!=self.subject[2] or not 0<n<=32 or not 0<=start<limit<=100000:
            raise ValueError('invalid reservation')
        if start+n*step<=self.bound:return
        high=min(start+max(n,32)*step,limit+(start-limit)%step)
        with self.db:self._store(self.subject,high)
        self.bound=high

    def close(self):
        self.db.close()
        self.lock.close()
