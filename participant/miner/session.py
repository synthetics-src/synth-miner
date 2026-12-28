"""Private worker session over already authenticated server-owned channels.
No address selection, authorizer, chain connection, or wallet belongs on this path.
"""
import asyncio
import json
from dataclasses import dataclass

class ProtocolError(RuntimeError):pass
def require(ok,reason):
    if not ok:raise ProtocolError(reason)

def encode(x):
    return json.dumps(x,allow_nan=False,separators=(',',':')).encode()+b'\n'
def unique(fields):
    out={}
    for k,v in fields:
        require(k not in out,'duplicate field')
        out[k]=v
    return out
def parse(line):
    require(isinstance(line,bytes) and len(line)<=16384 and line.endswith(b'\n'),'missing or oversized message')
    x=json.loads(line,object_pairs_hook=unique,parse_constant=lambda _:require(False,'nonfinite number'))
    require(type(x) is dict and isinstance(x.get('kind'),str),'invalid message')
    return x
def hex32(v):
    return type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v)

def warm_key(frame):
    require(set(frame)=={'op','key'} and frame['op']=='warm' and hex32(frame['key']),
            'invalid epoch warm-up')
    return frame['key']

@dataclass
class Channel:
    reader:object
    writer:object
    async def receive(self):
        line=await self.reader.readline()
        return None if not line else parse(line)
    async def send(self,data):
        self.writer.write(encode(data));await self.writer.drain()
    def close(self):
        self.writer.close()
