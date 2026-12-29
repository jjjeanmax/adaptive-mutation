"""One paired run. 265/276D versus 297/277D, with identical work and no waits."""
from array import array
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct
import sys
import zlib

import live297 as prior
from live297 import (a, t, HERE, check, MODES, FULL, PATHS, Receiver, pair,
                     observations, LOG, unpack, packed, clock_info)
from score297 import LOCK as PREVIOUS, read

DEST = HERE/'records311t.zb64'
FILES = ('PLAN311T.md', 'live311t.py', 'score311t.py', 'verify311t.py',
         'score297.py', 'verify297.py', 'score277c.py', 'verify277c.py',
         'score276d.py', 'verify276d.py', 'score267b.py', 'reference_order146.py')
# Four shared controls, seven elapsed stamps for each arm, mask, used, failed twice.
ROW = Struct('<18Q6B')
TAG = '311t-columns-1'


def pins():
    check(a.c.digest(prior.DEST) == PREVIOUS)
    return prior.pins() | {n: a.c.digest(HERE/n) for n in FILES} | {prior.DEST.name: PREVIOUS}


def keys():
    return [f'{i}/{m}' for i in FULL for m in MODES]


def compress(meta, cases):
    """Transpose byte lanes before compression. Durations in exact 100 ns units."""
    check(set(cases) == set(keys()))
    frame, index = bytearray(), {}
    for key in keys():
        left, right = cases[key]
        start = len(frame)
        check(len(left) == len(right) > 0)
        for x,y in zip(left,right,strict=True):
            check(x[:4] == y[:4] and x[-3] == y[-3])
            frame.extend(ROW.pack(*x[:11], *y[4:11], *x[-3:], *y[-3:]))
        index[key] = [len(left),sha256(frame[start:]).hexdigest()]
    head = json.dumps(dict(meta,format=TAG,index=index),sort_keys=True,separators=(',',':'))
    columns = b''.join(frame[j::ROW.size] for j in range(ROW.size))
    return b64encode(zlib.compress(head.encode('ascii')+b'\n'+columns,9))+b'\n'


def decode(blob):
    head,columns = zlib.decompress(b64decode(blob.strip(),validate=True)).split(b'\n',1)
    meta = json.loads(head)
    check(meta['format']==TAG and set(meta['index'])==set(keys()))
    n = sum(v[0] for v in meta['index'].values())
    check(n>0 and len(columns)==n*ROW.size)
    frame = bytearray(len(columns))
    for j in range(ROW.size):
        frame[j::ROW.size] = columns[j*n:(j+1)*n]
    cursor, out = 0, {}
    for key in keys():
        size, digest = meta['index'][key]
        raw = frame[cursor:cursor+size*ROW.size]
        check(size>0 and sha256(raw).hexdigest()==digest)
        cursor += len(raw)
        left,right = [],[]
        for r in ROW.iter_unpack(raw):
            left.append((*r[:11],*r[18:21]))
            right.append((*r[:4],*r[11:18],*r[21:]))
        out[key] = [left,right]
    check(cursor==len(frame))
    return meta,out


def setup():
    left,right,binary,dense = prior.test.engines()
    transfer,sig = prior.old.receiver()
    previous = read(prior,PREVIOUS)
    receiver = read(prior.old,prior.last.LOCK)
    check(binary==previous['binary']==receiver['binary'] and dense==previous['dense'])
    check(sig==receiver['receiver'] and list(clock_info())==previous['clock']==receiver['clock'])
    check(list(sys.version_info[:3])==previous['python']==receiver['python'])
    return (left,right),transfer.Receiver,previous,dict(binary=binary,dense=dense,receiver=sig)


def capture(root):
    stamp = pins()
    observers, wire, previous, compiled = setup()
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    cases = {}
    serial = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        n = sum(t.p.direct(e) for e in rec['events'])
        start = FULL.index(i)*13
        for mode in MODES[start:]+MODES[:start]:
            key = f'{i}/{mode}'
            case,_,offset = mode.partition('/')
            people = [(observer(tree,rules),sink(serial),{})
                      for observer,sink in zip(observers,(Receiver,wire),strict=True)]
            stream = observations(rec,i+int(offset or 0),case)
            rows = pair(stream,people,parts,data,n,serial,i+MODES.index(mode))
            for path,table in zip(PATHS,rows,strict=True):
                masks = bytes(x[-3] for x in unpack(previous['runs'][path].pop(key)))
                check(masks==bytes(x[-3] for x in unpack(packed(n,LOG,table))))
            cases[key] = rows
            serial += n
        print(i,serial,flush=True)
    check(serial==113239 and not any(previous['runs'].values()) and pins()==stamp)
    meta = dict(compiled,pins=stamp,clock=clock_info(),python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None,clock_unit_ns=100)
    raw = compress(meta,cases)
    check(decode(raw)[1]==cases)
    return raw


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(DEST.stat().st_size,a.c.digest(DEST))
