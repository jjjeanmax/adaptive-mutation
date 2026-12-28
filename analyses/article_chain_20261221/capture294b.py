"""Replay the same observations against the sealed baseline from 294."""
from itertools import product
import json
from pathlib import Path
import sys
import score294 as s
from score294 import cap, HERE, check, a, verify_or_write
import phase_request_common_window as g

OUT = HERE/'forecasts294b.json'
FIRST = '125b15229180f09379b6d30c1e673272eaf09acbf5e5bcfacd93551aadf99e80'


def pins():
    paths = (Path(__file__),Path(g.__file__),HERE/'PLAN294B.md',cap.DEST)
    return cap.pins() | {p.name:a.c.digest(p) for p in paths}


def project(stream,rows,only=None):
    observer = g.CommonWindow()
    source = iter(rows)
    for at,q,receipts,notice,change,batch in stream:
        take = only is None or (q.kind==cap.CATALOG if only=='catalog' else q.kind!=cap.OPEN)
        base = next(source)[0] if take else 63
        values = observer.issue(base,at,q,receipts,changed=notice is not None)
        if take:
            yield values
        result,bit,size,verified = next(stream)
        observer.close(result,bit,verified)
        check(not observer.disabled)
    check(next(source,None) is None)


def pack(data):
    raw = bytes(x for row in data for x in row)
    n,r = divmod(len(raw),len(g.MODES))
    check(not r and n>0)
    return [n,cap.b64encode(cap.zlib.compress(raw,9)).decode(),a.pin(raw)]


def unpack(packet):
    n,text,pin = packet
    raw = cap.zlib.decompress(cap.b64decode(text,validate=True))
    check(a.pin(raw)==pin and len(raw)==n*len(g.MODES))
    for row in zip(*[iter(raw)]*len(g.MODES),strict=True):
        base,opened,common,verified,possible = row
        check(all(z in (base,base|1) for z in row))
        check(verified<=common<=opened and common<=possible)
        yield row


def streams(data):
    jobs = json.loads(cap.ROUTINE.read_bytes())['runs']
    for key,packet in data['normal'].items():
        cause,step = key.split('/')
        rows = iter(cap.unpack(packet))
        def counts():
            for job in jobs:
                n = sum(row[2]!=cap.OPEN for row in job['events'])
                yield from project(cap.base.routine(job,cause,int(step)),
                                   [next(rows) for _ in range(n)],'normal')
        yield 'normal',key,pack(counts())
        check(next(rows,None) is None)
    for key,packet in data['parallel'].items():
        step,extra,verified = map(int,key.split('/'))
        rows = iter(cap.unpack(packet))
        def pairs():
            for left,right,first in product(cap.RETRIES,cap.RETRIES,(0,1)):
                stream = cap.schedule((left,right),first,step,bool(extra),bool(verified))
                yield from project(stream,[next(rows) for _ in range(128)],'catalog')
        yield 'parallel',key,pack(pairs())
        check(next(rows,None) is None)


def capture(root):
    stamp = pins()
    check(stamp[cap.DEST.name]==FIRST)
    source = json.loads(cap.DEST.read_bytes())
    check(source['pins']==cap.pins())
    out = dict(pins=stamp,arms=g.MODES,normal={},parallel={},archive={})
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = cap.unpack(source['archive'].pop(key))
            out['archive'][key] = pack(project(cap.remote(rec,i,mode),rows))
    check(not source['archive'])
    for scope,key,packet in streams(source):
        out[scope][key] = packet
    return out


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,capture(Path(sys.argv[1])),bool(sys.argv[2:])))
