"""Generate masks before counting any labels. No network or execution."""
from base64 import b64encode,b64decode
from functools import partial
from itertools import product
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import capture274d as prev
import control274d as old
from capture274d import a,c,check,HERE,model,verify_or_write
from control274d import Call,Result,Seen,OPEN,CATALOG,DESCRIBE
from phase_request_revision import Start,ScheduledPair,Comparison

DEST=HERE/'forecasts275.json'
LOCK='04e82a8f83a8d734da3fe245b85d3f6bb3ed4861a55ccacbc981dc4f3e218e8d'
FAULTS=('absent','one','neighbor','replay','late','disagree')
CASES=('plain','description','repeat')+FAULTS
KEYS=('left','right')
SCOPE='scheduler'


def pins():
    check(a.c.digest(prev.DEST)==LOCK)
    paths=(Path(__file__),Path(old.__file__),old.DEST,prev.DEST,HERE/'PLAN275.md',
           a.LAB/'phase_request_revision.py')
    return prev.pins()|{f.name:a.c.digest(f) for f in paths}


def schedule():
    return product(old.prev.COUNTS,old.prev.COUNTS,(4,16,48),(0,1),(1,2),(4,40))


def notice(case,lane,version,at,q,flip):
    slot=lane^int(flip)
    n=Start(SCOPE,slot,version,q.before,q.service,q.token,at-2,at-1)
    if version==1:
        return n
    if case=='absent' or (case=='one' and lane):
        return None
    if case=='replay':
        return n._replace(revision=1)
    if case=='neighbor':
        return n._replace(slot=1-slot)
    if case=='disagree' and lane:
        return n._replace(revision=3)
    if case=='late':
        return n._replace(received=at)
    return n


def trial(setup,variables,case,flip=False):
    left,right,n,first,block,step=variables
    prefix='repeat' if case in FAULTS else case
    obs=ScheduledPair(*setup,scope=SCOPE,keys=KEYS[::-1] if flip else KEYS,
                      start_verified=True)
    keys=list(KEYS)
    proofs=[None,None]
    receipts=()
    tick=0
    count=[0,0]
    opening=[False,False]
    for lane,kind,scored in old.sequence((left,right),n,first,block,prefix):
        tick+=step*1_000_000
        token=str(tick)
        read=kind in ('description','read')
        verb='GET' if read else 'POST'
        cls=DESCRIBE if kind=='description' else CATALOG if read else OPEN
        q=Call(token,keys[lane],verb,0,cls)
        start=None
        if not read and not opening[lane]:
            count[lane]+=1
            start=notice(case,lane,count[lane],tick,q,flip)
        opening[lane]=not read
        answer=obs.intake(tick,q,receipts,item=0 if kind=='read' else None,
                          proof=proofs[lane],start=start)
        if scored:
            yield answer
        if kind=='opening':
            keys[lane]='new'+token
        r=Result(token,keys[lane],401 if kind=='denial' else 200,False)
        bit=None if read else kind=='opening'
        proof=obs.close(r,bit,access_source=bit is not None)
        check(not obs.broken)
        if bit:
            proofs[lane]=proof
        receipts=(Seen(token,keys[lane],tick+1),)
    check(count==[2 if prefix=='repeat' else 1]*2)


def archive(root,setup):
    # No scheduler records here. Never infer them from session metadata.
    expected=json.loads(prev.DEST.read_bytes())
    check(expected['pins']==prev.pins())
    runs={}
    ctor=partial(ScheduledPair,scope=SCOPE,keys=KEYS,start_verified=True)
    with patch.object(c,'PairedHistory',ctor):
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in prev.base.MODES:
                key=f'{i}/{mode}'
                buf,n,h=expected['records'].pop(key)
                raw=zlib.decompress(b64decode(buf,validate=True))
                width=len(prev.Prediction._fields)
                check(len(raw)==n*width and a.pin(raw)==h)
                rows=list(c.replay(rec,i,mode,setup))
                check(len(rows)==n and bytes(x.original for x in rows)==raw[::width])
                check(bytes(x.known for x in rows)==raw[2::width])
                check(bytes(x.first_cycle for x in rows)==raw[3::width])
                check(all(x.registered==x.original and not x.evidence for x in rows))
                runs[key]=(n,a.pin(bytes(x.registered for x in rows)))
    check(not expected['records'])
    return runs


def capture(root):
    stamp=pins()
    setup=model()
    runs=archive(root,setup)
    outputs={}
    for case in CASES:
        buf=bytearray()
        for variables in schedule():
            rows=list(trial(setup,variables,case))
            check(len(rows)==variables[2]*2)
            buf.extend(x for row in rows for x in row)
        outputs[case]=(b64encode(zlib.compress(buf,9)).decode('ascii'),len(buf),a.pin(buf))
    check(pins()==stamp)
    return dict(pins=stamp,archive=runs,cases=outputs,fields=list(Comparison._fields),
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
