"""Known routine use under changed prefixes, order and repeated jobs."""
from collections import Counter,defaultdict
from functools import partial
from itertools import product
from unittest.mock import patch
import json
import sys

import capture274d as c
import control274c as prev
from capture274d import StartedPair,NAMES,HERE,check,verify_or_write
from phase_request_arrival import Call,Result,Seen
from phase_request_handler_history import OPEN,CATALOG,DESCRIBE

DEST=HERE/'control274d.json'


def sequence(retries,n,first,block,prefix):
    lines=(first,1-first)
    if prefix=='description':
        for lane in lines:
            yield lane,'description',False
    for cycle in range(2 if prefix=='repeat' else 1):
        for j in range(-max(retries),1):
            for lane in lines:
                if j>=-retries[lane]:
                    yield lane,'denial' if j else 'opening',False
        for j in range(0,n,block):
            for lane in lines:
                for _ in range(block):
                    yield lane,'read',prefix!='repeat' or cycle==1


def trial(setup,retries,n,first,block,step,prefix,*,attest=True,truncate=False):
    obs=StartedPair(*setup,start_verified=attest)
    keys=['left','right']
    proofs=[None,None]
    receipts=()
    tick=0
    for lane,kind,scored in sequence(retries,n,first,block,prefix):
        tick+=step*1_000_000
        if truncate and kind=='description':
            continue
        token=str(tick)
        read=kind in ('description','read')
        verb='GET' if read else 'POST'
        cls=DESCRIBE if kind=='description' else CATALOG if read else OPEN
        q=Call(token,keys[lane],verb,0,cls)
        answer=obs.intake(tick,q,receipts,item=0 if kind=='read' else None,proof=proofs[lane])
        if scored:
            yield lane,tick,answer
        if kind=='opening':
            keys[lane]='new'+token
        r=Result(token,keys[lane],401 if kind=='denial' else 200,False)
        bit=None if read else kind=='opening'
        proof=obs.close(r,bit,access_source=bit is not None)
        check(not obs.broken)
        if bit:
            proofs[lane]=proof
        receipts=(Seen(token,keys[lane],tick+1),)


def evaluate():
    setup=c.model()
    with patch.object(prev,'ConfirmedPair',partial(StartedPair,start_verified=True)),patch.object(prev,'NAMES',NAMES):
        base=prev.evaluate()['schedule']
    original=json.loads(prev.DEST.read_bytes())['schedule']
    check(base.keys()==original.keys())
    for k,row in original.items():
        check(row['original']==base[k]['original'] and row['confirmed']==base[k]['prior'])
    outcomes=defaultdict(lambda:defaultdict(Counter))
    with patch.object(prev,'NAMES',NAMES):
        for l,r,n,first,block,step in product(prev.COUNTS,prev.COUNTS,(4,16,48),(0,1),(1,2),(4,40)):
            for prefix in ('plain','description','repeat','no_start','false_start'):
                data=trial(setup,(l,r),n,first,block,step,
                           'description' if 'start' in prefix else prefix,
                           attest=prefix!='no_start',truncate='start' in prefix)
                rows=list(data)
                check(len(rows)==2*n)
                tally=prev.tally(rows)
                for k,v in tally.items():
                    v.update(schedules=1,failed=int(bool(v['excluded'])))
                    for part in (prefix,prefix+'/'+str(block)):
                        outcomes[part][k].update(v)
    check(outcomes['no_start']['known']==outcomes['no_start']['original'])
    check(outcomes['false_start']==outcomes['plain'])
    return dict(pins=c.pins(),base=base,other=outcomes,corporate=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,evaluate(),len(sys.argv)==2))
