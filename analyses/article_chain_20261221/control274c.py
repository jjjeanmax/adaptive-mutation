"""Known routine callers on logical clocks. No services or network traffic."""
from collections import Counter,defaultdict
from itertools import product
import sys

import capture274c as c
from capture274c import ConfirmedPair, NAMES, HERE, check, verify_or_write
from phase_request_handler_history import CATALOG
from phase_request_arrival import Call,Result,Seen
from phase_request_handler_history import OPEN

DEST=HERE/'control274c.json'
CASES=('clean','no_cause','first_item_missing','second_line_missing','lost_status','lost_both')
COUNTS=(0,1,3,5)
LENGTHS=(2,4,8,16,32,48,64)


def trace(setup,retries,n,first,same,step,case):
    # Both tasks are routine by construction. The label is never supplied.
    obs=ConfirmedPair(*setup)
    keys=['left','right']
    proofs=[None,None]
    receipts=()
    tick=0
    for j in range(-max(retries),n+1):
        for lane in (first,1-first):
            if j < -retries[lane]:
                continue
            tick+=step*1_000_000
            token=str(tick)
            read=j>0
            lose=(case=='first_item_missing' and j==1 or
                  case=='second_line_missing' and read and lane!=first)
            masked=case in ('lost_status','lost_both') and j==-1
            item=(0 if same else lane) if read and not lose else None
            call=Call(token,keys[lane],'GET' if read else 'POST',0,
                      (0 if lose else CATALOG) if read else (0 if masked else OPEN))
            row=obs.intake(tick,call,receipts,item=item,proof=proofs[lane])
            if read:
                yield lane,j,row
            if j==0:
                keys[lane]='new'+token
            bit=None if read or (masked and case=='lost_both') else j==0
            result=Result(token,keys[lane],200 if j>=0 else (None if masked else 401),False)
            stamp=obs.close(result,bit,access_source=bit is not None and
                            (j==0 or case!='no_cause'))
            check(not obs.broken)
            if j==0:
                proofs[lane]=stamp
            receipts=(Seen(token,keys[lane],tick+1),)


def tally(rows):
    out={arm:Counter() for arm in NAMES}
    for _,_,x in rows:
        for name,val in zip(NAMES,x[:-1],strict=True):
            out[name].update(n=1,correct=int(val==1),excluded=int(not val&1),
                             added=int(not val&1 and x.original&1),
                             recovered=int(val&1 and not x.original&1),
                             lost=int(val!=1 and x.original==1))
    return out


def evaluate():
    setup=c.model()
    scores=defaultdict(lambda:defaultdict(Counter))
    examples={}
    for left,right,n,first,same,step,mode in product(COUNTS,COUNTS,LENGTHS,(0,1),
                                                       (True,False),(4,40),CASES):
        rows=list(trace(setup,(left,right),n,first,same,step,mode))
        check(len(rows)==2*n)
        match='same' if same else 'different'
        key=mode+'/'+match
        symmetry='both' if left and right else 'one' if left or right else 'neither'
        for part,selection in (('all',rows),(key,rows),(key+'/'+symmetry,rows),
                               (key+'/first',[x for x in rows if x[0]==first]),
                               (key+'/second',[x for x in rows if x[0]!=first])):
            for name,m in tally(selection).items():
                m.update(schedules=1,any_error=int(bool(m['excluded'])),
                         any_added=int(bool(m['added'])))
                scores[part][name].update(m)
    for count in (0,4):
        for mode in ('clean','no_cause'):
            rows=list(trace(setup,(count,count),32,0,True,25,mode))
            details=tally(rows)
            # If the visible sequence is identical, the two distinct reference
            # labels for a single call cannot both be correct singletons.
            for name,part in details.items():
                values=[v[NAMES.index(name)] for _,_,v in rows]
                part.update(q3_correct=values.count(8),
                            includes_both=sum((v & 9)==9 for v in values))
                check(part['correct']+part['q3_correct']<=len(values))
            examples[f'{count}/{mode}']=details
    for part,variants in scores.items():
        for name,m in variants.items():
            check(m['excluded']==variants['original']['excluded']+m['added']-m['recovered'])
            check(not m['added'])
    check(scores['all']['original']['schedules']==5376)
    return dict(pins=c.pins(),schedule=scores,diagnostic=examples,corporate=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,evaluate(),len(sys.argv)==2))
