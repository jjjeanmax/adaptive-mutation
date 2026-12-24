"""Independently verify one 123 trace from client snapshots and sealed fresh codes.

Neither the stored reference intervals nor any controller outcome is an input.
Elapsed times are checked for shape and positivity, not reproduced by this seal.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure122 import decode,pack,require

RULES=('quiet','rhythm','history','eight','count')
TICKS=range(4,481)
MS=1_000_000


def extend(history,part,end):
    """Retain the contiguous observed suffix. A missing part adds nothing."""
    if part is None:
        return history
    require(type(part) is dict and set(part)=={'count','tail'},'part fields')
    count,tail=part['count'],part['tail']
    require(type(count) is int and count>=0 and type(tail) is list and
            len(tail)==min(count,4),'counter')
    require(all(type(item) is list and len(item)==2 and all(type(x) is int for x in item)
                and 0<=item[0]<end and 100<=item[1]<=599 for item in tail)
            and all(a[0]<b[0] for a,b in zip(tail,tail[1:])), 'invalid client response')
    before,until,events=history
    diff=count-before
    require(diff>=0 and until<end,'counter or clock decreased')
    overlap=max(0,len(tail)-diff)
    require(not overlap or events[-overlap:]==tail[:overlap],'inconsistent overlap')
    require(all(t>=until for t,_ in tail[overlap:]),'backdated response')
    return count,end,tail[:] if diff>4 else events+tail[overlap:]


def streak(events,end):
    """Recount pairs backwards, rejecting groups of any other size."""
    if not events or end-events[-1][0]>200*MS:
        return 0
    k=len(events)
    while k>=2:
        if events[k-1][0]-events[k-2][0]>=25*MS:
            break
        gap=events[k-2][0]-events[k-3][0] if k>2 else None
        if gap is not None and gap<25*MS:
            break
        k-=2
        if gap is None or gap>200*MS:
            break
    return (len(events)-k)//2


def classify(histories,previous,tick,frame,fresh):
    end=(tick*50-10)*MS
    require(type(frame) is dict and set(frame)=={'parts','until'} and
            type(frame['until']) is int and frame['until']==end and
            type(frame['parts']) is list and len(frame['parts'])==2,'frame')
    for i,part in enumerate(frame['parts']):
        histories[i]=extend(histories[i],part,end)
    if fresh not in (1,4) or fresh!=previous or None in frame['parts']:
        return [fresh]*5
    lines=[h[2] for h in histories]
    quiet=all(not line or end-line[-1][0]>50*MS for line in lines)
    scores=[streak(line,end) for line in lines]
    leader=max(scores)
    if leader<2 or scores.count(leader)!=1:
        return [6 if quiet else fresh]+[fresh]*4
    age=end-lines[scores.index(leader)][-1][0]
    pause=age>=50*MS
    flags=(quiet,pause,pause and leader>=16,pause and leader>=8,leader>=16)
    return [6 if flag else fresh for flag in flags]


def check(calls,messages,saved):
    """Check all 477 outputs in one stream and return suppressed code counts."""
    require(type(saved) is list and len(saved)==3,'stream format')
    digest,packed,clock=saved
    codes,cost=decode(packed),decode(clock)
    require(type(codes) is type(cost) is list and len(codes)==len(cost)==len(TICKS)
            and all(type(ns) is int and ns>0 for ns in cost),'timing coverage')
    histories=[(0,-1,[]),(0,-1,[])]
    previous=None
    seal=sha256()
    changed=Counter()
    for tick,entry,msg,row in zip(TICKS,calls['fresh'],messages,codes,strict=True):
        fresh=entry[4]
        require(type(msg[0]) is int and msg[0]==tick and entry[0]==tick*50*MS
                and entry[3]==0 and type(fresh) is int and fresh in range(7),'fresh source')
        frame=msg[2]
        expected=classify(histories,previous,tick,frame,fresh)
        require(type(row) is list and all(type(v) is int for v in row) and row==expected,
                f'decision mismatch at tick {tick}: expected {expected}, found {row}')
        seal.update(pack([tick,frame,fresh,tick==480]))
        seal.update(pack(expected))
        changed.update(name for name,v in zip(RULES,expected,strict=True) if v!=fresh)
        previous=fresh
    require(seal.hexdigest()==digest,'stream seal')
    return changed
