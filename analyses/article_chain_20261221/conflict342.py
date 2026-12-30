"""Conflicting training sources at one shared suffix depth, with no source id at inference."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture342 as c
from capture342 import check,H,HERE,p
import r08_342 as r

DEST=c.DEST.with_name('conflict342.z')
ARMS=('pool','any','three','twelve','all_seen')
SEED='lab02-342-conflict-0'


def pins():
    return c.pins() | {k:H((HERE/k).read_bytes()) for k in (
        'PLAN342G.md','conflict342.py','conflict_score342.py','r08_342.py',
        'seal342.json','seal342f.json')}


def train():
    rows=list(c.training())
    base=p.fit(rows)
    check(len(base.table)==16195 and len(rows)==672)
    groups=defaultdict(lambda:[Counter(),Counter()])
    for index,case in enumerate(rows):
        history=1
        for op,status,q in case:
            u=p.OPS.index(op)
            for i in range(33):
                key=u | ((history & ((1<<(5*i))-1))<<4)
                if key not in base.table:
                    break
                groups[key][int(index>=144)][q]+=1
                if history>>(5*i)==0:
                    break
            history=((history<<5) | (2+2*u+(status==200))) & ((1<<160)-1)
    check(set(groups)==set(base.table))
    decisions=[{} for _ in ARMS[1:]]
    for key,pair in groups.items():
        a,b=pair
        combined=a+b
        mask=base.table[key]
        check(p._mask([combined[i] for i in range(6)])==mask)
        for table,minimum in zip(decisions[:3],(1,3,12),strict=True):
            v=mask
            for source in pair:
                if sum(source.values())>=minimum:
                    v|=sum(1<<q for q,n in source.items() if n==max(source.values()))
            table[key]=v
        decisions[3][key]=sum(1<<q for q in combined)
    return [base]+[p.PooledModel(t,False,True) for t in decisions]


def batches():
    yield from c.batches()
    for family in ('plan','long','pair'):
        for name,group in c.m.scenario(SEED,family):
            yield 'fresh_'+family,name,group


def capture():
    check(not DEST.exists() and DEST.resolve().drive.upper()=='G:')
    pin=pins()
    models=train()
    rows=[]
    for family,name,group in batches():
        values=[]
        for case,_ in group:
            acc=bytearray()
            stream=models[0].stream()
            for u,status,_ in case:
                y=stream.issue(u)
                # Same context keys as the base model for all controls.
                key=p.OPS.index(u)
                for j,(step,) in enumerate(stream._past):
                    extended=key|(step<<(4+5*j))
                    if extended not in models[0].table:
                        break
                    key=extended
                masks=[m.table.get(key,63) for m in models]
                check(y==masks[0] and all(x&y==y for x in masks))
                acc.extend(masks)
                stream.finish(status)
            values.append((acc[-5:] if family.endswith('pair') else acc).hex())
        rows.append((family,name,values))
    check(len(rows)==3668)
    snapshots=[[r.capture_one(record,model) for model in models]
               for record in r.cap.a.ARCH.m.source(r.ROOT)]
    check(len(snapshots)==12 and pins()==pin)
    with DEST.open('xb') as fh:
        fh.write(zlib.compress(json.dumps(dict(pins=pin,rows=rows,r08=snapshots),
            separators=(',',':'),sort_keys=True).encode(),9))
    print(H(DEST.read_bytes()),len(rows),len(snapshots))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture()
