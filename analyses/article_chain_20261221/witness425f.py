"""What must survive the loss of the most recent complete observation?

Offline sensitivity on a fixed population. The point comparator is
trained on the training partitions alone. Bounds use test labels.
"""
from collections import defaultdict
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from support425e import observations,training,decide,require,c


def views(past):
    core=tuple(past[-3:-1])
    op,status=past[-1]
    yield 'missing',core
    yield 'depth4',tuple(past[-4:-1])
    yield 'depth5',tuple(past[-5:-1])
    yield 'depth6',tuple(past[-6:-1])
    yield 'depth8',tuple(past[-8:-1])
    yield 'type',(core,op)
    yield 'code',(core,status)
    yield 'success',(core,200<=status<300)
    yield 'class',(core,status//100)
    yield 'complete',(core,op,status)


def collect(lines, projection=views):
    buckets=defaultdict(lambda:defaultdict(lambda:[0]*12))
    for line in lines:
        past=[]
        for i,(op,code,q,change) in enumerate(line):
            if i>=3:
                for kind,v in projection(past):
                    row=buckets[kind][v,op]
                    row[q]+=1
                    row[q+6]+=change
            past.append((op,code))
    return buckets


def compare(projection=views):
    fit=collect(training(),projection)
    test=collect(observations(False),projection)
    prev=json.loads((HERE/'support425e.json').read_bytes())
    doc={}
    for kind,groups in test.items():
        totals=[sum(col) for col in zip(*groups.values(),strict=True)]
        hits=[0]*12
        bad=[0]*12
        for key,row in groups.items():
            votes=fit[kind].get(key)
            if votes:
                selected=max(range(6),key=votes.__getitem__)
                for j,v in enumerate(row):
                    (hits if j%6==selected else bad)[j]+=v
        oracle=decide(list(groups.values()),'both')
        require(oracle['totals']==totals==prev['001']['feasibility']['totals'])
        if kind in ('complete','missing'):
            base=prev['000' if kind=='complete' else '001']
            require(oracle['feasible']==base['feasibility']['feasible'])
            for offset,scope in [(0,'all'),(6,'switch')]:
                require(sum(hits[offset:offset+6])==base['point'][scope+'_hit'])
                require(sum(bad[offset:offset+6])==base['point'][scope+'_excluded'])
        passed=[5*h>=4*n and 20*e<=n for n,h,e in zip(totals,hits,bad,strict=True)]
        doc[kind]=dict(groups=len(groups),exact=hits,excluded=bad,passed=passed,oracle=oracle)
        print(kind,oracle['feasible'],sum(passed),sum(hits[:6]),sum(bad[:6]),
              sum(hits[6:]),sum(bad[6:]),hits[3],[i for i,v in enumerate(passed) if not v])
    return doc


if __name__=='__main__':
    c.verify_or_write('witness425f.json',compare())
