"""Event-by-event receipt, time cost and phase-level gate for inline work."""
from collections import Counter,defaultdict
from base64 import b64decode
import json
from pathlib import Path
from statistics import median
import sys
import zlib

import live276c as trial
import score276b as previous
from score270b import HERE,a,t,check,reference,groups,strata,bounds

LOCK='b8dfb11144c685de61afd290bbe74025197b01c5bd165cefa1ecbe6f1284e4ca'
DEST=HERE/'score276c.json'
STAGES=('correct','issued','received','strict')
LIMIT=250_000_000


def record(x,previous_row,cut,q):
    check(x[-3]==previous_row[-4] and x[5]==previous_row[4] and x[6]==previous_row[-5])
    common=min(LIMIT,cut,*previous_row[:4],*x[:4])
    tight=min(common,x[13])
    truth=1<<q
    correct=bool(not x[-1] and x[-3]==truth)
    issued=correct and x[9]<tight
    received=issued and x[9]<x[10]<tight
    applied=received and x[-2]==truth and x[12]<tight
    other=previous_row
    prior=bool(other[-1] and other[-2]==truth and other[8]<other[12]
               and other[5]<other[14]<min(common,other[7]))
    return Counter(n=1,correct=int(correct),issued=int(issued),received=int(received),
                   strict=int(applied),previous=int(prior),failed=int(x[-1]),
                   issue_receipt_tie=int(x[9]==x[10]),excluded=int(not x[-3]&truth),
                   used_excluded=int(not x[-2]&truth),
                   gained=int(applied and not prior),lost=int(prior and not applied),
                   slower_than_four=int(x[13]>max(x[:4])),
                   slower_than_split=int(x[13]>max(x[2:4])),
                   work_within_prior_deadlines=int(x[13]<min(cut,*previous_row[:4],LIMIT)))


def clocks(x):
    return dict(issue=x[9],receipt=x[10],registered=x[12],work=x[13],closed=x[14],
                handling=x[12]-x[8],unsplit2=x[0]+x[1],split2=x[2]+x[3],
                added2=2*x[13]-x[2]-x[3],relative_ppm=2_000_000*x[13]//(x[2]+x[3]))


def report(rows):
    return {k:dict(n=len(v),median=median(v),p95=sorted(v)[(95*len(v)-1)//100],total=sum(v))
            for k,v in rows.items()}


def gate(cell,stage):
    return 5*cell[stage]>=4*cell['n'] and 20*max(cell['excluded'],cell['used_excluded'])<=cell['n']


def score(root):
    check(a.c.digest(trial.DEST)==LOCK and trial.LAST==previous.LOCK)
    doc=json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(doc['pins']==trial.pins() and doc['original_delivery'] is doc['corporate'] is None)
    check(doc['binary']==previous.evaluator_base().read()['binary'])
    refs=[reference(r) for r in a.ARCH.m.source(root)]
    data=defaultdict(lambda:defaultdict(Counter))
    delays=defaultdict(lambda:defaultdict(list))
    full=defaultdict(Counter)
    details={}
    pairs=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    seen=set()
    for i,mode,size,prior,_,cuts in previous.batches():
        key=f'{mode}/{size}'
        tag=f'{i}/{key}'
        first=groups(refs[i])[1]
        rows=trial.unpack(doc['runs'].pop(tag))
        cells=[Counter() for q in range(6)]
        measured=[]
        for j,(x,b,p,v) in enumerate(zip(rows,prior,cuts,refs[i],strict=True)):
            check(x[5]==j+1 and x[6]*4==size and x[4] not in seen)
            seen.add(x[4])
            q=v[3]
            event=record(x,b,p,q)
            measured.append(event)
            cells[q].update(event)
            for label in ('all',f'q{q}','first' if j in first else 'later'):
                data[key][label].update(event)
            for name,val in clocks(x).items():
                delays[key][name].append(val)
        if all(cells):
            details[tag]=cells
            full[key]['n']+=1
            for stage in STAGES+('previous',):
                full[key][stage]+=int(all(gate(row,stage) for row in cells))
        for (q,_,_),(left,right) in strata(refs[i],'inside').items():
            if left and right:
                for stage in STAGES:
                    count=bounds(*([bool(measured[j][stage]) for j in side] for side in (left,right)))
                    for part in ('all',f'q{q}'):
                        pairs[key][part][stage].update(count)
    check(not doc['runs'] and seen==set(range(1,24353)) and len(data)==4)
    for k,agg in data.items():
        check(full[k]['n']==4 and agg['all']['n']==6088 and agg['first']['n']==93)
        check(pairs[k]['q3']['strict']['pairs']==3 and pairs[k]['all']['strict']['pairs']==524)
        for v in agg.values():
            check(v['strict']==v['previous']+v['gained']-v['lost'])
            check(v['strict']<=v['received']<=v['issued']<=v['correct']<=v['n'])
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),calls=data,passes=full,
                runs=details,pairs=pairs,clocks={k:report(v) for k,v in delays.items()},
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
