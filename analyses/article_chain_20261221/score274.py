"""Join the sealed two-line hypotheses to primary labels at the original cut."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
import json
from unittest.mock import patch

import capture274 as c
import score267b as previous
from capture274 import a, check, HERE, NAMES, verify_or_write

LOCK='70f34e119db7c695a22f5ab74311223ec477d241921b7b36a258c499e0ce14ea'
DEST=HERE/'score274.json'
simple=previous.measure


def measure(totals,mask,old,q,window=False):
    if mask==old or mask==8 and old==25:
        simple(totals,mask,old,q,window)
        return
    check(mask==old|1)
    bit=1<<q
    simple(totals,mask,mask,q,window)
    totals.update(changed=1,lost=int(old==bit),gained=int(mask==bit),
                  gain_with_window=int(mask==bit and window),
                  recovered=int(not old&bit and mask&bit!=0))


@patch.object(previous,'measure',measure)
def score(root):
    check(a.c.digest(c.DEST)==LOCK)
    data=json.loads(c.DEST.read_bytes())
    original=json.loads(c.previous.DEST.read_bytes())
    check(data['pins']==c.pins() and tuple(data['arms'])==NAMES)
    previous.order.provenance(root)
    modes=c.base.MODES
    counts={k:defaultdict(Counter) for k in modes}
    gates={k:Counter() for k in modes}
    affected={name:Counter() for name in NAMES}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs,tags=previous.reference(rec),previous.order.ordering(rec)
        pairs,first=previous.groups(refs)
        labels=previous.phases(refs,tags,'primary')
        cache={}
        for k in modes:
            key=f'{i}/{k}'
            rows=c.unpack(data['records'].pop(key),original['records'].pop(key))
            base=tuple(x.original for x in rows)
            check(len(rows)==len(refs))
            for name,masks in zip(NAMES,zip(*(r[:-1] for r in rows),strict=True),strict=True):
                key=base,masks
                if key not in cache:
                    cache[key]=previous.summarize(refs,labels,tags,masks,base,pairs,first)
                cells,ok=cache[key]
                for tag,part in cells.items():
                    counts[k][tag+'/'+name].update(part)
                if ok is not None:
                    gates[k][name]+=int(ok)
                    if name=='original':
                        gates[k]['full']+=1
                for j,(b,y) in enumerate(zip(base,masks,strict=True)):
                    if y!=b:
                        affected[name][i,j]+=1
    check(not data['records'] and not original['records'] and len(modes)==49)
    for k in modes:
        check(gates[k]['full']==4)
        for arm in NAMES:
            for tag,n in [('all',6088),('first',93),('q03',3),('pairs',524)]:
                t=counts[k][tag+'/'+arm]
                b=counts[k][tag+'/original']
                check(t['n']==n and t['correct']==b['correct']+t['gained']-t['lost'])
                check(t['excluded']==b['excluded']+t['new_exclusions']-t['recovered'])
    effects={name:dict(unique=len(part),projections=sum(part.values()),
                       gains_q03=Counter(str(counts[k]['q03/'+name]['gained']) for k in modes),
                       pass_count=sum(gates[k][name]==4 for k in modes)) for name,part in affected.items()}
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),measures=counts,gates=gates,
                repeat=effects,corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
