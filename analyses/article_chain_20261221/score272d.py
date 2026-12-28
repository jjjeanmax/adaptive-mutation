"""Audit 272D on the unchanged closed archive and the earlier routine controls."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture272d as live
import score267b as prev
from capture272d import ARMS, HERE, a, check, verify_or_write

LOCK = '5b6b77c0fa0ff601b911a3c8453072d226e3add7d61ddf4b2cc47b410945ab95'
DEST = HERE/'score272d.json'


def totals(rows):
    reports = {}
    for arm,masks in zip(ARMS,zip(*(r[:-1] for r in rows),strict=True),strict=True):
        reports[arm] = Counter(n=len(masks),correct=masks.count(1),
                                excluded=sum(not (m&1) for m in masks),
                                added=sum(x.baseline!=m for x,m in zip(rows,masks,strict=True)))
    return reports


def score(root):
    check(a.c.digest(live.DEST)==LOCK and a.c.digest(live.previous.DEST)==live.LOCK)
    saved=json.loads(live.DEST.read_bytes())
    original=json.loads(live.previous.DEST.read_bytes())
    check(saved['pins']==live.pins() and tuple(saved['arms'])==ARMS)
    old=json.loads((HERE/'score271a.json').read_bytes())
    support=defaultdict(Counter)
    ordinary={}
    for tag in tuple(saved['normal']):
        rows=live.unpack(saved['normal'].pop(tag),original['normal'].pop(tag))
        check(len(rows)==675)
        ordinary[tag]=totals(rows)
    check(len(ordinary)==20 and not original['normal'])
    summary=defaultdict(Counter)
    counterexample=defaultdict(Counter)
    modes=live.base.MODES
    counts={k:defaultdict(Counter) for k in modes}
    passed={k:Counter() for k in modes}
    prev.order.provenance(root)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs,tags=prev.reference(rec),prev.order.ordering(rec)
        pairs,first=prev.groups(refs)
        labels=prev.phases(refs,tags,'primary')
        cache={}
        for k in modes:
            tag=f'{i}/{k}'
            nominees=live.previous.unpack(original['records'][tag])
            rows=live.unpack(saved['records'].pop(tag),original['records'].pop(tag))
            support[k].update(n=sum(bool(r.support) for r in nominees),
                              available=sum(r.available for r in rows))
            base=tuple(r.baseline for r in rows)
            check(len(rows)==len(refs))
            for arm,values in zip(ARMS,zip(*(r[:-1] for r in rows),strict=True),strict=True):
                key=base,values
                if key not in cache:
                    cache[key]=prev.summarize(refs,labels,tags,values,base,pairs,first)
                cells,ok=cache[key]
                for name,c in cells.items():
                    counts[k][name+'/'+arm].update(c)
                if ok is not None:
                    passed[k][arm]+=int(ok)
                    if arm=='baseline':
                        passed[k]['full']+=1
                # A feasibility test only. Keep the candidate's inputs and give
                # the same eligible chain a routine purpose, with no new facts.
                if k=='clean':
                    for r,m in zip(nominees,values,strict=True):
                        if r.support:
                            counterexample[arm].update(n=1,excluded=int(not m&1),correct=int(m==1))
                    for j,mask in enumerate(values):
                        if base[j]!=mask:
                            summary[arm].update(changed_at_transition=int(bool(refs[j][5])))
    check(not saved['records'] and not original['records'] and i==11)
    for k,data in counts.items():
        check(passed[k]['full']==4)
        for arm in ARMS:
            c=data['all/'+arm]
            check(c['n']==6088 and c['window']==400)
            check(data['q03/'+arm]['n']==3 and data['pairs/'+arm]['n']==524)
            check(data['first/'+arm]['n']==93)
            if arm in ('baseline','risk'):
                check(c==old['counts'][k]['all/'+arm])
                check(passed[k][arm]==old['passed'][k][arm])
            summary[arm].update(c)
            summary[arm].update(passed=passed[k][arm],full_pairs=int(data['q03/'+arm]['correct']==3),
                                pairs=data['q03/'+arm]['correct'])
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),reference=a.c.digest(Path(prev.__file__)),
                counts=counts,passed=passed,summary=summary,ordinary=ordinary,
                support=support,hypothetical=counterexample,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
