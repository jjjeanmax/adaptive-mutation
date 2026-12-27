"""Retrospective decomposition of 249, no retiming of the recorded runs."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import score249 as s
from live249 import HERE, MODES, SIZES, GAP, check, digest

OUT = HERE/'budget249.json'
STAGES = ('other', 'receipt_late', 'work_late', 'check_late', 'tie', 'confirmed')


def classify(record, limit, bit):
    sent, row = record
    _,a,_,_,_,begin,ready,checked,use,done,hold,mask,_,_ = row
    check(0 < sent <= begin <= ready <= checked <= use <= done and limit > 0)
    eligible = hold and mask == bit and 0 < sent < use and done < GAP
    check(not eligible or a == bit)
    if not eligible:
        stage = 'other'
    elif sent >= limit:
        stage = 'receipt_late'
    elif ready >= limit:
        stage = 'work_late'
    elif checked >= limit:
        stage = 'check_late'
    elif not sent < checked < use < done:
        stage = 'tie'
    else:
        stage = 'confirmed'
    counts = Counter(n=1, strict=int(eligible and sent < limit),
                     free_checks=int(eligible and ready < limit),
                     no_entry=int(eligible and checked-sent < limit),
                     no_prework=int(eligible and checked-begin < limit),
                     work_only=int(eligible and ready-begin < limit))
    counts.update([stage])
    return counts, ((max(0,sent-limit+1),max(0,checked-limit+1)) if eligible else None)


def summarize(rows, original):
    counts = Counter({k:0 for k in STAGES})
    leads = []
    for c, lead in rows:
        counts.update(c)
        if lead is not None:
            leads.append(lead)
    check(sum(counts[k] for k in STAGES)==counts['n'])
    check(all(counts[k]==original[k] for k in ('n','strict','confirmed')))
    k = (4*counts['n']+4)//5
    counts.update(target=k,deficit=max(0,k-counts['strict']))
    for i,tag in enumerate(('receipt','check')):
        counts[tag+'_advance_ns'] = sorted(d[i] for d in leads)[k-1] if len(leads)>=k else None
    return dict(counts)


def audit(root):
    data = s.sealed()['records']
    past = s.s.load()['records']
    scores = json.loads(s.OUT.read_bytes())
    check(scores['records']==digest(s.x.OUT) and scores['prior']==digest(s.x.u.OUT))
    rows = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(s.x.u.h.old.h.f.m.source(root)):
        refs = s.s.r.old.reference(rec)
        for mode in MODES:
            for rev in range(2):
                for size in SIZES:
                    tag = f'{mode}/{rev}/{size}/scoped'
                    key = f'{i}/{mode}/{rev}/{size}/'
                    trace = data[key+'scoped'][0]
                    old = s.historical(past,key,[group[2] for group in trace])
                    local = [[r[8] for _,_,g in data[key+arm][0] for r in g]
                             for arm in ('plain','split')]
                    limits = list(map(min,zip(old,*local,strict=True)))
                    j = 0
                    for sent,_,group in trace:
                        for row in group:
                            q = refs[j][3]
                            item = classify((sent,row),limits[j],1<<q)
                            rows[tag]['all'].append(item)
                            rows[tag][f'q{q}'].append(item)
                            j += 1
                    check(j==len(limits)==len(refs))
    out = {}
    check(len(rows)==8)
    for tag, parts in rows.items():
        by = {k:summarize(v,scores['timing'][tag][k]) for k,v in parts.items()}
        phases = [by[f'q{q}'] for q in range(6)]
        by['per_phase'] = {k:sum(p[k] for p in phases) for k in ('target','deficit')}
        for k in ('receipt_advance_ns','check_advance_ns'):
            by['per_phase'][k] = None if any(p[k] is None for p in phases) else max(p[k] for p in phases)
        out[tag] = by
    return dict(timing=out, source=digest(s.OUT), retrospective=True)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
