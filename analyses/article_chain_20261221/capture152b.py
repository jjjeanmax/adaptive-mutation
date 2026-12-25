"""Passive two-caller replay using earlier returns only. No phase references."""
from collections import Counter
from decimal import Decimal
from pathlib import Path
import sys

import capture152r as a
from capture152r import HERE, LAB, ref, p, digest, check, save
from phase_request_prefixes import Prefixes


def prefix(records, hidden, model, flip=0):
    """Integer ranks enforce strict order. They do not measure durations."""
    obs = Prefixes(*model)
    answers = []
    stats = Counter()
    seen = 0
    for tick, (kind, item) in enumerate(records):
        if kind=='return':
            index,status = item
            obs.returned(tick,index^flip,status)
        else:
            method,obj,svc,status = item
            ans = obs.begin(tick,method,obj,svc)
            sides = ans.owners
            if flip:
                sides = ((sides & 1)<<1) | ((sides & 2)>>1)
            answers.append((ans.mask,sides,ans.states))
            stats[ans.reason] += 1
            obs.finish(None if hidden[seen] else status)
            seen += 1
    check(seen==len(hidden))
    return answers,dict(stats)


def events(record):
    service,objects = {},{}
    rows = []
    for t,_,e in a.direct(record):
        s = service.setdefault(e['target'],len(service))
        o = objects.setdefault((s,e['path']),len(objects))
        rows.append((Decimal(str(t)),'begin',(e['method'],o,s,e['status'])))
    for c in record['clients']:
        if c['time_s']<record['observation_end_s']:
            rows.append((Decimal(str(c['time_s'])),'return',
                         (ref.ACTORS.index(c['actor']), c['status'])))
    rows.sort(key=lambda r:r[0])
    check(all(u[0]<v[0] for u,v in zip(rows,rows[1:])))
    return [(kind,item) for _,kind,item in rows]


def pins():
    paths = [Path(__file__),HERE/'PLAN152B.md',HERE/'capture152r.py',
             LAB/'phase_request_prefixes.py']
    return dict(a.pins(),**{f.name:digest(f) for f in paths})


def collect(root):
    model = p.models()
    before = pins()
    cases = {}
    for i,record in enumerate(a.archive(root)):
        inputs = events(record)
        n = len(a.direct(record))
        for mode in a.MODES:
            missing = a.gaps(n,mode,i)
            out,stats = prefix(inputs,missing,model)
            check(prefix(inputs,missing,model,1)==(out,stats))
            check(len(out)==n and sum(stats.values())==n)
            check(not set(stats)-{'available','capacity'})
            if mode=='empty':
                check(all(m==63 for m,_,_ in out))
            cases[f'{mode}/{i}'] = (a.sealed(out),stats)
    check(len(cases)==288 and pins()==before)
    return dict(pins=before,cases=cases)


if __name__=='__main__':
    save('sealed152b',collect(Path(sys.argv[1])),sys.argv[2:])
