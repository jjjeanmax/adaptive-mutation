"""Retrospective ceiling for immediate dispatch at the leading position only."""
from collections import Counter
import sys
from pathlib import Path

import score238 as s
from score238 import HERE, a, f, v, g, check, verify_or_write

DEST = HERE/'window238.json'


def window(stamp, control, d, r):
    before = min(r.used, control)
    if not stamp < control <= d.chosen:
        return None
    if max(stamp,d.arrived) >= before or r.done >= g.LIMIT:
        return 'no_room'
    if any(stamp <= t < before for t in (r.probe1, r.probe2)):
        return 'possible'
    return 'no_probe'


def audit(root):
    records = s.load()
    summary = {}
    detail = {}
    for i,rec in enumerate(f.m.source(root)):
        refs = v.t.prior.reference(rec)
        for mode in s.MODES:
            for repeat in range(2):
                for size in s.SIZES:
                    key = f'{mode}/{repeat}/{size}'
                    section = f'{i}/{key}/'
                    controls = []
                    for arm in s.ARMS[:4]:
                        (log,_),finish,marks = records.pop(section+arm)
                        check(finish is marks is None)
                        controls.append([v.Row(*r).used for _,entries in log for r in entries])
                    control = list(map(min,*controls))
                    records.pop(section+'signal/base')
                    (log,_),_,marks = records.pop(section+'signal/direct')
                    out = summary.setdefault(key,Counter())
                    j = 0
                    for (header, entries),stamp in zip(log,marks,strict=True):
                        d = v.Head(*header)
                        n = len(entries)
                        for pos, entry in enumerate(entries):
                            r = v.Row(*entry)
                            q = refs[j][3]
                            correct = r.sent_main == 1 << q
                            t = control[j]
                            leader = pos == (n-1 if repeat else 0)
                            if correct and n>1 and leader:
                                out['correct'] += 1
                                event = window(stamp, t, d, r)
                                if event:
                                    out[event] += 1
                            if i==11 and q==5 and correct:
                                z = detail.setdefault(key, Counter())
                                good = r.hit and r.selected < min(r.used,t) and r.done < g.LIMIT
                                z.update(correct=1, good=int(bool(good)))
                                if not good:
                                    z.update(no_hit=int(not r.hit), single=int(n==1),
                                             released_before_arrival=int(d.released<d.arrived),
                                             first_attempt_late=int(r.probe1>=t))
                            j += 1
                    check(j==len(control)==len(refs))
    check(not records)
    values = s.json.loads(s.DEST.read_bytes())['stats']
    for key,out in summary.items():
        mode,repeat,size = key.split('/')
        leader = values[f'{mode}/{size}/{repeat}/direct/main']['leading']
        check(out['correct']==leader['correct'])
        check(sum(out[t] for t in ('no_room','possible','no_probe'))==leader['wait_cross'])
    return dict(records=s.LOCK, script=a.c.digest(Path(__file__)), leading=summary,
                run11_q5=detail, live_effect=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
