"""Sharp counts for a conditional observation, never used as a live signal."""
from collections import Counter
import json
from pathlib import Path
import sys

import score233c as prior
from score233c import a, check, f, HERE, t, verify_or_write
from phase_request_independent_choice import Decision, Confirmation

DEST = HERE/'score233d.json'


def compare(x, other):
    if not other:
        return 0,x,x,x
    # Symmetry is checked for every request. Time indices only encode order.
    saved = None
    for lane in (0,1):
        pair = (x,other) if lane==0 else (other,x)
        options = []
        for pick in (None,lane,1-lane):
            arm = Decision(*pair,0,3)
            need = arm.request is not None
            options.append(arm.take(2,() if pick is None or not need else
                                    (Confirmation(arm.request,pick,1),)))
        result = int(need),*options
        check(saved is None or saved==result)
        saved = result
    need,union,true,wrong = saved
    check(union==x|other and true==(x if need else union) and wrong==(other if need else union))
    return saved


def count(x,y,bit):
    need,union,true,wrong = compare(x,y)
    return dict(n=1, eligible=int(bool(y)), ask=need, correct=int(true==bit),
        excluded=int(not true&bit), union_correct=int(union==bit),
        union_excluded=int(not union&bit), lost_if_missing=int(true==bit and union!=bit),
        lost_if_wrong=int(true==bit and wrong!=bit), wrong_correct=int(wrong==bit),
        wrong_excluded=int(not wrong&bit), new_excluded=int(bool(true&bit) and not wrong&bit))


def first_break(allowance,available):
    if allowance<0:
        return 0
    return allowance+1 if available>allowance else None


def limits(row):
    n,c,e,k = (row[x] for x in ('n','correct','excluded','ask'))
    check(n>0)
    target = (4*n+4)//5
    cap = n//20
    # An ideal choice only asks to recover true singleton answers. None of
    # those confirmations can introduce an additional exclusion.
    best = max(0,target-row['union_correct'])
    attainable = best<=row['lost_if_missing'] and row['union_excluded']<=cap
    missing = first_break(c-target,row['lost_if_missing'])
    inaccurate = first_break(c-target,row['lost_if_wrong'])
    exclusion = first_break(cap-e,row['new_excluded'])
    sufficient = (None if c<target or e>cap else 0 if missing is None else k-missing+1)
    return dict(target=target,allowed=cap,best=best if attainable else None,
                arbitrary_minimum=sufficient,first_missing=missing,
                first_wrong_correct=inaccurate,first_wrong_exclusion=exclusion)


def totals(rows):
    k = sum(r['ask'] for r in rows)
    d = [limits(r) for r in rows]
    def minimum(field):
        return min((u[field] for u in d if u[field] is not None),default=None)
    m = minimum('first_missing')
    e = minimum('first_wrong_exclusion')
    c = minimum('first_wrong_correct')
    return dict(ask=k,best=sum(u['best'] for u in d) if all(u['best'] is not None for u in d) else None,
                arbitrary_minimum=(None if any(u['arbitrary_minimum'] is None for u in d)
                                   else 0 if m is None else k-m+1),
                first_missing=m, first_wrong_correct=c, first_wrong_exclusion=e)


def audit(root):
    data = prior.load()
    summary = json.loads(prior.DEST.read_bytes())
    check(summary['records']==prior.LOCK and summary['script']==a.c.digest(HERE/'score233c.py'))
    counts = {m:[Counter() for _ in range(6)] for m in prior.cap.z.MODES}
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        for mode,rows in counts.items():
            forecasts = prior.cap.decode(data.pop(f'{i}/{mode}'))
            for (x,_,y,_),ref in zip(forecasts,refs,strict=True):
                q = ref[3]
                rows[q].update(count(x,y,1<<q))
    check(not data)
    stats = {}
    for mode,rows in counts.items():
        g = summary['stats'][mode+'/main']
        for q,r in enumerate(rows):
            p = g[f'q{q}']
            check(all(r[field]==p[field] for field in ('n','eligible','correct',
                                                       'union_correct','union_excluded')))
            check(r['excluded']<=p['excluded'] and r['lost_if_missing']==r['correct']-r['union_correct'])
        stats[mode] = dict(total=totals(rows),phases=[{**r,**limits(r)} for r in rows])
    return dict(script=a.c.digest(Path(__file__)), plan=a.c.digest(HERE/'PLAN233D.md'),
                model=a.c.digest(a.LAB/'phase_request_independent_choice.py'),prior=prior.LOCK,
                stats=stats,observed_confirmation=False,timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
