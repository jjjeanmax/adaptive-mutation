"""Negative controls. No endpoints are contacted. No new incidence labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import outside140 as public
from scored144 import trial, p, read, save, digest, check, HERE, PIN
from sequence144 import Sequence, Query, Completion, Witness, clock, f, v


def run(rows,model,copies,gaps,kind):
    s = Sequence(*model)
    missing = iter(gaps)
    services = {}
    objects = {row[1][0]:row[1][2][0] for row in rows}
    statuses = {a[0]:b[1] for _,a,b in rows}
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            svc = services.setdefault(objects[q.request],len(services))
            t = clock()
            out = s.read(s.version,tick,q,Query(*q),t,True,s.base.owner,
                         Query(*q),t,True,svc,svc)
            yield out
        batch = []
        for q,after in calls:
            src,bit = copies.get((q.request,q.before,after,objects[q.request]),(None,None))
            w = None
            if src and kind!='absent':
                if kind=='wrong':
                    other = q._replace(request='a' if q.request!='a' else 'b')
                    w = Witness(other,after,tick,src,bit)
                elif kind=='late':
                    w = Witness(q,after,tick+1,src,bit)
                elif kind=='no_flow' and src=='flow':
                    pass
                elif kind=='no_auth' and src=='auth':
                    pass
                else:
                    check(kind in ('same','no_flow','no_auth'))
                    w = Witness(q,after,tick,src,bit)
            gap = next(missing)
            item = Completion(q,after,200 if gap else statuses[q.request],not gap)
            batch.append((item,w))
        check(s.finish(tick,tuple(batch),complete=True))
    check(next(missing,None) is None)


def update(c,r):
    c['n'] += 1
    c['supported'] += int(r.supported)
    c['checked_active'] += int(r.checked.bit_count()==1 and r.checked!=1)
    c['conditional_active'] += int(r.conditional.bit_count()==1 and r.conditional!=1)
    c['checked_excludes_routine'] += int(not r.checked & 1)
    c['pair_excludes_routine'] += int(not r.pair & 1)
    c['conditional_excludes_routine'] += int(not r.conditional & 1)


def audit(root,folder):
    p.provenance(root)
    check(digest(HERE/'times144.json')==PIN)
    data = read(trial.NAME)
    check(data['pins']==trial.pins())
    model = p.models()
    cases,totals = defaultdict(Counter),Counter()
    for i,r in enumerate(p.m.source(root)):
        rows = p.m.incoming(r)
        copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
        for mode in trial.MODES:
            gaps = list(p.m.losses(len(rows),mode,i)) if mode!='empty' else [True]*len(rows)
            tape = p.unpack(data['batches'][f'256/{mode}/{i}'][1])
            for kind in ('same','absent','wrong','late','no_auth','no_flow'):
                answers = list(run(rows,model,copies,gaps,kind))
                if kind=='same':
                    check([list(a) for a in answers]==[row[1:] for row in tape])
                if kind=='absent':
                    empty = answers
                if kind in ('wrong','late'):
                    check(empty==answers)
                if kind in ('absent','wrong','late','no_auth'):
                    check(not any(a.supported for a in answers))
                for answer in answers:
                    update(cases[f'{mode}/{kind}'],answer)
                    if answer.supported:
                        cases[f'{mode}/{kind}'][f'q{answer.conditional.bit_length()-1}'] += 1
    # Public workload controls use order within each recording, one opaque
    # service, no supplemental bindings. No phase annotation is inferred.
    for key,seq,_,_ in public.cases(folder):
        if key.startswith('ties/'):
            continue
        category = 'agent' if key.startswith('agent/') else 'azure'
        totals[category] += 1
        rows = [(j,(str(j),'s',(0,obj),method),('s',status))
                for j,(method,obj,status) in enumerate(seq)]
        for answer in run(rows,model,{},[s==999 for _,_,s in seq],'absent'):
            check(not answer.supported)
            update(cases['public/'+category],answer)
    check(totals=={'azure':654,'agent':18})
    return dict(pins={x.name:digest(x) for x in
                (Path(__file__),HERE/'sources140.json',HERE/'outside140.py')},
                trace=PIN,public_recordings=totals,results=cases)


if __name__=='__main__':
    save('controls144',audit(*map(Path,sys.argv[1:3])),sys.argv[3:])
