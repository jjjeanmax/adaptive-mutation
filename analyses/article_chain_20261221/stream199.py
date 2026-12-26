"""Passive integrated replay without any stored estimate as input."""
from pathlib import Path
from time import perf_counter_ns as clock
import sys
import predict199b as profile
from predict199 import p, HERE, check, c, save, digest
from phase_request_task_estimator import TaskEstimator

CONDITIONS = ('true','missing','inverse','absent_code','lost_code','wrong_code')


def pins():
    paths = (Path(__file__),HERE/'PLAN199C.md',p.LAB/'phase_request_task_estimator.py')
    return dict(model=profile.TRAINED,
                **{x.name:digest(x) for x in paths},
                weights={k:digest(HERE/('model'+k+'.json')) for k in ('160','160b','161')},
                limits=list(p.LIMITS))


def consume(tape,estimates,total):
    masks = bytes(est.candidate for est in estimates)
    tape.append(masks)
    for mask in masks:
        total = (67*total+mask)%2147483647
    return total


def replay(raw,groups,lost,table,model,condition):
    check(condition in CONDITIONS)
    observer = TaskEstimator(p.SCOPE,table,*model,p.LIMITS)
    total = faults = 0
    received,rows,times = [],[],[]
    for at,batch in groups:
        t = at+10
        fields = tuple(p.Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j,x,_ in batch)
        start = clock()
        choices = observer.begin(t,fields,complete=True)
        replies = {}
        for (_,item,_),choice in zip(batch,choices,strict=True):
            if choice.question and condition!='missing':
                q = choice.question
                yes = item.query.resource in q.members
                replies[q.hint.request] = p.Answer(q,yes^(condition=='inverse'),t+1)
        answers = observer.issue(t+2,replies,trusted=True)
        issued = clock()
        total = consume(received,answers,total)
        used = clock()
        status = {}
        for j,item,link in batch:
            code = raw[j][2][1]
            if condition=='absent_code' or condition=='lost_code' and lost[j]:
                faults += 1
                continue
            if condition=='wrong_code' and lost[j]:
                faults += 1
                code = 500 if code==200 else 200
            status[item.query.request] = code
        links = tuple(x for _,_,x in batch)
        check(observer.close(links,t+4,status,verified=True) and observer.valid)
        end = clock()
        times.append([issued-start,used-start,end-start])
        rows.extend(answers)
    check(len(raw)==len(rows) and bytes(x.candidate for x in rows)==b''.join(received))
    return dict(columns=[p.coded(x) for x in zip(*rows,strict=True)],
                total=total,faults=faults,times=p.saved.a.c.p.p.coded(times))


def run(root):
    check(digest(HERE/'model199.json')==profile.TRAINED)
    manifest = pins()
    table,model = profile.restore(),p.models()
    records = {}
    for i,rec in enumerate(c.model.b.m.source(root)):
        raw = c.model.b.m.incoming(rec)
        groups = c.r.batches(raw)
        for mode in ('single','bursts'):
            lost = tuple(c.model.b.m.losses(len(raw),mode,i))
            for cond in CONDITIONS:
                records[f'{mode}/{i}/{cond}'] = replay(raw,groups,lost,table,model,cond)
        if i%4==3:
            print(i+1,flush=True)
    check(len(records)==144 and manifest==pins())
    return dict(pins=manifest,records=records)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'stream199.json').exists())
    save('stream199',run(Path(sys.argv[1])),sys.argv[2:])
