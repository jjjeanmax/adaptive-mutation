"""Freeze passive paired outputs before any test phase references are attached."""
from collections import Counter
from pathlib import Path
import sys
import predict207 as prior
import score207b as ordinary
from capture209 import t, p, v, digest, check, HERE
from phase_request_history import LIMIT
from phase_request_routine_history import window, fit, ConditionalStream, Comparison, DEPTH

ARCH = v.p.archives
SCOPE = v.m.p.SCOPE
COUNTS = dict(r08b=6088, test=24355, r06=168686)


def pins():
    paths = (Path(__file__), HERE/'PLAN211.md', HERE/'score207.py', HERE/'score207b.py',
             p.LAB/'phase_request_routine_history.py', p.LAB/'phase_request_prepared_stream.py')
    return dict(parent=prior.pins(), archive={k:list(r) for k,r in ARCH.p.ref.ARCHIVES.items()}, rows=ordinary.prior.SEAL,
                routine=ordinary.prior.LIVE, holdout=ordinary.LIVE,
                **{f.name:digest(f) for f in paths})


def stable(raw, cuts):
    """The r05 development caller mapping is fixed, status observed on closure."""
    histories = {}
    last = -1
    for j,(at,(_,lane,(svc,_),method),(after,code)) in enumerate(raw):
        check(lane==after and last<at)
        last = at
        if j in cuts:
            histories.clear()
        then, tail = histories.get(lane,(at,()))
        if at-then>LIMIT:
            tail = ()
        yield window(method,svc,tail)
        histories[lane] = at, (*tail,(method,code,svc))[-DEPTH:]


def controls():
    check(digest(HERE/'live207.json')==ordinary.prior.LIVE)
    rows = p.c.read('live207')['rows']
    ordinary.prior.controls(rows)
    for (name,fault,log,_,_) in rows:
        if fault=='visible':
            raw = [(at,(str(i),'line',(svc,path),m),('line',200))
                   for i,((svc,m,path),(at,*_)) in enumerate(
                       zip(ordinary.l.base.requests(name),log,strict=True))]
            yield from stable(raw,set())


def develop(folder):
    totals = Counter()
    def cases(split):
        for rec in ARCH.p.partition(folder,split):
            raw,cuts = prior.legacy(rec)
            same,labels,_ = ARCH.frozen.c.model.w.p.assigned(rec)
            check(same==raw)
            totals[split] += len(raw)
            for key, label in zip(stable(raw,cuts),labels,strict=True):
                yield key,label,rec['family']
    result = fit(cases('train'),cases('validation'),controls())
    check(totals=={'train':24434,'validation':24428})
    return result


def feed(models,table,lost,case):
    f = p.Feed(models,lost,case)
    f.stream = ConditionalStream(SCOPE,*models,table=table)
    return f


def replay(models,table,data,lost,case,cuts):
    raw,groups,times,receipts = data
    rows = []
    for at,batch in groups:
        j = batch[0][0]
        if j==0 or j in cuts:
            f = feed(models,table,lost,case)
        tick = at+10
        check(all(times[k]==times[j] for k,_,_ in batch))
        answers = f.estimate(tick,times[j],batch)
        out = f.stream.comparisons
        check(all(z.conditional==x[2] for z,x in zip(out,answers,strict=True)))
        rows.extend(out)
        f.finish(tick,batch,raw,receipts)
    check(len(rows)==len(raw))
    return rows


def single_source(raw):
    groups = p.c.r.batches(raw)
    stamps = [at for at,_,_ in raw]
    # Simulate the recorded single response as available before the next
    # observation. No latency or source independence is inferred here.
    receipts = {rid:p.Completed(SCOPE,rid,lane,after,status,at)
                for at,(rid,lane,_,_),(after,status) in raw}
    return raw,groups,stamps,receipts


def local(models,table):
    check(digest(HERE/'live207b.json')==ordinary.LIVE)
    data = p.c.read('live207b')
    check(data['pins']==ordinary.l.pins())
    ordinary.grade(data['rows'])
    chunks = []
    for job,(calls,_) in zip(ordinary.l.design(),data['rows'],strict=True):
        seq = ordinary.l.inputs(job[3])
        raw = [(row[2],(str(i),'line',(svc,path),m),('line',200))
               for i,((svc,m,path),row) in enumerate(zip(seq,calls,strict=True))]
        out = replay(models,table,single_source(raw),(False,)*len(raw),'pair',set())
        check(all(r.baseline==x[5][0] for r,x in zip(out,calls,strict=True)))
        chunks.append(out[-24:])
    # Common shape of the ordinary sums. No assertion about unrecorded clocks.
    raw = [(10000*(i+1),(str(i),'line',(0,i),'POST' if i==16 else 'GET'),('line',200))
           for i in range(17)]
    example = replay(models,table,single_source(raw),(False,)*17,'pair',set())[-1]
    check(len(chunks)==48 and example.baseline==16)
    return dict(post=t.coded(chunks), shape=example)


def freeze(folder,root):
    stamp = pins()
    models,table = p.build(),develop(folder)
    base = ordinary.prior.verified()[0]
    support = sorted(table.items())
    print('development',len(support),flush=True)
    jobs = {}
    controls_out = local(models,table)
    totals = Counter()
    for part in prior.PARTS:
        for i,rec in enumerate(ARCH.series(folder,root,part)):
            if part=='r08b':
                data,cuts = p.source(rec),set()
            else:
                raw,cuts = prior.legacy(rec)
                data = single_source(raw)
                check(cuts <= {g[0][0] for _,g in data[1]} | {len(raw)})
            n = len(data[0])
            totals[part] += n
            for mode in v.MODES:
                lost = tuple(ARCH.m.losses(n,mode,i))
                for case in prior.CASES if part=='r08b' else ('pair',):
                    tag = f'{part}/{mode}/{i}/{case}'
                    out = replay(models,table,data,lost,case,cuts)
                    cols = prior.columns(out)
                    check(cols[0]==base.pop(tag)[0])
                    jobs[tag] = cols
            if (i+1)%24==0 or (i==11 and part=='r08b'):
                print(part,i+1,flush=True)
    check(totals==COUNTS and not base and len(jobs)==648 and pins()==stamp)
    return dict(pins=stamp, fields=Comparison._fields, table=support, jobs=jobs, local=controls_out)


if __name__=='__main__':
    t.save('sealed211',freeze(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
