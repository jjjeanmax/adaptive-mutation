"""Materialize earlier status evidence at each actual intake, then replay.

The projection contains no labels or current outcomes. Replaying a prefix
without future completions must not change any estimate in that prefix.
"""
from collections import Counter
from pathlib import Path
import sys
import predict204b as prev
from predict204b import p, live, m, c, check, HERE, LAB, MODES, digest, save, Completed, clock, UNIT
from phase_request_pending_codes import PendingCodes

SEAL = '935545d1300bd0a046e9bf144d892211f5b498c45d9ac8ba6d951e4966e8d544'
CASES = ('pair','wait1','checked','shared')


def pins():
    paths = (Path(__file__),HERE/'PLAN204C.md',LAB/'phase_request_pending_codes.py')
    check(digest(HERE/'sealed204b.json')==SEAL)
    return dict(parent=prev.pins(),prior=SEAL,**{x.name:digest(x) for x in paths})


def releases(raw,groups,receipts,stamps,lost,case):
    pending = PendingCodes(m.p.SCOPE)
    evidence = {}
    marked = set()
    seen = Counter()
    for _,batch in groups:
        t = stamps[batch[0][0]]
        check(all(stamps[j]==t for j,_,_ in batch))
        closed = pending.begin(t,tuple(x.query.before for _,x,_ in batch))
        check(closed is not None)
        for event in closed:
            rid = event.request
            other = receipts.get(rid)
            code = prev.accepted(event,other,t,case,rid in marked) if other else None
            if code is not None:
                check(rid not in evidence)
                evidence[rid] = code
            seen.update(n=1,marked=int(rid in marked),retained=int(code is not None),
                        incorrect=int(code is not None and code!=event.code))
        rows = []
        for j,x,l in batch:
            rid = x.query.request
            if lost[j]:
                marked.add(rid)
            rows.append(Completed(m.p.SCOPE,rid,x.query.before,l.after,raw[j][2][1],t))
        check(pending.finish(tuple(rows),verified=True))
    return evidence,seen


def replay(raw,groups,lost,models,tables,evidence):
    # Offline evaluation: a code is attached to its completed event only
    # when the next user of this state could already access that code.
    # No consumer from another lineage may observe that state.
    table,prefix,weights = models
    tracker = p.IdleHistory(split=True)
    guard = p.StartGuard(tables)
    owner = m.live.TaskObserver(m.p.SCOPE,table,prefix,*weights,m.p.LIMITS)
    out = []
    for at,batch in groups:
        t = at+10
        inputs = tuple(p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        state = tracker.begin(t,inputs,complete=True)
        check(state is not None)
        proof = guard.begin(t,state.fields,complete=True)
        choices = owner.begin(t,state.fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q:
                replies[q.hint.request] = m.p.Answer(q,x.query.resource in q.members,t+1)
        results = owner.issue(t+2,replies,trusted=True)
        for (j,_,_),result,ev in zip(batch,results,proof,strict=True):
            check(len(out)==j)
            out.append((result.candidate,p.flag(ev)))
        links = tuple(l for _,_,l in batch)
        codes = {l.request:evidence[l.request] for l in links if l.request in evidence}
        mapped = tracker.close(links,codes,verified=True)
        check(mapped and guard.close(mapped,codes,verified=True)
              and owner.close(mapped,t+4,codes,verified=True) and owner.valid)
    return out


def freeze(root):
    stamp = pins()
    models = m.engine()
    tables = p.restore(c.read('model204'))
    jobs = {}
    prefixes = Counter()
    for i,rec in enumerate(p.archives.m.source(root)):
        raw = p.archives.m.incoming(rec)
        stamps = [clock(e['received_s']) for e in rec['events'] if e['source']=='http'
                  and e['target']!='peer' and e['received_s']<24]
        check(len(stamps)==len(raw) and stamps==sorted(stamps))
        groups = c.r.batches(raw)
        receipts = prev.records(rec)
        half = groups[:len(groups)//2]
        stop = half[-1][1][-1][0]+1
        known = {k:v for k,v in receipts.items() if v.arrived<stamps[stop-1]}
        for mode in MODES:
            lost = tuple(p.archives.m.losses(len(raw),mode,i))
            for case in CASES:
                codes,stats = releases(raw,groups,receipts,stamps,lost,case)
                out = replay(raw,groups,lost,models,tables,codes)
                early,_ = releases(raw[:stop],half,known,stamps[:stop],lost[:stop],case)
                prefix = replay(raw[:stop],half,lost[:stop],models,tables,early)
                check(len(prefix)==stop and prefix==out[:stop])
                prefixes.update(trials=1,forecasts=stop)
                jobs[f'{mode}/{i}/{case}'] = [[m.p.coded(v) for v in zip(*out,strict=True)],stats]
        print(i+1,flush=True)
    check(len(jobs)==96 and pins()==stamp)
    return dict(pins=stamp,prefixes=prefixes,jobs=jobs)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'])
    save('sealed204c',freeze(Path(sys.argv[1])),sys.argv[2:])
