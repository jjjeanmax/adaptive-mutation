"""Replay both complete pipelines using only past gaps and request fields."""
from pathlib import Path
import sys
import predict202b as prev
from predict202 import LAB, check, c, digest, HERE, m, save, Hint, archives
from phase_request_read_groups import GroupHistory
from phase_request_read_history import widen
from phase_request_idle_history import IdleHistory

MODES = ('single','bursts')


def pins():
    paths = (Path(__file__),HERE/'PLAN202C.md',LAB/'phase_request_idle_history.py')
    return dict(parent=prev.pins(), **{x.name:digest(x) for x in paths})


def replay(raw, models, lost, split):
    table,prefix,weights = models
    tracker = IdleHistory(split=split)
    prior = GroupHistory()
    owner = m.live.TaskObserver(m.p.SCOPE,table,prefix,*weights,m.p.LIMITS)
    out = []
    for at,batch in c.r.batches(raw):
        t = at+10
        inputs = tuple(Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        state = tracker.begin(t,inputs,complete=True)
        check(state is not None)
        history = prior.begin(t,state.fields,complete=True)
        choices = owner.begin(t,state.fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q:
                replies[q.hint.request] = m.p.Answer(q,x.query.resource in q.members,t+1)
        results = owner.issue(t+2,replies,trusted=True)
        for (j,_,_),result,old,gap in zip(batch,results,history,state.gaps,strict=True):
            check(len(out)==j)
            out.append((result.candidate,widen(result.candidate,old.alternatives()[1]),int(gap)))
        links = tuple(l for _,_,l in batch)
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        mapped = tracker.close(links,status,verified=True)
        check(mapped and prior.close(mapped,status,verified=True) and
              owner.close(mapped,t+4,status,verified=True) and owner.valid)
    check(len(out)==len(raw))
    return out


def freeze(root):
    stamp = pins()
    models = m.engine()
    records = {}
    for i,rec in enumerate(archives.m.source(root)):
        raw = archives.m.incoming(rec)
        for mode in MODES:
            lost = tuple(archives.m.losses(len(raw),mode,i))
            a,z = (replay(raw,models,lost,split) for split in (False,True))
            check(all(x[2]==y[2] for x,y in zip(a,z,strict=True)))
            records[f'{mode}/{i}'] = [m.p.coded(v) for v in zip(
                *((*x,*y[:2]) for x,y in zip(a,z,strict=True)),strict=True)]
        print(i+1,flush=True)
    check(len(records)==24 and pins()==stamp)
    return dict(pins=stamp,records=records)


if __name__ == '__main__':
    save('sealed202c',freeze(Path(sys.argv[1])),sys.argv[2:])
