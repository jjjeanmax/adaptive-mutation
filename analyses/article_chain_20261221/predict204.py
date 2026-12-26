"""Cross-check a candidate from r05 only. No holdout phase in the output path."""
from pathlib import Path
import sys
import predict202c as prior
from predict202c import m, MODES, HERE, LAB, archives, check, c, save, digest, Hint, IdleHistory
from phase_request_prefix import fit
from phase_request_read_start import Signature, StartGuard, Start, features, Evidence

NAMES = ('guard','agree','failed')
CHANNELS = ('true','inverse','absent')


def pins():
    paths = (Path(__file__),HERE/'PLAN204.md',LAB/'phase_request_read_start.py')
    return dict(parent=prior.pins(),**{x.name:digest(x) for x in paths})


def develop(folder):
    samples = {}
    for split,total in (('train',24434),('validation',24428)):
        samples[split] = streams = ([],[])
        n = 0
        for rec in archives.p.partition(folder,split):
            raw,labels,_ = archives.frozen.c.model.w.p.assigned(rec)
            state = Signature()
            for at,batch in c.r.batches(raw):
                fields = tuple(x for _,x,_ in batch)
                starts = state.begin(at,fields,complete=True)
                for (j,_,_),x in zip(batch,starts,strict=True):
                    n+=1
                    for stream,key in zip(streams,features(x),strict=True):
                        if key is not None:
                            stream.append((key,labels[j],rec['family']))
                status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
                check(state.close(tuple(z for _,_,z in batch),status,verified=True))
        check(n==total)
    return [fit(*v) for v in zip(*samples.values(),strict=True)]


def restore(doc):
    return [{Start(tuple(s),tuple(codes)):(tuple(value[0]),tuple(value[1]),value[2]) for (s,codes),value in xs}
            for xs in doc['tables']]


def flag(ev):
    return int(ev.protect)+2*int(ev.agree)+4*int(ev.failed)


def decoded(v):
    check(type(v) is int and 0<=v<=7)
    return Evidence(*(bool(v & k) for k in (1,2,4)))


def replay(raw,models,tables,lost,channel):
    table,prefix,weights = models
    tracker = IdleHistory(split=True)
    guard = StartGuard(tables)
    owner = m.live.TaskObserver(m.p.SCOPE,table,prefix,*weights,m.p.LIMITS)
    out = []
    for at,batch in c.r.batches(raw):
        t = at+10
        inputs = tuple(Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        state = tracker.begin(t,inputs,complete=True)
        check(state is not None)
        evidence = guard.begin(t,state.fields,complete=True)
        choices = owner.begin(t,state.fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q and channel!='absent':
                yes = (x.query.resource in q.members)^(channel=='inverse')
                replies[q.hint.request] = m.p.Answer(q,yes,t+1)
        results = owner.issue(t+2,replies,trusted=True)
        for (j,_,_),result,ev in zip(batch,results,evidence,strict=True):
            check(len(out)==j)
            out.append((result.candidate,flag(ev)))
        links = tuple(l for _,_,l in batch)
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        mapped = tracker.close(links,status,verified=True)
        check(mapped and guard.close(mapped,status,verified=True)
              and owner.close(mapped,t+4,status,verified=True) and owner.valid)
    return out


def legacy(raw,tables):
    guard = StartGuard(tables)
    values = []
    for at,batch in c.r.batches(raw):
        fields = tuple(x for _,x,_ in batch)
        values.extend(map(flag,guard.begin(at,fields,complete=True)))
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        check(guard.close(tuple(l for _,_,l in batch),status,verified=True))
    return m.p.coded(values)


def freeze(folder,root):
    stamp = pins()
    tables = develop(folder)
    data = dict(tables=[sorted(table.items()) for table in tables])
    save('model204',data,[] if (HERE/'model204.json').exists() else ['--write'])
    check(restore(c.read('model204'))==tables)
    models = m.engine()
    records = {}
    for i,rec in enumerate(archives.m.source(root)):
        raw = archives.m.incoming(rec)
        for mode in MODES:
            lost = tuple(archives.m.losses(len(raw),mode,i))
            full,wrong,blank = (replay(raw,models,tables,lost,ch) for ch in CHANNELS)
            check(len(full)==len(raw)==len(wrong)==len(blank))
            check(all(x[1]==y[1]==z[1] for x,y,z in zip(full,wrong,blank,strict=True)))
            rows = [(x[1],x[0],y[0],z[0]) for x,y,z in zip(full,wrong,blank,strict=True)]
            records[f'{mode}/{i}'] = [m.p.coded(v) for v in zip(*rows,strict=True)]
    print('r08b',len(records),flush=True)
    other = {}
    for part in ('test','r06'):
        for i,rec in enumerate(archives.series(folder,root,part)):
            raw = archives.historical_inputs(rec)
            other[f'{part}/{i}'] = legacy(raw,tables)
        print(part,i+1,flush=True)
    check(len(records)==24 and len(other)==252 and pins()==stamp)
    return dict(pins=stamp,model=digest(HERE/'model204.json'),records=records,legacy=other)


if __name__=='__main__':
    check(sys.argv[3:]==['--write'])
    save('sealed204',freeze(*map(Path,sys.argv[1:3])),sys.argv[3:])
