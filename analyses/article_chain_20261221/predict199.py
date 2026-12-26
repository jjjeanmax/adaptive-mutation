"""Estimate from history only. Freeze before matching to phase labels."""
from collections import Counter
from pathlib import Path
import sys
import predict198b as base
import score198b as b
from score198 import SEAL, project, unpack
from predict198b import archives, p, HERE, check, c, digest, save
from phase_request_service_history import History, fit, select, NAMES

PARTS = ('r08b','test','r06')


def pins():
    paths = (Path(__file__),HERE/'PLAN199.md',p.LAB/'phase_request_service_history.py',
             HERE/'score198.py', HERE/'score198b.py', HERE/'sealed198.json',
             HERE/'sealed198b.json', HERE/'sealed197b.json')
    check(digest(paths[-3])==SEAL and digest(paths[-2])==b.SEAL
          and digest(paths[-1])==base.plan.BASE)
    return dict(parent=base.pins(), **{x.name:digest(x) for x in paths})


def contexts(raw,lost):
    history = History()
    for at,batch in c.r.batches(raw):
        fields = tuple(p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        yield from history.begin(at,fields,complete=True)
        status = {x.query.request:raw[j][2][1] for j,x,_ in batch}
        check(history.close(tuple(link for _,_,link in batch),status,verified=True))


def develop(folder):
    totals = Counter()
    def examples(split):
        for run in archives.p.partition(folder,split):
            raw,labels,_ = archives.frozen.c.model.w.p.assigned(run)
            totals[split]+=len(raw)
            for ctx,q in zip(contexts(raw,[False]*len(raw)),labels,strict=True):
                yield ctx,q,run['family']
    table = fit(examples('train'),examples('validation'))
    check(totals=={'train':24434,'validation':24428})
    return dict(counts=totals,rows=sorted(table.items()))


def baseline():
    old, r, other = (c.read(k) for k in ('sealed197b','sealed198','sealed198b'))
    check(r['pins']==base.plan.pins() and other['pins']==base.pins())
    check(old['pins']==base.plan.prior.pins())
    out = {}
    for part in PARTS:
        for i in range({'r08b':12,'test':36,'r06':216}[part]):
            for mode in ('single','bursts'):
                k = f'{mode}/{i}'
                path = part+'/'+k
                if part=='r08b':
                    flags = r['records'].pop(k)['arms']
                    bits = flags['eligible']
                    check(flags['paired']==bits)
                    row = old['records'].pop(k)
                else:
                    row = other['records'].pop(path)
                    bits = row['eligible']
                a,bits2 = (unpack({'masks':v},len(bits)) for v in row['columns'])
                out[path] = tuple(project(a,bits2,bits))
    check(not old['records'] and not r['records'] and not other['records'])
    return out


def forecast(table,raw,lost,previous):
    results = []
    for j,(ctx,(x,y)) in enumerate(zip(contexts(raw,lost),previous,strict=True)):
        if x==y==63:
            estimates = select(table,ctx)
            if min(estimates)!=63:
                results.append((j,*estimates,int(ctx.distance>14)))
    return results


def freeze(folder,root,training):
    profile = pins()
    table = dict(training['rows'])
    prev = baseline()
    records = {}
    for part in PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            raw = archives.m.incoming(rec) if part=='r08b' else archives.historical_inputs(rec)
            for mode in ('single','bursts'):
                group = f'{part}/{mode}/{i}'
                lost = tuple(archives.m.losses(len(raw),mode,i))
                records[group] = forecast(table,raw,lost,prev.pop(group))
        print(part,i+1,flush=True)
    check(not prev and len(records)==528 and profile==pins())
    return dict(pins=profile,model=digest(HERE/'model199.json'),records=records,names=NAMES)


if __name__ == '__main__':
    folder,root = map(Path,sys.argv[1:3])
    training = develop(folder)
    save('model199',training,sys.argv[3:])
    save('sealed199',freeze(folder,root,training),sys.argv[3:])
