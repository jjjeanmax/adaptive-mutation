"""Freeze supported prefixes before comparing them to the task references."""
from pathlib import Path
import sys
import score199b as parent
from score199 import HERE, c, check, digest, archives, PARTS, save, apply
from phase_request_prefix import PrefixHistory, fit, support, refine, ALL

NAMES = ('prefix','continuous','service','forced')


def pins():
    paths = (Path(__file__),HERE/'PLAN200.md',parent.p.p.p.LAB/'phase_request_prefix.py')
    check(digest(HERE/'sealed199b.json')==parent.SEAL)
    return dict(parent=parent.p.pins(),prior=parent.SEAL,**{x.name:digest(x) for x in paths})


def baseline():
    old = parent.p.p.baseline()
    doc = c.read('sealed199b')
    check(doc['pins']==parent.p.pins() and tuple(doc['names'])==parent.NAMES)
    for k in old:
        rows = [(*v,63,0) for v in doc['records'].pop(k)]
        old[k] = apply(old[k],rows,2)
    check(not doc['records'])
    return old


def contexts(raw,*,missing=False):
    live = PrefixHistory()
    full = PrefixHistory(reset=False)
    for t,batch in c.r.batches(raw):
        fields = tuple(field for _,field,_ in batch)
        a,b = (h.begin(t,fields,complete=True) for h in (live,full))
        for (j,_,_),x,y in zip(batch,a,b,strict=True):
            yield j,(x,y,x.without_codes() if x else None)
        links = tuple(link for _,_,link in batch)
        status = {} if missing else {field.query.request:raw[j][2][1] for j,field,_ in batch}
        for h in (live,full):
            check(h.close(links,status,verified=True))


def develop(folder):
    samples = {}
    for split,target in (('train',24434),('validation',24428)):
        samples[split] = streams = ([],[],[])
        n = 0
        for run in archives.p.partition(folder,split):
            raw,labels,_ = archives.frozen.c.model.w.p.assigned(run)
            for j,ctxs in contexts(raw):
                n += 1
                for stream,x in zip(streams,ctxs,strict=True):
                    if x is not None:
                        stream.append((x,labels[j],run['family']))
        check(n==target)
    return [fit(*data) for data in zip(*samples.values(),strict=True)]


def forced(row):
    # Diagnostic majority vote on training counts only. Never used in refine().
    if row is None:
        return ALL
    counts = row[0]
    value = max(counts)
    return (1<<counts.index(value)) if counts.count(value)==1 else support(row)


def freeze(folder,root,tables):
    stamp = pins()
    held = baseline()
    records = {}
    for part in PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            raw = archives.m.incoming(rec) if part=='r08b' else archives.historical_inputs(rec)
            key = f'{part}/{i}'
            old = [held.pop(f'{part}/{m}/{i}') for m in ('single','bursts')]
            check(all(len(x)==len(raw) for x in old))
            rows = []
            for j,ctxs in contexts(raw):
                out = [refine(table,x,ALL,unresolved=True)
                       for table,x in zip(tables,ctxs,strict=True)]
                out.append(forced(tables[0].get(ctxs[0])))
                if min(out)!=ALL:
                    flags = [int(x[j]==(ALL,ALL)) for x in old]
                    rows.append((j,*flags,*out))
            if part=='r08b':
                check(all(xs==(None,None,None) for _,xs in contexts(raw,missing=True)))
            records[key] = rows
        print(part,i+1,flush=True)
    check(len(records)==264 and not held and stamp==pins())
    return dict(pins=stamp,names=NAMES,records=records,model=digest(HERE/'model200.json'))


if __name__ == '__main__':
    folder,root = map(Path,sys.argv[1:3])
    tables = develop(folder)
    save('model200',dict(rows=[sorted(t.items()) for t in tables]),sys.argv[3:])
    save('sealed200',freeze(folder,root,tables),sys.argv[3:])
