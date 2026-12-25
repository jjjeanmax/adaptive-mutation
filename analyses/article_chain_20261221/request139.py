"""Passive experiment. Derive and seal predictions before joining the label side."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys
import measure138 as m
from measure138 import Query, Completion, pack, check, digest, read, save, HERE, LAB
from phase_request_run import RunHistory, estimate
from phase_request_history import predict, ALL
from measure135 import coded, unpack

VARIANTS = ('base', 'run')
PARTS = ('test','r06','r08b')
SNAPSHOT = 'loopback_entity_testbed_r08b.py'
HISTORICAL = 'a277ee425d6e1244af773d90aefeb490c30e3bb8a8400dd2e18d3514777ad67d'


def provenance(root):
    public = m.pinned(m.PUBLIC, m.PUBLIC_SHA)
    proof = m.pinned(root/'prepared.json',public['prepared_sha256'])
    name = root/'source_snapshot'/SNAPSHOT
    check(proof['source_sha256'][SNAPSHOT]==HISTORICAL==sha256(name.read_bytes()).hexdigest())


def assigned(r):
    # This oracle controls the *selection of history* on r05/r06 only.
    # Its chronological continuity is an assumption, not a feature or a label.
    p = m.p.p
    gold = p.targets(r)
    rows, labels = [], []
    missing = 0
    for at,i,e in p.events(r):
        if i not in gold:
            continue
        actor,q = gold[i]
        if actor is None:
            missing += 1
            continue
        sid = str(actor)
        rows.append((round(at*1e9),(str(i),sid,(e['target'],e['path']),e['method']),(sid,e['status'])))
        labels.append(q if actor else 0)
    return rows,labels,missing


def streams(rows, mode, i):
    h = RunHistory('lineage')
    mask = iter(m.losses(len(rows),mode,i))
    objects = {}
    for tick,block in groupby(rows,lambda row:row[0]):
        group = []
        for _,(request,before,obj,method),(after,status) in block:
            query = Query(request,before,objects.setdefault(obj,len(objects)),method)
            x = h.snapshot(tick,query)
            check(x is not None)
            yield x
            group.append(Completion(query,after,status,not next(mask)))
        h.commit(tick,tuple(group),complete=True)
        check(h.valid)
    check(next(mask,None) is None)


def fit(folder):
    hist = defaultdict(Counter)
    n = 0
    for i,r in enumerate(m.p.p.partition(folder,'train')):
        rows,labels,_ = assigned(r)
        for (_,key),q in zip(streams(rows,'clean',i),labels,strict=True):
            if key is not None:
                hist[key][q] += 1
            n += 1
    check(n==24434)
    return [(key,tuple(c[j] for j in range(6))) for key,c in sorted(hist.items())]


def pins():
    return {f.name:digest(f) for f in (Path(__file__), HERE/'PLAN139.md', HERE/'measure138.py',
        LAB/'phase_request_run.py', LAB/'phase_request_history.py', HERE/'history138.json')}


def models():
    data = read('table139')
    check(data['files']==pins())
    return m.weights(),{tuple(k):tuple(c) for k,c in data['table']}


def runs(folder,root,part):
    if part=='r08b':
        provenance(root)
        for i,r in enumerate(m.source(root)):
            yield i,r,m.incoming(r),None,0
    else:
        for i,r in enumerate(m.p.p.partition(folder,part)):
            yield i,r,*assigned(r)


def predict_pair(model,extra,x):
    return predict(*model,x[0]).phases,estimate(model,extra,x).phases


def series(folder,root):
    model,extra = models()
    results = {}
    for part in PARTS:
        for i,r,rows,_,missing in runs(folder,root,part):
            for mode in (m.MODES if part=='r08b' else ('clean',)):
                outputs = [predict_pair(model,extra,x) for x in streams(rows,mode,i)]
                check(len(outputs)==len(rows))
                results[f'{part}/{mode}/{i}'] = [missing,sha256(pack(outputs)).hexdigest(),coded(outputs)]
    return dict(model=digest(HERE/'table139.json'),runs=results)


if __name__=='__main__':
    folder,root = map(Path,sys.argv[1:3])
    flags = sys.argv[3:]
    save('table139',dict(files=pins(),table=fit(folder)),flags)
    save('trace139',series(folder,root),flags)
