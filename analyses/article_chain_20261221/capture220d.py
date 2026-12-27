"""Lock per-request phase sets. Only train and calibration use phase references."""
from base64 import b64decode,b64encode
from collections import Counter
from itertools import groupby
from pathlib import Path
import sys
import zlib

import capture211 as c
from capture220 import check, pin, pack, HERE, LAB, verify_or_write
from phase_request_adjacent import Adjacent, History, Intake, calibrate, reconcile

BASE = 'f3992be814f6f6a234152f2005c385a7c9a51869b5fc3b88b925b3cc3f948a23'
SEAL = HERE/'sealed220d.json'
PARTS = ('test','r08b')
DEVELOP = ('train','validation','r06')
N = {'train':24434,'validation':24428,**c.COUNTS}
COLUMNS = ('base','families','rows','small','base_families','base_rows','base_small')


def archive():
    check(c.digest(HERE/'sealed211.json')==BASE)
    d = c.p.c.read('sealed211')
    check(d['pins']==c.pins())
    return d['jobs']


def cases(folder,root,part):
    if part in ('train','validation'):
        return c.ARCH.p.partition(folder,part)
    return c.ARCH.series(folder,root,part)


def data(rec,part):
    if part=='r08b':
        return c.ARCH.m.incoming(rec),set()
    return c.prior.legacy(rec)


def features(raw,cuts,hidden):
    check(len(raw)==len(hidden))
    history = History()
    for at,cluster in groupby(enumerate(raw),key=lambda kv:kv[1][0]):
        batch = []
        reset = False
        for j,(_,(_,lane,(svc,path),method),_) in cluster:
            if j in cuts:
                check(not batch)
                reset = True
            batch.append(Intake(lane,svc,None if hidden[j] else path,method))
        yield from history.begin(at,batch,reset)


def training(examples):
    table = Adjacent((key,y) for _,key,y in examples['train'])
    val = examples['validation']
    combined = val+examples['r06']
    gates = (calibrate(table,combined),
             calibrate(table,((i,x,y) for i,(_,x,y) in enumerate(combined))),
             calibrate(table,val))
    return table,gates


def meta(table,gates):
    return dict(descriptions=len(table.scores),units=[list(map(len,g.sorted)) for g in gates])


def predict(model,keys,baseline):
    table,gates = model
    cache = {}
    out = [bytearray() for _ in COLUMNS]
    for key,b in zip(keys,baseline,strict=True):
        check(1<=b<=63)
        if key not in cache:
            cache[key] = tuple(table.predict(g,key) for g in gates)
        masks = cache[key]
        check(masks[2]==63)
        vals = (b,*masks,*(reconcile(b,m) for m in masks))
        for col,val in zip(out,vals,strict=True):
            col.append(val)
    return [b64encode(bytes(v)).decode('ascii') for v in out]


def fit(folder,root,units):
    examples = {mode:{p:[] for p in DEVELOP} for mode in c.v.MODES}
    dropped = Counter()
    for part in DEVELOP:
        for i,rec in enumerate(cases(folder,root,part)):
            fam = rec['family']
            units[part].add((fam,rec['seed']))
            raw,cuts = data(rec,part)
            same,labels,missing = c.ARCH.frozen.c.model.w.p.assigned(rec)
            check(raw==same)
            dropped[part] += missing
            for mode in c.v.MODES:
                lost = tuple(c.ARCH.m.losses(len(raw),mode,i))
                examples[mode][part].extend((fam,x,y) for x,y in
                                            zip(features(raw,cuts,lost),labels,strict=True))
    for table in examples.values():
        check(all(len(table[part])==N[part] for part in DEVELOP))
    return {m:training(rows) for m,rows in examples.items()},dropped


def freeze(folder,root):
    base = archive()
    units = {part:set() for part in DEVELOP+PARTS}
    models,dropped = fit(folder,root,units)
    jobs = {}
    for part in PARTS:
        count = 0
        for i,rec in enumerate(cases(folder,root,part)):
            units[part].add((rec['family'],rec['seed']))
            raw,cuts = data(rec,part)
            count += len(raw)
            for mode in c.v.MODES:
                tag = f'{part}/{mode}/{i}/pair'
                b = zlib.decompress(b64decode(base[tag][0],validate=True))
                lost = tuple(c.ARCH.m.losses(len(raw),mode,i))
                jobs[tag] = predict(models[mode],features(raw,cuts,lost),b)
        check(count==N[part])
    lengths = dict(train=18,validation=18,r06=108,test=18,r08b=6)
    check({k:len(v) for k,v in units.items()}==lengths)
    for i in (0,1):
        check(len({x[i] for u in units.values() for x in u})==sum(lengths.values()))
    paths = (HERE/'PLAN220D.md',Path(__file__),HERE/'capture220.py',HERE/'capture211.py',
             LAB/'phase_request_adjacent.py',LAB/'phase_task_alignment.py')
    return dict(pins={x.name:c.digest(x) for x in paths},base=BASE,jobs=jobs,
                columns=list(COLUMNS),omitted=dropped,units=lengths,
                model={m:meta(*v) for m,v in models.items()})


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = freeze(*map(Path,sys.argv[1:3]))
    print(verify_or_write(SEAL,result,len(sys.argv)==4))
    print(result['model'],result['omitted'])
