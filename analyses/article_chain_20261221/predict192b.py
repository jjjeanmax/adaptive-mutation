"""Train future stability only on TRAIN and freeze per-run hashes before scoring."""
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys

import predict192 as model
from predict192 import m, p, frozen, pack, digest, HERE, LAB, read, save, check
from phase_request_persistence import Target, Answers, learn, project, persistence, acceptance


def cuts(run, raw):
    """Split both development histories around any unassigned direct request."""
    bound = {int(row[1][0]) for row in raw}
    gaps = [round(at*1e9) for at,i,e in p.events(run)
            if e['target']!='peer' and i not in bound]
    ticks = [row[0] for row in raw]
    check(not set(gaps).intersection(ticks))
    return sorted({0,len(raw),*(bisect_left(ticks,t) for t in gaps)}), len(gaps)


def targets(seq, labels, family):
    contexts = list(model.contexts(seq,[False]*len(seq)))
    check(len(labels)==len(contexts))
    following = {}
    for i in reversed(range(len(seq))):
        _, (req,line,_,_), (after,_) = seq[i]
        check(line==after)  # fixed conditional client in r05 development
        yield Target(contexts[i],labels[i],following.get(line),family)
        following[line] = labels[i]


def development(folder,split,tally):
    check(split in ('train','validation'))
    for run in p.partition(folder,split):
        raw, labels, missing = frozen.c.model.w.p.assigned(run)
        boundaries,gaps = cuts(run,raw)
        check(gaps==missing)
        tally['unbound'] += gaps
        for start,end in zip(boundaries,boundaries[1:]):
            for row in targets(raw[start:end],labels[start:end],run['family']):
                tally['count'] += 1
                tally['no_next'] += int(row.following is None)
                yield row


def params(folder):
    train,validation = Counter(), Counter()
    table, cuts0 = model.load_model()
    threshold = cuts0[model.VIEWS.index('code')]
    stable = learn(development(folder,'train',train))
    checks = {name:Counter() for name in Answers._fields[1:]}
    for row in development(folder,'validation',validation):
        bit, support = persistence(row.context,table,threshold,stable)
        for name,hit in zip(checks,(bool(bit),*acceptance(bit,support)),strict=True):
            if hit:
                good = bit == 1 << row.phase
                checks[name].update(n=1, correct=int(good),
                                    supported_next=int(good and row.following==row.phase))
    return dict(train=train,validation=validation,threshold=threshold,
                cells=sorted(stable.items()),audit=checks)


def trained():
    doc = read('persistence192')
    stable = {(view,method,tuple(map(tuple,rows))):tuple(value)
              for (view,method,rows),value in doc['cells']}
    table, cuts0 = model.load_model()
    check(len(stable)==len(doc['cells']) and doc['threshold']==cuts0[1])
    return table,doc['threshold'],stable


def replay(raw,split,hidden,base,fit):
    check(len(raw)==len(hidden)==len(base) and split[0]==0 and split[-1]==len(raw))
    result = []
    for start,end in zip(split,split[1:]):
        seq = model.contexts(raw[start:end],hidden[start:end])
        for context,mask in zip(seq,base[start:end],strict=True):
            result.append(project(context,mask,*fit))
    return result


def pins():
    paths = (Path(__file__), HERE/'PLAN192B.md', HERE/'persistence192.json',
             LAB/'phase_request_persistence.py', HERE/'sealed192.json')
    return model.pins() | {f.name:digest(f) for f in paths}


def inputs(rec,part):
    if part=='r08b':
        raw = m.incoming(rec)
        return raw,[0,len(raw)],0
    raw = model.historical_inputs(rec)
    split,gaps = cuts(rec,raw)
    return raw,split,gaps


def freeze(folder,root):
    old = model.parent(root)
    recorded = read('sealed192')
    check(recorded['pins']==model.pins())
    fit = trained()
    seals = {}
    for part in model.PARTS:
        for i,rec in enumerate(model.series(folder,root,part)):
            raw,split,gaps = inputs(rec,part)
            for mode in m.MODES:
                key = f'{part}/{mode}/{i}'
                hidden = tuple(m.losses(len(raw),mode,i))
                base = frozen.c.recover(old.pop(key),3)[2]
                answers = replay(raw,split,hidden,base,fit)
                if part=='r08b':
                    orig = model.forecast(*model.load_model(),raw,hidden,base)
                    check(sha256(pack(orig)).hexdigest()==recorded['records'][key][2])
                    check(all(a.code==v[2] for a,v in zip(answers,orig,strict=True)))
                seals[key] = (len(answers),gaps,sha256(pack(answers)).hexdigest())
        print(part,i+1,flush=True)
    check(not old and len(seals)==792)
    return dict(pins=pins(),names=Answers._fields,records=seals)


if __name__ == '__main__':
    folder,root = map(Path,sys.argv[1:3])
    save('persistence192',params(folder),sys.argv[3:])
    save('held192',freeze(folder,root),sys.argv[3:])
