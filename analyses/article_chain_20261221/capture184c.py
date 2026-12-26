"""Recheck immutable original inputs for the contradiction-only projections."""
from collections import defaultdict
from pathlib import Path
import sys
import capture184q as first
from capture184q import HERE, check, c, digest, save, prior, timed
from score184q import SEAL
from phase_request_conflict import ConflictHistory, ConflictVote

NAMES = ConflictVote._fields


def pins():
    paths = (Path(__file__),HERE/'PLAN184C.md',HERE/'score184q.py',
             c.model.LAB/'phase_request_conflict.py')
    return first.pins() | {v.name:digest(v) for v in paths}


def replay(groups,masks,rename=False):
    obs = ConflictHistory()
    results = [None]*len(masks)
    for _,batch in groups:
        if rename:
            batch = c.rename(batch)
        names = tuple((x.query.request,x.query.before) for _,x,_ in batch)
        values = obs.begin(names,bytes(masks[i] for i,_,_ in batch))
        for (i,_,_),v in zip(batch,values,strict=True):
            check(results[i] is None and v.raw==masks[i])
            check(all(u==v.raw or (v.raw==1 and u==63) for u in v))
            results[i] = tuple(v)
        check(obs.close(tuple(l for _,_,l in batch),verified=True))
    check(obs.valid and None not in results)
    return c.model.stored(results)


def freeze(folder,root,outside):
    manifest = pins()
    check(digest(HERE/'sealed184q.json')==SEAL)
    parent = c.read('sealed184q')
    check(parent['pins']==first.pins() and tuple(parent['names'])==first.NAMES)
    def rerun(g,trace,rename=False):
        raw = c.recover(trace,3)[0]
        result = replay(g,raw)
        if rename:
            check(result==replay(g,raw,True))
        return result

    entries, extras = {},defaultdict(list)
    prior.chronology.provenance(root)
    for part in ('r08b','test','r06'):
        data = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(data):
            raw = c.model.b.m.incoming(rec) if part=='r08b' else c.model.w.p.assigned(rec)[0]
            groups = c.r.batches(raw)
            for mode in c.MODES:
                key = f'{part}/{mode}/{i}'
                entries[key] = rerun(groups,parent['entries'].pop(key),part=='r08b')
    check(not parent['entries'])
    for part,seq in c.model.controls(outside):
        groups = c.r.batches(c.model.external(seq))
        old = parent['controls'][part][len(extras[part])]
        extras[part].append({m:rerun(groups,old[m]) for m in c.MODES})
    check({k:len(v) for k,v in parent['controls'].items()}=={k:len(v) for k,v in extras.items()})
    check(pins()==manifest)
    return dict(pins=manifest,parents=parent['parents'],base=SEAL,names=NAMES,
                entries=entries,controls=extras)


if __name__=='__main__':
    save('sealed184c',freeze(*map(Path,sys.argv[1:4])),sys.argv[4:])
