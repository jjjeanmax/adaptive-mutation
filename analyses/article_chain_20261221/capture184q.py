"""Freeze a widening-only q0 check on validated pre-existing mask streams."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import score184 as timed
import score181 as prior
from score184 import HERE, check, c, digest, save
from phase_request_quiet import QuietHistory, Vote

NAMES = Vote._fields


def pins():
    paths = (Path(__file__),HERE/'PLAN184Q.md',HERE/'score184.py',
             c.model.LAB/'phase_request_quiet.py')
    return timed.run.pins() | {v.name:digest(v) for v in paths}


def replay(groups,masks,rename=False):
    obs = QuietHistory()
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


def historic(raw,entries):
    g = c.r.batches(raw)
    result = {}
    for mode in c.MODES:
        masks = c.recover(entries[mode][1:],len(prior.NAMES))[4]
        result[mode] = replay(g,masks)
    return result


def frozen(folder,root,outside):
    manifest = pins()
    doc = prior.forecasts()
    timed.a.c.p.p.provenance(root)
    check(digest(HERE/'times184.json')==timed.TIME)
    clocks = c.read('times184')
    check(clocks['pins']==timed.run.pins())
    hashes = timed.run.frozen()[2]
    all_rows = {}
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        for mode in c.MODES:
            key = f'r08b/{mode}/{i}'
            tape = timed.a.c.p.p.unpack(clocks['batches'][f'{mode}/256/{i}'])
            masks = bytes(z for _,arms in tape for z in arms[3][2])
            check(sha256(masks).hexdigest()==hashes[key])
            result = replay(groups,masks)
            check(result==replay(groups,masks,True))
            all_rows[key] = result
    for part in ('test','r06'):
        for i,rec in enumerate(c.model.partition(folder,part)):
            raw,_,unknown = c.model.w.p.assigned(rec)
            no,entries = doc['entries'][f'{part}/{i}']
            check(unknown==no)
            for mode,result in historic(raw,entries).items():
                all_rows[f'{part}/{mode}/{i}'] = result
    extras = defaultdict(list)
    for part,seq in c.model.controls(outside):
        entries = doc['external'][part][len(extras[part])]
        extras[part].append(historic(c.model.external(seq),entries))
    check({k:len(v) for k,v in extras.items()}=={k:len(v) for k,v in doc['external'].items()})
    check(len(all_rows)==len(doc['entries'])*len(c.MODES) and pins()==manifest)
    return dict(pins=manifest,parents=[prior.PIN,timed.TIME],names=NAMES,
                entries=all_rows,controls=extras)


if __name__=='__main__':
    save('sealed184q',frozen(*map(Path,sys.argv[1:4])),sys.argv[4:])
