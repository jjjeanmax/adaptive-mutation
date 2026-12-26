"""Train only on the two r05 development splits. Freeze results without targets.

For test/r06 a historical matching procedure supplies opaque lineage keys.
This requires retrospective client returns. No estimate of availability or
latency is possible in these two sources. r08b uses online server keys.
"""
from collections import Counter
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys

import measure138 as m
import prepare135 as p
import score184c as frozen
from prepare135 import check, digest, HERE, LAB, pack, read, save
from phase_request_prior_shape import (History, Call, Closed, form, train, calibrate,
                                       refine, VIEWS)

PARTS = ('r08b','test','r06')


def contexts(raw, hidden):
    check(len(raw)==len(hidden))
    history = History()
    for tick, same in groupby(enumerate(raw), key=lambda x:x[1][0]):
        batch = tuple(same)
        calls = tuple(Call(req, before, method, not hidden[i])
                      for i,(_, (req,before,_,method),_) in batch)
        yield from history.begin(tick,calls)
        # Reached only on resumption after all answers of this group.
        history.close(tuple(Closed(req, after, status if not hidden[i] else None,
                                   form(obj[1]) if not hidden[i] else None)
                            for i,(_, (req,_,obj,_),(after,status)) in batch))


def examples(folder, split, counts):
    check(split in ('train','validation'))
    for run in p.partition(folder,split):
        raw, labels, _ = frozen.c.model.w.p.assigned(run)
        seq = contexts(raw, [False]*len(raw))
        for context, label in zip(seq, labels, strict=True):
            counts[label] += 1
            yield context, label, run['family']


def develop(folder):
    counts, other = Counter(), Counter()
    table = train(examples(folder,'train',counts))
    cut = calibrate(table, examples(folder,'validation',other))
    check(counts.total()==24434 and other.total()==24428)
    return dict(train=dict(counts), validation=dict(other), thresholds=cut,
                cells=sorted(table.items()), views=VIEWS)


def load_model():
    saved = read('model192')
    check(tuple(saved['views'])==VIEWS)
    table = {}
    for (view, method, seq), count in saved['cells']:
        rows = tuple((method0, code, None if shape is None else tuple(shape))
                     for method0,code,shape in seq)
        table[view,method,rows] = tuple(count)
    check(len(table)==len(saved['cells']))
    return table, tuple(saved['thresholds'])


def historical_inputs(run):
    # No target interval or phase signal. Preserve the conditional population
    # of 184C. The equality relation itself relies on retrospective matching.
    direct = p.ref.direct(run)
    links = p.ref.compatibility(direct,run['clients'])
    out = []
    for at,i,e in p.events(run):
        if i not in direct or links[i][0] not in p.ref.ACTORS:
            continue
        actor = str(p.ref.ACTORS.index(links[i][0]))
        entry = str(i),actor,(e['target'],e['path']),e['method']
        out.append((round(at*1e9),entry,(actor,e['status'])))
    return out


def series(folder,root,part):
    check(part in PARTS)
    if part=='r08b':
        return m.source(root)
    return p.partition(folder,part)


def forecast(table, thresholds, raw, hidden, baseline):
    result = []
    for context, mask in zip(contexts(raw,hidden), baseline, strict=True):
        values = refine(table,thresholds,context,mask)
        check(all((y & mask)==y for y in values))
        result.append((mask,*values))
    return result


def pins():
    paths = [Path(__file__), HERE/'PLAN192.md', HERE/'model192.json',
             LAB/'phase_request_prior_shape.py', HERE/'ownership108.py',
             HERE/'measure138.py', HERE/'prepare135.py', HERE/'score184c.py',
             HERE/'request139.py', HERE/'sealed184c.json']
    return {f.name:digest(f) for f in paths}


def parent(root):
    check(digest(HERE/'sealed184c.json')==frozen.SEAL)
    doc = read('sealed184c')
    check(tuple(doc['names'])==('raw','supported','explicit')
          and doc['pins']==frozen.cap.pins())
    frozen.prior.chronology.provenance(root)
    return doc['entries']


def freeze(folder,root):
    table, thresholds = load_model()
    saved = parent(root)
    provenance = pins()
    seals = {}
    for part in PARTS:
        count = 0
        for i,run in enumerate(series(folder,root,part)):
            raw = m.incoming(run) if part=='r08b' else historical_inputs(run)
            for mode in m.MODES:
                key = f'{part}/{mode}/{i}'
                hidden = list(m.losses(len(raw),mode,i))
                baseline = frozen.c.recover(saved.pop(key),3)[2]
                answers = forecast(table,thresholds,raw,hidden,baseline)
                # Retain hashes only. No raw fields or identifying tokens.
                seals[key] = (len(answers), sum(hidden), sha256(pack(answers)).hexdigest())
            count += 1
        print(part,count,flush=True)
    check(not saved and len(seals)==3*(12+36+216) and pins()==provenance)
    return dict(pins=provenance, records=seals)


if __name__ == '__main__':
    folder, root = map(Path, sys.argv[1:3])
    save('model192',develop(folder),sys.argv[3:])
    save('sealed192',freeze(folder,root),sys.argv[3:])
