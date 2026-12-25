"""Freeze per-task answers before evaluating the waiting-time contrast."""
from hashlib import sha256
from pathlib import Path
import sys

import capture155 as a
import capture155b as b
from capture155 import (pack,check,save,digest,HERE,LAB,t,coded,STEP,SCHEMA,
                        prefix,reference,records,streams,windows,PILOTS,SERIES,FIRST)
from phase_line_wait import WaitSupport

VIEWS = ("original","age","protected")
MODES = ("clean","known","hidden","second")


def pins():
    paths = (HERE/'PLAN155C.md',LAB/'phase_line_wait.py',HERE/'capture155b.py')
    return dict(b.pins(),**{p.name:digest(p) for p in (Path(__file__),*paths)})


def training():
    rows, seeds = [],set()
    for r in records(FIRST):
        if not 2 <= r['spec']['block'] < 20:
            continue
        seeds.add(r['spec']['seed'])
        groups,stop = streams(r)
        src = t.partition(r['decision_observation'])
        for key,seq in groups.items():
            for cut in range(STEP,stop+1,STEP):
                h = prefix(seq,cut)
                if h:
                    raw = src[key][:len(h)]
                    y = reference(r,key,cut)
                    drops = tuple(b.bits(raw[:i]+raw[i+1:]) for i in range(len(h)))
                    rows.append((r['spec']['case_id'],(h,cut,b.bits(raw),y,drops)))
    check(len(seeds)==126)
    models = {}
    counts = {}
    for omit in [None]+sorted({r[0] for r in rows}):
        samples = [s for c,s in rows if c!=omit]
        model = WaitSupport(SCHEMA,samples)
        models[omit] = model
        counts[omit or 'full'] = [len(samples),len(model.full),
                                  sum(v!=model.robust[k] for k,v in model.full.items())]
    return models,seeds,counts


def inspect(model, seq, cut, raw, skip):
    def call(drop,known):
        h = tuple(e for j,e in enumerate(seq) if j not in drop)
        es = tuple(e for j,e in enumerate(raw) if j not in drop)
        check(len(es)==len(h))
        full = not (known and len(h)!=len(seq))
        ans = model.evaluate(h,cut,b.bits(es),schema=SCHEMA,complete=full)
        values = [x.phases for x in ans]
        check(values[1] & values[2] == values[1])
        check(full or all(x==a.ALL for x in values))
        return values
    return (call(set(),True),call(skip,True),call(skip,False),call({1},False))


def collect():
    before = pins()
    models,seeds,counts = training()
    table = {}
    for name in (*PILOTS,*SERIES):
        blocks,offset = [],0
        for r in records(name):
            if name in SERIES and r['spec']['block']<20:
                continue
            check(r['spec']['seed'] not in seeds)
            src = t.partition(r['decision_observation'])
            groups,stop = streams(r)
            removed,offset = a.removed(groups,offset)
            current = []
            for cut in windows(groups,stop):
                items = []
                for i,(k,seq) in enumerate(groups.items()):
                    history = prefix(seq,cut)
                    args = history,cut,src[k][:len(history)],{j for slot,j in removed if slot==i}
                    items.append([inspect(models[o],*args) for o in (None,r['spec']['case_id'])])
                current.append(items)
            blocks.append(current)
        check(len(blocks)==(98 if name in PILOTS else 567))
        table[name] = dict(events=offset,sha=sha256(pack(blocks)).hexdigest(),answers=coded(blocks))
        print(name,len(blocks),flush=True)
    check(before==pins())
    return dict(pins=before,training=counts,methods=VIEWS,modes=MODES,setups=b.SETUPS,series=table)


if __name__=='__main__':
    save('sealed155c',collect(),sys.argv[1:])
