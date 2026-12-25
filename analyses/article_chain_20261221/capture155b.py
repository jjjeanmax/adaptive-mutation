"""Separate retrospective protocol for an additional service-side observation."""
from pathlib import Path
from hashlib import sha256
import sys

import capture155 as a
from capture155 import (pack,check,save,digest,HERE,LAB,t,ALL,coded,STEP,SCHEMA,
                        prefix,reference,records,streams,windows,PILOTS,SERIES,FIRST)
from phase_line_change import ChangeSupport

VIEWS = ("order","change","both","signature97","corrupt","corrupt_change")
SETUPS = ("full","without")


def pins():
    paths = (HERE/'PLAN155B.md',LAB/'phase_line_change.py',HERE/'history97.py')
    return dict(a.pins(),**{p.name:digest(p) for p in (Path(__file__),*paths)})


def bits(events):
    return tuple(e['method']!=f['method'] for e,f in zip(events,events[1:]))


def comparison(events):
    return tuple(t.signature(e['method'],e['status'],e['bytes']) for e in events)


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
                history = prefix(seq,cut)
                if history:
                    raw = src[key][:len(history)]
                    y = reference(r,key,cut)
                    rows.append((r['spec']['case_id'],(history,cut,bits(raw),y),comparison(raw)))
    check(len(seeds)==126)
    models = {}
    counts = {}
    for omit in [None]+sorted({r[0] for r in rows}):
        samples,lookup = [],{}
        for case,sample,signature in rows:
            if case!=omit:
                samples.append(sample)
                lookup[signature] = lookup.get(signature,0) | 1<<sample[-1]
        models[omit] = ChangeSupport(SCHEMA,samples),lookup
        counts[omit or 'full'] = len(samples)
    return models,seeds,counts


def inspect(model, seq, cut, raw, skip):
    estimator,old = model
    trusted = dict(schema=SCHEMA,complete=True)
    observed = bits(raw)
    corrupt = tuple(v^(j in skip) for j,v in enumerate(observed,1))
    def call(changes,bits_only=False):
        return estimator.predict(seq,cut,changes,bits_only=bits_only,**trusted).phases
    base = estimator.basic.estimate(seq,cut,**trusted).phases
    check(call(None)==base)
    return (base,call(observed,True),call(observed),old.get(comparison(raw),ALL),
            call(corrupt),call(corrupt,True))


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
    return dict(pins=before,training=counts,methods=VIEWS,setups=SETUPS,series=table)


if __name__=='__main__':
    save('sealed155b',collect(),sys.argv[1:])
