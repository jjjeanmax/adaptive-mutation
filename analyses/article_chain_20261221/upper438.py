"""Descriptive bound, after labels. Never returns a decision table or raw records.

A rule may break a tie in agree, preserving the selected phase mask.
It is a function of one canonical key, equivariant to swapping the lanes.
For every call with the same key the same oriented lane must be correct,
under every assignment consistent with the complete return records.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438g import (trace, setup, train_rules, digest, seal_digest, load,
                         MODES, c, require)

VARIANTS = ('base','observed','universal','preserve','subset')


def index(row, rec, out, mode):
    calls = c.calls(row)
    links = c.ref.compatibility(c.ref.direct(row),row['clients'])
    stamps = [r['time_s'] for r in row['truth']]
    end = row['observation_end_s']
    used = set()
    keys = defaultdict(lambda:([],[]))
    records = []
    tied = 0
    for i, frames in out.items():
        e = calls[i]
        t = e['received_s']
        z = bisect_right(stamps,t)-1
        require(z>=0 and t<end)
        who = links[i][0]
        if who in c.ref.ACTORS:
            lane = c.ref.ACTORS.index(who)
            q = row['truth'][z]['state'] if lane else 0
            require(rec['rows'][tied][5:8]==[who,q,t])
            first = lane and z and z not in used and t<stamps[z]+.25
            if lane:
                used.add(z)
            keys[e['target'],e['method'],e['path']][lane].append(len(records))
            tied += 1
        else:
            lane,q,first = None,None,False
        view, estimates = frames[mode]
        agree, confirmed = estimates[:2]
        records.append((view,agree,confirmed,lane,q,first))
    require(tied==len(rec['rows']))
    pairs = [(i,j) for a,b in keys.values() for i,j in zip(a,b) if records[j][4]]
    return records,pairs


def evaluate(rows, mode, augmented):
    # A value of 1 or 2 permits one oriented lane, 3 marks an observed
    # conflict or an unresolvable symmetry. Mark future-dependent constraints
    # only in this retrospective calculation, never in the estimator.
    choices = Counter()
    ambiguous = set()
    invalid = set()
    all_rows = []
    for row,rec,out in rows:
        records,pairs = index(row,rec,out,mode)
        entries = []
        for view,a,b,lane,q,first in records:
            key,turn = None,None
            if all(a):
                key,turn = view.canonical(tuple(zip(a,b)) if augmented else a)
                if lane is None:
                    ambiguous.add(key)
                elif turn is None:
                    choices[key] = 3
                else:
                    choices[key] |= 1<<(lane^turn)
                    keep = a[lane]
                    removed = (a[0]|a[1]) & ~keep
                    if removed & (1 | (1<<q)):
                        invalid.add(key)
            entries.append((key,turn,a,b,lane,q,first))
        all_rows.append((entries,pairs))

    counts = {m:Counter() for m in VARIANTS}
    for entries,pairs in all_rows:
        for m in VARIANTS:
            hits = {}
            totals = counts[m]
            for i,(key,turn,a,b,lane,q,first) in enumerate(entries):
                if lane is None:
                    continue
                pick = m!='base' and key is not None and choices[key] in (1,2)
                if m not in ('base','observed'):
                    pick &= key not in ambiguous
                if m in ('preserve','subset'):
                    pick &= key not in invalid
                if m=='subset':
                    pick &= augmented and b!=a
                if pick:
                    require(1<<(lane^turn)==choices[key])
                    if m=='subset':
                        require(b[lane]==a[lane] and not b[1-lane])
                hit = int(a[lane]==1<<q and (pick or not a[1-lane]))
                hits[i] = hit
                totals['calls'] += 1
                totals['hit'] += hit
                if first:
                    totals['available'] += 1
                    totals['first'] += hit
                    totals['q'+str(q)] += hit
            for i,j in pairs:
                totals['pairs'] += 1
                totals['both'] += hits[i]*hits[j]
    if not augmented:
        del counts['subset']
    return counts


def verify(doc):
    base = load('results438g.json')
    require(doc['observations']==base['seal']['observations'])
    for mode in MODES:
        ref = base['groups']['total'][mode]
        a = doc[mode]['basic']
        b = doc[mode]['augmented']
        for d in (a,b):
            for x in d.values():
                require((x['calls'],x['pairs'],x['available'])==(202466,40411,2299))
                require(x['first']==sum(x.get('q'+str(k),0) for k in range(6)))
            for f,tag in (('hit','all'),('first','actual'),('both','diff'),
                          *(('q'+str(q),'actual_q'+str(q)) for q in range(1,6))):
                require(d['base'][f]==ref[tag]['agree']['strict'])
                require(d['base'][f]<=d['preserve'][f]<=d['universal'][f]<=d['observed'][f])
                require(a['preserve'][f]<=b['preserve'][f])
                require(b['base'][f]<=b['subset'][f]<=b['preserve'][f])
                require(b['subset'][f]<=ref[tag]['corroborated']['strict'])


def main():
    arg, = sys.argv[1:]
    require(arg in ('--audit','--calculate'))
    if arg=='--audit':
        doc = load('upper438.json')
        verify(doc)
    else:
        kernel, graphs, recent = setup()
        rules, info = train_rules(recent)
        require(info==load('seal438b.json')['training'])
        pins, rows = [], []
        for name,_,row,rec in c.inputs(False):
            _,out = trace(row,(kernel,graphs,recent,rules))
            pins.append(digest((name,rec['id'],out)))
            rows.append((row,rec,out))
        stamp = seal_digest(pins)
        require(len(rows)==276 and stamp==load('seal438g.json')['observations'])
        doc = dict(observations=stamp)
        for i,mode in enumerate(MODES):
            doc[mode] = {k:evaluate(rows,i,j) for j,k in enumerate(('basic','augmented'))}
        verify(doc)
        path = HERE/'upper438.json'
        if path.exists():
            require(doc==load(path.name))
        else:
            with path.open('x',encoding='utf8',newline='\n') as stream:
                json.dump(doc,stream,indent=2,sort_keys=True)
                stream.write('\n')
    for mode in MODES:
        for key,d in doc[mode].items():
            print(mode,key,[(k,v['both'],v['first'],v['q4']) for k,v in d.items()])


if __name__=='__main__':
    main()
