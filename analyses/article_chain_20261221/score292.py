"""Evaluate the frozen observations without access to the estimator's state."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import capture292 as trial
import score246 as s
from score291b import bounds,passed
from capture292 import a,c,HERE,ARMS,check,verify_or_write

OUT = HERE/'score292.json'


def decode(record):
    text,n,digest = record
    raw = zlib.decompress(b64decode(text,validate=True))
    check(a.pin(raw)==digest and len(raw)==10*n)
    rows = list(zip(*[iter(raw)]*10,strict=True))
    for row in rows:
        check(all(0<x<=63 for x in row[:6]) and row[6] in range(7))
        check(all(x in (0,4,5) for x in row[7:]))
        check(row[5]==row[2]|(row[1]&1))
    return rows


def delta(split,old,new):
    known,coupled,_ = split
    def changes(truth):
        result = [0]*6
        for i,q in truth:
            bit = 1<<q
            result[q] += int(bool(old[i]&bit))-int(bool(new[i]&bit))
        return result
    count = changes(known)
    for indices,variants in coupled:
        outcomes = [changes(zip(indices,row,strict=True)) for row in variants]
        for q,col in enumerate(zip(*outcomes,strict=True)):
            count[q] += max(col)
    return dict(enumerate(count))


def measure(ref,rows,end,tabs,limits,more,counts):
    labels,pairs,first,split = ref
    known,coupled,hint = split
    check(hint['n']==len(rows))
    old = [x[1] for x in rows]
    for name,col in zip(ARMS,zip(*(r[:6] for r in rows),strict=True),strict=True):
        cells = tabs[name]
        r = bounds.extrema(known,coupled,col)
        bounds.integrate(limits[name],r)
        more[name].update(delta(split,old,col))
        counts[name].update(n=len(rows),unresolved=len(rows)-len(labels),
            runs=1,full=int(all(q[4][0] for q in r)),passed=int(passed(r)),
            changed=sum(v!=w for v,w in zip(old,col,strict=True)))
        for j,q in labels:
            s.b.tally(cells['q'+str(q)],col[j],q,old[j])
            if j in first:
                s.b.tally(cells['first'],col[j],q,old[j])
            if end is not None:
                cells['timing'].update(n=1,positive=int(end[j]),
                    correct=int(end[j] and col[j]==1<<q))
        for q,left,right in pairs:
            ok = col[left]==1 and col[right]==1<<q
            was = old[left]==1 and old[right]==1<<q
            for key in ('pairs','pair_q'+str(q)):
                cells[key].update(n=1,correct=int(ok),gain=int(ok and not was),
                                  loss=int(was and not ok))


def score(folder,root):
    pred = json.loads(trial.OUT.read_bytes())
    check(pred['pins']==trial.pins() and tuple(pred['arms'])==ARMS)
    prev = json.loads((HERE/'score291b.json').read_bytes())
    timing = json.loads((HERE/'timing292.json').read_bytes())
    check(prev['forecast']==timing['forecast']==trial.SOURCE)
    stats = {}
    raw = pred['records']
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = {mode:(defaultdict(lambda:defaultdict(Counter)),
            defaultdict(lambda:bounds.extrema([],[],[])),defaultdict(Counter),
            defaultdict(Counter),defaultdict(Counter)) for mode in c.MODES}
        for i,rec in enumerate(source):
            ref = s.evaluation(rec,part)
            end = [t[0]<t[1] for t in s.reference(rec)] if part=='r08b' else None
            gold = [c.handler(e['method'],e['path']) for _,j,e in a.ARCH.p.events(rec)
                    if e['target']!='peer']
            for mode in c.MODES:
                rows = decode(raw.pop(f'{part}/{i}/{mode}'))
                tabs,limits,more,counts,hits = tables[mode]
                for row,y in zip(rows,gold,strict=True):
                    check(row[6] in (0,y) and y!=0)
                    for k,n in enumerate(('both','single','shift')):
                        proposal = row[7+k]
                        scope = 'hidden' if not row[6] else 'visible'
                        hits[n+'_'+scope].update(n=1,matched=int(proposal==y),
                            wrong=int(proposal!=0 and proposal!=y),miss=int(proposal==0))
                        check((not row[6] and proposal) or row[k+2]==row[1])
                measure(ref,rows,end,tabs,limits,more,counts)
        for mode,(tabs,limits,more,counts,hits) in tables.items():
            tag = f'{part}/{mode}'
            for k in ('base','joint'):
                v = prev['results'][tag][k+'81']
                check(limits[k]==v['limits'] and counts[k]['n']==v['totals']['n'])
                for field in ('first','pairs',*[f'q{i}' for i in range(6)]):
                    for metric in ('correct','n') if field=='pairs' else ('correct','n','excluded'):
                        check(tabs[k][field][metric]==v['cells'][field][metric])
            stats[tag] = dict(evidence=hits,methods={k:dict(cells=tabs[k],limits=limits[k],
                passed=passed(limits[k]),growth=more[k],counts=counts[k],
                gates=[bool(q[4][0] and bounds.robust(q)) for q in limits[k]]) for k in ARMS})
        print(part,flush=True)
    check(not raw)
    all_methods = {}
    for name in ARMS:
        cell = defaultdict(Counter)
        cnt = Counter()
        conditions = 0
        for row in stats.values():
            out = row['methods'][name]
            for k,v in out['cells'].items():
                cell[k].update(v)
            cnt.update(out['counts'])
            conditions += out['passed']
        check(cnt['n']==pred['n']==458500 and cell['timing']['positive']==800)
        for j in range(6):
            cell['known'].update(cell[f'q{j}'])
        check(cell['known']['n']+cnt['unresolved']==cnt['n'])
        all_methods[name] = dict(counts=cnt,cells=dict(cell),conditions=conditions)
    decisions = {}
    baseline = all_methods['joint']
    for k in ARMS[2:]:
        item = all_methods[k]
        checks = dict(conditions=item['conditions']>baseline['conditions'],
            pairs=item['cells']['pairs']['correct']>baseline['cells']['pairs']['correct'],
            first=item['cells']['first']['correct']>=baseline['cells']['first']['correct'],
            no_growth=all(max(v['methods'][k]['growth'].values())<=0 for v in stats.values()))
        decisions[k] = dict(checks=checks,passed=all(checks.values()))
    return dict(forecast=a.c.digest(trial.OUT),totals=all_methods,conditions=stats,
                criteria=decisions,external=None,measured_delivery=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,score(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
