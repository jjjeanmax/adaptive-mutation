"""Evaluate the frozen event-level filter against the matching 222 control."""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import sys

import capture257 as cap
from capture257 import HERE, a, c, check, MODES, COLUMNS, verify_or_write
from score256 import bounds, change, b, s

LOCK = '4de6b2392883f93decce17c690000e8a24230c9e818ee3a24267e7a47b2571fb'
DEST = HERE/'score257.json'


def sealed():
    check(a.c.digest(cap.DEST) == LOCK)
    d = json.loads(cap.DEST.read_bytes())
    check(d['arms']==list(COLUMNS) and d['modes']==list(MODES) and d['pins']==cap.pins()
          and d['delivery'] is d['corporate'] is None)
    cap.check_baselines(d['records'])
    return d['records']


def audit(ref, rows, clocks, cells, totals, summary):
    labels, pairs, first, (known, coupled, info) = ref
    check(info['n'] == len(rows) and (clocks is None or len(clocks)==len(rows)))
    cols = list(zip(*rows,strict=True))
    results = {}
    for idx,(name,col) in enumerate(zip(COLUMNS,cols,strict=True)):
        base = cols[idx%2]
        limits = bounds.extrema(known, coupled, col)
        bounds.integrate(totals[name], limits)
        full = all(r[4][0] > 0 for r in limits)
        results[name] = [[r[4][0], bounds.margins(r[0])[0], bounds.margins(r[2])[1]]
                         for r in limits]
        summary[name].update(change(known,coupled,base,col))
        summary[name].update(complete=int(full), passed=int(full and all(map(bounds.robust,limits))),
                             n=len(rows), unknown_owner=len(rows)-len(labels),
                             changed=sum(v!=u for v,u in zip(col,base,strict=True)))
        for j,q in labels:
            slots = ('all',f'q{q}')
            if j in first:
                slots += ('first',f'first_q{q}')
            for slot in slots:
                cell = cells[name][slot]
                b.tally(cell,col[j],q,base[j])
                if clocks:
                    positive = clocks[j][1]>clocks[j][0]
                    cell['positive'] += positive
                    cell['potential'] += positive and col[j]==1<<q
        for q,left,right in pairs:
            correct = col[left]==1 and col[right]==1<<q
            previous = base[left]==1 and base[right]==1<<q
            for slot in ('pairs',f'pair_q{q}'):
                cell = cells[name][slot]
                cell.update(n=1, correct=int(correct), loss=int(previous and not correct),
                            gain=int(not previous and correct))
                if clocks:
                    possible = all(clocks[j][1]>clocks[j][0] for j in (left,right))
                    cell['positive'] += possible
                    cell['potential'] += correct and possible
    return results


def per_record(job):
    part,rec,sets = job
    ref = s.evaluation(rec,part)
    clocks = s.reference(rec) if part=='r08b' else None
    results = {}
    for key,entry in sets.items():
        cells = {k:defaultdict(Counter) for k in COLUMNS}
        totals = {k:bounds.extrema([],[],[]) for k in COLUMNS}
        summary = {k:Counter() for k in COLUMNS}
        row = audit(ref,c.unpack(entry,len(COLUMNS)),clocks,cells,totals,summary)
        results[key] = row,cells,totals,summary
    return results


def score(folder, root):
    data = sealed()
    runs = defaultdict(list)
    measures = {}
    old = json.loads((HERE/'score256.json').read_bytes())['measures']
    with ProcessPoolExecutor(max_workers=5) as pool:
        for part in ('r08b',*a.PARTS):
            source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
            cells = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
            totals = defaultdict(lambda:defaultdict(lambda:bounds.extrema([],[],[])))
            summary = defaultdict(lambda:defaultdict(Counter))
            jobs = ((part,rec,{f'{part}/{m}/{v}':data.pop(f'{part}/{i}/{m}/{v}') for m in MODES
                              for v in (cap.VIEWS if part=='r08b' else ('hidden',))})
                    for i,rec in enumerate(source))
            for result in pool.map(per_record,jobs):
                for tag,(row,local,extrema,stats) in result.items():
                    runs[tag].append(row)
                    for k in COLUMNS:
                        summary[tag][k].update(stats[k])
                        bounds.integrate(totals[tag][k],extrema[k])
                        for slot,counts in local[k].items():
                            cells[tag][k][slot].update(counts)
            for tag in summary:
                for k in COLUMNS:
                    entry = dict(totals=summary[tag][k],cells=cells[tag][k],
                                 limits=bounds.summarize(totals[tag][k]))
                    measures[tag+'/'+k] = entry
                    base = old[tag.rsplit('/',1)[0]+'/base'+k[-2:]]
                    if k.startswith('tree') and tag.endswith('/hidden'):
                        check(entry['limits']==base['limits'] and entry['cells']==base['cells'])
                        check(entry['totals']==base['totals'])
                    check(entry['totals']['max_extra']>=entry['cells']['all']['new_errors'])
                    check(entry['totals']['n']==base['totals']['n'])
            print(part,flush=True)
    check(not data)
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),measures=measures,
                run_margins=runs,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
