"""Join the two sets of archived predictions with their primary reference."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture181 as cap
from capture181 import HERE, NAMES, c, check, digest, save
from offsetscore178 import chronology, reference, matching, paired, account, assess, tally
from score168 import external

PIN = '2353cecedfacb39d61a30c6249a5e922ddf19fd6ed91b8e271c4a8a3dd9689e4'


def forecasts():
    check(digest(HERE/'sealed181.json') == PIN)
    return cap.verify(c.read('sealed181'))


def score(folder, root):
    chronology.provenance(root)
    doc = forecasts()
    totals, pairs, edges = (defaultdict(lambda: defaultdict(Counter)) for _ in range(3))
    changes, unbound = defaultdict(Counter), Counter()
    mistakes = defaultdict(set)
    per_run, earliest = defaultdict(Counter),defaultdict(Counter)
    for part in ('r08b', 'test', 'r06'):
        data = c.model.b.m.source(root) if part == 'r08b' else c.model.partition(folder, part)
        for i, rec in enumerate(data):
            no, entries = doc['entries'].pop(f'{part}/{i}')
            unbound[part] += no
            if part == 'r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched = list(matching(refs, False))
            else:
                _, labels, unknown = c.model.b.conditional(rec)
                check(no == unknown)
            cases = {f'{part}/{m}': entries[m][1:] for m in c.MODES}
            if part == 'r08b':
                for w in (1, 5):
                    for j in range(10*w):
                        cases[f'{w}/{j}'] = doc['offsets'].pop(f'{i}/{w}/{j}')
            for tag, trace in cases.items():
                cols = c.recover(trace, len(NAMES))
                if part=='r08b':
                    for pos,q in enumerate(labels):
                        step = next((name for name,values in zip(NAMES[1:5],cols[1:5])
                                     if values[pos].bit_count()==1),'unresolved')
                        bucket = earliest[tag+'/'+step]
                        bucket.update(n=1,correct=int(cols[4][pos]==1<<q),
                                      excluded=int(not cols[4][pos] & (1<<q)))
                for name, values in zip(NAMES, cols, strict=True):
                    key = f'{tag}/{name}'
                    tally(totals[key], changes[key], labels, cols[0], values)
                    if not tag[0].isdigit():
                        counts = per_run[key+f'/{i}']
                        counts.update(n=len(labels),correct=sum(v==1<<q for q,v in zip(labels,values)),
                                      excluded=sum(not v&(1<<q) for q,v in zip(labels,values)))
                    if part == 'r08b':
                        paired(pairs[key], matched, labels, values)
                        for pos, (q, v, base) in enumerate(zip(labels, values, cols[0], strict=True)):
                            if refs[pos][5]:
                                account(edges[key], v, q, base)
                            if tag[0].isdigit() and base & (1 << q) and not v & (1 << q):
                                mistakes[name].add((i,pos))
    check(not doc['entries'] and not doc['offsets'])
    controls = {m: external({k: [r[m][1:] for r in t] for k, t in doc['external'].items()},
                            NAMES) for m in c.MODES}
    criteria = {key: assess(cells) for key, cells in totals.items()}
    for key, x in criteria.items():
        if key in pairs:
            compare = pairs[key.rsplit('/',1)[0]+'/last']['all']
            x['pairs'] = pairs[key]['all']['right']-compare['right']
    summary = {}
    for name in NAMES:
        checks = [v for k, v in criteria.items() if k.endswith('/'+name) and '/clean/' not in k]
        check(len(checks) == 66)
        unchanged = all(x[name] == x['last'] for d in controls.values() for x in d.values())
        summary[name] = dict(controls_identical=unchanged, distinct_errors=len(mistakes[name]),
            gains=sum(row['improved'] for row in checks), no_harm=sum(row['safe'] for row in checks),
            safe_gains=sum(row['safe'] and row['improved'] for row in checks),
            pair_gains=sum(row.get('pairs', 0)>0 for row in checks),
            relative=unchanged and all(row['safe'] and row['improved'] and row.get('pairs',1)>0 for row in checks))
    return dict(seal=PIN, scores=totals, pairs=pairs, changes=changes, edges=edges, unbound=unbound,
                checks=criteria, summary=summary, controls=controls,per_run=per_run,earliest=earliest, receipt_times=None,
                corporate_validation=None)


if __name__ == '__main__':
    save('score181', score(*map(Path, sys.argv[1:3])), sys.argv[3:])
