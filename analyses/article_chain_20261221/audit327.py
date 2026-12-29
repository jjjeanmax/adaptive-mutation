"""Second tally from the frozen paired clocks, without recomputing predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live327 as run
from live327 import check
from score321t import tc, D
from score294 import metadata


def verify(root):
    doc = json.loads((HERE/'scores327.json').read_bytes())
    check(doc['capture'] == run.digest(run.DEST))
    _, arms = run.load()
    observed = list(metadata(root))
    for arm, logs in arms.items():
        scores = doc['arms'][arm]
        counts, entry = Counter(), Counter()
        violations = set()
        for i, (rec, source) in enumerate(zip(run.cap.a.ARCH.m.source(root), observed, strict=True)):
            if i not in run.FULL:
                continue
            _, _, first, truth = source
            labels = truth['primary']
            intervals,_ = tc.spans(rec, [(q,truth['ordered'][j],j in first) for j,q in enumerate(labels)])
            for mode in run.MODES:
                rows = logs.pop((i,mode))
                by_phase = defaultdict(Counter)
                for q,r in zip(labels,rows,strict=True):
                    valid = r[5]<r[6] and r[11]==r[12]==1<<q and r[8]<250000000
                    item = dict(n=1, correct_in_250=valid, excluded=not r[11] & (1<<q),
                                upper=valid and all(r[8]<t for t in (*r[:4],r[9])))
                    by_phase[q].update(item)
                    counts.update({(q,k):v for k,v in item.items()})
                for q,c in by_phase.items():
                    if 5*c['upper']<4*c['n'] or 20*c['excluded']>c['n']:
                        violations.add((i,mode,q,c['upper'],c['n'],c['excluded']))
                for _,q,deadline,points in intervals:
                    entry[q,'n'] += 1
                    if not points:
                        continue
                    pos, at, returned = points[0]
                    r = rows[pos]
                    end = at + D(r[8])*tc.NS
                    ok = r[5]<r[6] and r[11]==r[12]==1<<q and end<deadline
                    entry[q,'clock_only'] += ok
                    entry[q,'clock_return'] += ok and end<returned
        check(not logs)
        for (q,k),n in counts.items():
            check(scores['totals'][f'primary/{q}'][k]==n)
        for (q,k),n in entry.items():
            check(scores['transitions'][f'first/{q}'][k]==n)
        control = scores['passes']['primary/upper']
        check(violations == set(map(tuple,control['violations'])))
        check(control['modes'] == len(set(run.MODES)-{v[1] for v in violations}))
        primary = scores['totals']['primary']
        check(primary['correct_in_250']==primary['correct'] and not primary['same_tick'])
        stages = [primary[k] for k in ('correct','before_engine','instant','common')]
        check(stages == sorted(stages,reverse=True))
        print(arm, 'current passes',control['modes'],'missed by stage',
              [a-b for a,b in zip(stages,stages[1:])])


if __name__=='__main__':
    verify(Path(sys.argv[1]))
