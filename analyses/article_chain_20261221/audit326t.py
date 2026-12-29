"""Second tally of local, 250 ms and pre-return counts using sealed clocks."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live326t as run
from live326t import check
from score321t import tc, D
from score294 import metadata


def verify(root):
    doc = json.loads((HERE/'scores326t.json').read_bytes())
    logs = run.load(doc['capture'])
    frames = json.loads(run.v.DEST.read_bytes())['records']
    counts, entry = Counter(), Counter()
    for i, (rec, source) in enumerate(zip(run.cap.a.ARCH.m.source(root), metadata(root), strict=True)):
        if i not in run.FULL:
            continue
        _, _, first, truth = source
        labels = truth['primary']
        intervals,_ = tc.spans(rec, [(q,truth['ordered'][j],j in first) for j,q in enumerate(labels)])
        for mode in run.MODES:
            rows = logs.pop((i,mode))
            check(bytes(r[11] for r in rows)==run.cap.unpack(frames[f'{i}/{mode}'])[1::5])
            for q,r in zip(labels,rows,strict=True):
                counts[q,'n'] += 1
                counts[q,'correct_in_250'] += (r[5]<r[6] and r[11]==r[12]==1<<q and r[8]<250000000)
                counts[q,'excluded'] += not r[11] & (1<<q)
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
        check(doc['totals'][f'primary/{q}'][k]==n)
    for (q,k),n in entry.items():
        check(doc['transitions'][f'first/{q}'][k]==n)
    print('Verified local and first calls for six phases')


if __name__=='__main__':
    verify(Path(sys.argv[1]))
