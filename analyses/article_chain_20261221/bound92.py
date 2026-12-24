"""Independent bound for the delayed stream from original r06 event times."""
from audit91 import FILE, PROFILES, HORIZON, Counter, anchors, check, rows, read, runs, Path
from audit92 import METHODS
import sys
import json
import tarfile


def available(events):
    # Same binary floating point clock as the archive replay, before any
    # encoding of observations or application of the classifiers.
    arrivals = sorted((e['received_s']+.050, e['occurred_s']) for e in events)
    j = 0
    last = -1.
    for tick in range(4,481,4):
        while j<len(arrivals) and arrivals[j][0]<tick*.05:
            last = max(last,arrivals[j][1])
            j += 1
        yield last>=(tick-4)*.05


def compute(root):
    records = runs(root)
    log = rows('delay',92,METHODS,records)
    results = read('delay92_result')['profiles']
    count = {p:[Counter() for _ in range(6)] for p in PROFILES}
    moves = Counter()
    seen = set()
    with tarfile.open(root/FILE) as arc:
        for member in arc:
            if not (member.isfile() and '/runs/' in member.name and member.name.endswith('.json')):
                continue
            r = json.load(arc.extractfile(member))
            uid = r['run_id']
            check(uid in records and uid not in seen)
            seen.add(uid)
            p,ts,qs = records[uid]
            moves.update((a,b) for a,b,t in zip(qs,qs[1:],ts[1:]) if t<HORIZON)
            for fresh,(q,_,valid,calls) in zip(available(r['events']),anchors(log[uid],ts,qs),strict=True):
                cell = count[p][q]
                cell['n'] += 1
                if not fresh:
                    check(calls==[6,6,6])
                    cell['unavailable'] += 1
                elif valid:
                    cell['max_timely'] += 1
                else:
                    cell['late_or_censored'] += 1
    check(seen==set(records))
    for p,cells in count.items():
        for q,c in enumerate(cells):
            for m in METHODS:
                d = results[p][m]['detail']['q'+str(q)]
                check(all(c[k]==d[k] for k in ('n','unavailable','max_timely')))
            c['required'] = (4*c['n']+4)//5
    return count,moves


if __name__=='__main__':
    counts,edges = compute(Path(sys.argv[1]))
    for profile,group in counts.items():
        for q,c in enumerate(group):
            if q==0 or c['max_timely']<c['required']:
                print(profile,q,dict(c))
    print(sorted(edges.items()))
