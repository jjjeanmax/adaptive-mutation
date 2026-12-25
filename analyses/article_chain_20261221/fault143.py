"""Remove a known service record in an isolated pre-admission copy."""
from copy import deepcopy
from collections import Counter
from pathlib import Path
import sys
import checked143 as bench
from checked143 import (p, f, v, MODES, read, save, digest, check, HERE, Query,
                        PreparedObserver, Witness, Completion, Switches, clock,checked)


def once(s,tick,q,service):
    current,active = Query(*q),Query(*q)
    start = clock()
    return checked(s,s.version,tick,q,current,start,True,s.owner,active,
                   start,True,service,service)


def audit(root):
    p.provenance(root)
    check(digest(HERE/'times143.json')==bench.TRACE)
    old = read('times143')['batches']
    model = p.models()
    scores = {}
    for mode in MODES:
        counts = Counter()
        for i,r in enumerate(p.m.source(root)):
            obs = Switches(PreparedObserver(*model))
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            objects = {row[1][0]:row[1][2][0] for row in rows}
            status = {a[0]:b[1] for _,a,b in rows}
            services = {}
            missing = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
            answers = iter(p.unpack(old[f'1/{mode}/{i}'][1]))
            found = False
            counts['runs'] += 1
            for tick,calls in f.groups(rows):
                for q,_ in calls:
                    service = services.setdefault(objects[q.request],len(services))
                    target = next(answers)[2]
                    eligible = q.before in obs.history and target.bit_count()==1
                    if eligible:
                        # Keep all previous entries and the active version in the copy.
                        damaged = deepcopy(obs)
                        check(damaged.version is damaged.owner.version)
                        del damaged.history[q.before]
                        value = once(damaged,tick,q,service)
                        counts['eligible'] += 1
                        counts['all'] += int(value==63)
                        counts['single'] += int(value.bit_count()==1)
                        counts['invalidated'] += int(not damaged.valid)
                        found = True
                    check(once(obs,tick,q,service)==target)
                    if found:
                        break
                if found:
                    break
                batch = []
                for q,after in calls:
                    src,bit = copies[q.request,q.before,after,objects[q.request]]
                    w = Witness(q,after,tick,src,bit) if src else None
                    gap = next(missing)
                    batch.append((Completion(q,after,200 if gap else status[q.request],not gap),w))
                check(obs.finish(tick,tuple(batch),complete=True))
        scores[mode] = counts
    return dict(pins=bench.pins(),scores=scores)


if __name__=='__main__':
    save('fault143',audit(Path(sys.argv[1])),sys.argv[2:])
