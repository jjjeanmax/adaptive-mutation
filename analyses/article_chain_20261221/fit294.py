"""Fit discrete position and local phase intervals. No evaluation data."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
import capture293 as new
from capture293 import HERE, a, check, verify_or_write
import fit222 as f
import phase_request_bracket as rule


MODEL = HERE/'model294.json'


def pins():
    paths = (Path(__file__),HERE/'PLAN294.md',Path(rule.__file__),Path(new.c.fit.__file__),
             Path(f.__file__),a.LAB/'phase_request_return_rank.py')
    return {p.name:a.c.digest(p) for p in paths}


def interval(rec, stamps, lane, j, q):
    mask = 1 << q
    if lane:
        t = rec['events'][j]['received_s']
        k = bisect_right(stamps,t)
        deadline = round(t*1e9) + 16_000_000
        while (k < len(stamps) and stamps[k] < rec['observation_end_s']
               and round(stamps[k]*1e9) <= deadline):
            mask |= 1 << rec['truth'][k]['state']
            k += 1
    return mask


def fit(folder):
    model = dict(pins=pins())
    for part in ('train','validation'):
        cohort, rows, available = rule.Cohort(), Counter(), Counter()
        for i,rec in enumerate(a.source(folder,part)):
            refs = a.ARCH.p.targets(rec)
            events = list(f.timed(rec))
            stamps = [r['time_s'] for r in rec['truth']]
            targets = {}
            for j,(lane,q) in refs.items():
                if lane is not None:
                    phase = q if lane else 0
                    targets[j] = (lane,phase,interval(rec,stamps,lane,j,phase))
            for mode in f.MODES:
                for j,(states,at,verb,site,kind) in new.c.fit.frames(events,i,mode):
                    rows[mode] += 1
                    if j not in targets:
                        continue
                    lane,q,future = targets[j]
                    keys = {rule.position(s[lane],at,verb,site) for s in states}
                    keys.discard(None)
                    if keys:
                        available[mode] += 1
                    for key in keys:
                        cohort.add(i,key,q,future)
        check(rows == dict.fromkeys(f.MODES,a.N[part]))
        model[part] = dict(total=rows,available=available,contexts=list(cohort.summary()))
        print(part,rows,available,len(model[part]['contexts']),flush=True)
    return model


def load(own):
    data = json.loads(MODEL.read_bytes())
    check(data['pins']==pins())
    def table(part):
        return {tuple(key):v for key,v in data[part]['contexts']}
    return rule.Bracket(table('train'),table('validation'),own)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(MODEL,fit(Path(sys.argv[1])),bool(sys.argv[2:])))
