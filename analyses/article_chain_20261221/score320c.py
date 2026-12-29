"""Audit changes on the exact same five visible operations per schedule."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture320c as run
from capture320c import c, digest, cap, check

DEST = HERE/'scores320c.json'
SEAL = '96b00486e72f91968895e4685302ca452836aff3167750cd05544534409ab2f9'


def measure(values, old, full):
    n = Counter()
    for x, y, z in zip(values, old, full, strict=True):
        n['n'] += 1
        n['correct'] += x==1
        n['excluded'] += not (x&1)
        n['retained_uncertain'] += x!=1 and bool(x&1)
        n['gained'] += x==1 and y!=1
        n['lost'] += x!=1 and y==1
        n['new_errors'] += bool(y&1) and not x&1
        n['recovered'] += not y&1 and bool(x&1)
        n['different_full'] += x!=z
    check(n['n']==2250)
    return n


def classify(loss, rows):
    counts = Counter()
    obs = iter(rows)
    for order, kinds, step in run.a.old.c.b.cases():
        history = {'A':'', 'B':'' if loss & 4 else 'HJ'}
        stream = tuple(run.a.old.c.b.observations('opened',order,kinds,step))
        for lane, req in zip(order,stream[8::2],strict=True):
            path = history[lane] + {2:'C',4:'H',5:'R'}[req[1].kind]
            history[lane] = path
            mask = next(obs)[-1]
            if not mask&1:
                counts[f'{lane}/{path}/{mask}'] += 1
    check(next(obs,None) is None)
    return counts


def audit():
    check(digest(run.DEST)==SEAL)
    doc = json.loads(run.DEST.read_bytes())
    check(doc['pins']==run.pins())
    prior = json.loads(c.DEST.read_bytes())['results']
    scores, errors = {}, {}
    for start in c.b.START:
        old = {k:c.unpack(v) for k,v in prior[start]['omitted'].items()}
        for loss in range(8):
            errors[f'{start}/{loss}'] = classify(loss,old[str(loss)])
            for variant in run.VARIANTS:
                k = f'{start}/{loss}/{variant}'
                available = c.prev.unpack(doc['stored'][k])
                scores[k] = {}
                for col,name in enumerate(doc['columns']):
                    i = c.ARMS.index(name)
                    values = [r[col] for r in available]
                    before = [r[i] for r in old[str(loss)]]
                    full = [r[i] for r in old['0']]
                    stats = measure(values,before,full)
                    scores[k][name] = stats
                    if variant in ('wrong','client','auth') or loss & 3 == 0:
                        check(values == before)
                    if variant == 'both':
                        check(values == [r[i] for r in old[str(loss & 4)]])
    return dict(scores=scores,prior_errors=errors, source=SEAL, code=digest(Path(__file__)))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(cap.verify_or_write(DEST, audit(), len(sys.argv)==2))
