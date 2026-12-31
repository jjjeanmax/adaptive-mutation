"""Two methods prepared from each strictly earlier job prefix. PLAN385B."""
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture385 import HERE, LANES, check, digest, masked, series, store
from phase_dispatch_language import ALL, Learner, Prepared, extend

ARMS = ('exact','runs','exact_routine','runs_routine')
LOSSES = range(-1,32)


def controls(name):
    pin = json.loads((HERE/'negative316.json').read_bytes())['files'][name]
    raw = (HERE/(name+'.json')).read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==pin)
    return json.loads(raw)['rows']


def train():
    learners = [Learner(collapse=b) for b in (False,True)]
    for i,r in enumerate(series('316')):
        stamps = [s for s,q in r['ref']]
        for lane, field in enumerate(LANES):
            for job in r[field]:
                for learn in learners:
                    h = ()
                    for c in job['calls']:
                        if c['send']>=r['stop']:
                            break
                        j = bisect_right(stamps,c['send'])-1
                        check(j>=0)
                        learn.add(i,h,c['verb'],r['ref'][j][1] if lane else 0)
                        h = extend(h,c['verb'],c['status'],learn.collapse)
    base = tuple(x.freeze() for x in learners)
    tasks=controls('routine315')+controls('routine315b')
    check(len(tasks)==304)
    for i,job in enumerate(tasks,24):
        for learn in learners:
            h = ()
            for c in job['calls'][:-1]:
                h = extend(h,c['method'],c['status'],learn.collapse)
            learn.add(i,h,job['calls'][-1]['method'],0)
    return base + tuple(x.freeze() for x in learners)


def predict_job(tables, calls, offset=-1, rank=0):
    machines = [Prepared(t) for t in tables]
    out = []
    for i,c in enumerate(calls):
        # Both outcomes fixed before inspecting the current method.
        prepared = [m.alternatives() for m in machines]
        out.append(prepared)
        method = c.get('verb',c.get('method'))
        check([m.take(i,method) for m in machines] == [p[method] for p in prepared])
        value = None if masked(rank+i,offset) else c['status']
        for m in machines:
            m.returned(i,value)
    for m in machines:
        m.retire()
    return out


def project(row,tables):
    out=[]
    for field in LANES:
        rank=0
        for job in row[field]:
            calls = job['calls']
            out.append([predict_job(tables,calls,k,rank) for k in LOSSES])
            rank += len(calls)
    return out


def train_seal(tables):
    return [digest(sorted((str(k),v) for k,v in t.rows.items())) for t in tables]


def run():
    tables = train()
    forecasts = [digest(project(row,tables)) for row in series('316c')]
    control = [predict_job(tables,job['calls']) for job in controls('routine316')]
    check(len(forecasts)==24 and len(control)==120)
    store('seal385b.json',dict(tables=train_seal(tables),series=forecasts,control=digest(control)))
    print('model keys', [len(t.rows) for t in tables], 'seal',digest(forecasts))


if __name__ == '__main__':
    run()
