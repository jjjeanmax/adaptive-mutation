"""Paired caller attribution on 413B records. Do not write per-call data."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cadence366c as cad
import capture407b as old
from capture413b import (c, commit, digest, seal_digest, require, verify_or_write,
                         fit, train, Kernel, ResponseBranches, MODES, learn)
from phase_paired416 import Pair, EXTRA, contrast, decisions
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier

ARMS = ('joint', 'no0', 'clock', 'fixed', 'agree', *EXTRA)
CAD = ARMS[2:]
SCHEDULES = 'observed', 'equal'


def trace(row, kernel, graphs, training=False, flip=0):
    events = [(e['received_s'], i, e) for i, e in c.calls(row).items()]
    events.extend((e['time_s'], None, e) for e in row['clients']
                  if e['time_s'] < row['observation_end_s'])
    streams = [Pair(kernel, graphs, timed=True) for _ in range(1 if training else 2)]
    out, counts = {}, [0, 0]
    for stamp, i, e in sorted(events, key=lambda a:a[0]):
        t = int(stamp*1_000_000_000)
        channel = int(i is None)
        missing = counts[channel] % 32 < 4
        counts[channel] += 1
        if channel:
            lane = c.ref.ACTORS.index(e['actor']) ^ flip
            for k, s in enumerate(streams):
                s.finish_at(t, t, lane, None if k and missing else e['status'],
                            elapsed=int(e['latency_ms']*1_000_000))
        else:
            out[i] = tuple(s.start_at(t, t, e['method'], c.operation(e)) for s in streams)
            for k, s in enumerate(streams):
                s.observe(None if k and missing else e['status'],
                          occurred=int(e['occurred_s']*1_000_000_000),
                          elapsed=int(e['latency_ms']*1_000_000))
    return out


def learn_pairs(kernel, graphs):
    data = {n:([], []) for n in ('r04','r05')}
    cnt = Counter()
    for name, _, row, _ in c.inputs(True):
        x, y = data[name]
        inputs = trace(row, kernel, graphs, training=True)
        links = c.ref.compatibility(c.ref.direct(row), row['clients'])
        for i, (entry,) in inputs.items():
            who = links[i][0]
            if who not in c.ref.ACTORS:
                cnt['omitted'] += 1
                continue
            lane = c.ref.ACTORS.index(who)
            cnt[name] += 1
            x.extend(entry[2])
            y.extend((1-lane, lane))
    require(cnt['omitted']==362 and cnt['r04']+cnt['r05']==37936)
    models = []
    for end in (-3, None):
        for x, y in data.values():
            model = HistGradientBoostingClassifier(
                max_iter=80, learning_rate=.1, max_leaf_nodes=15,
                min_samples_leaf=40, max_bins=63, l2_regularization=1.,
                early_stopping=False, random_state=416)
            models.append((model.fit(np.asarray(x)[:, :end], y), end))
    return models, cnt


def predict(models, frames):
    # Frozen pointwise predictors. Batching saves time and does not simulate latency.
    x = np.asarray([vector for entry in frames for vector in entry[2]])
    votes = [model.predict_proba(x[:, :end])[:, 1].reshape(-1, 2)
             for model, end in models]
    for (prior, support, _), row in zip(frames, zip(*votes, strict=True), strict=True):
        extra, probs = decisions(prior[-1], tuple(contrast(a,b) for a,b in row))
        yield prior+extra, probs, support


def main_group(models, frames, base):
    raw = iter(predict(models, [e for pair in frames.values() for e in pair]))
    out = {}
    for i, pair in frames.items():
        modes = []
        for k in range(len(pair)):
            pred, probs, support = next(raw)
            prefix = 'loss_' if k else ''
            prev = tuple(base[i][0][old.ARMS.index(prefix+a)] for a in ARMS[:2])
            modes.append((prev+pred, probs, support))
        out[i] = tuple(modes)
    require(next(raw, None) is None)
    return out


def swapped(frames, reverse):
    require(frames.keys()==reverse.keys())
    for i, pair in frames.items():
        for (prior,support,x),(other,y,z) in zip(pair,reverse[i],strict=True):
            require(x==z[::-1] and support==y[::-1] and
                    prior==tuple(p[::-1] for p in other))


def schedules(kernel, graphs, models):
    seeds = {key:i for i,key in enumerate(sorted(cad.selected()))}
    batch = []
    for rec in cad.cases():
        lines, omitted = cad.tracks(rec)
        if len(lines)!=2:
            continue
        forecasts = {}
        for mode in SCHEDULES:
            events, shared = cad.schedule(lines, mode, seeds[rec['run_id']])
            stream = Pair(kernel, graphs, timed=False)
            frames = {}
            require(len({t for t,*_ in events})==len(events))
            for t, returned, i, item, status in events:
                if returned:
                    stream.finish_at(t, t, item, status)
                else:
                    frames[i] = stream.start_at(t, t, *cad.a.request(item))
                    stream.observe(status)
            decisions_at = {i:f[0] for i,f in zip(
                frames, predict(models,list(frames.values())), strict=True)}
            forecasts[mode] = decisions_at, sorted(shared)
        batch.append((rec, lines, forecasts))
    require(len(batch)==30)
    return batch


def setup():
    graphs, _ = learn()
    source, table = fit()
    rules, edges, _ = train()
    require(digest([sorted((repr(k), v) for k,v in t.items()) for t in table])
            == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    require(digest([sorted(g) for g in graphs]) ==
            json.loads((HERE/'seal413b.json').read_bytes())['summary']['graphs'])
    return graphs, Kernel(ResponseBranches(source,table),edges), rules


def collect():
    graphs, kernel, rules = setup()
    models, sizes = learn_pairs(kernel, graphs)
    print('Training', dict(sizes), flush=True)
    batch = schedules(kernel, graphs, models)
    print('Cadence',len(batch),flush=True)
    seen, pins, checks, rows = set(), [], [], []
    for name,sub,row,rec in c.inputs(False):
        base, _ = old.trace(row, kernel, rules)
        checks.append(digest((name,sub,rec['id'],base)))
        frames = trace(row, kernel, graphs)
        if name not in seen:
            swapped(frames, trace(row,kernel,graphs,flip=1))
            seen.add(name)
        out = main_group(models, frames, base)
        rows.append((name,row,rec,out))
        pins.append(digest((name,sub,rec['id'],out)))
        if len(rows)%50==0:
            print('Archives',len(rows),flush=True)
    require(len(rows)==276 and len(seen)==3 and sum(len(r[-1]) for r in rows)==204786)
    require(seal_digest(checks)==json.loads((HERE/'seal407b.json').read_bytes())['observations'])
    summary = dict(training=sizes, python=sys.version.split()[0], numpy=np.__version__,
                   sklearn=sklearn.__version__, archives=len(rows), schedules=len(batch),
                   reference=seal_digest(checks), arms=list(ARMS))
    pins.extend(digest((rec['run_id'],out)) for rec,_,out in batch)
    return rows, batch, pins, summary


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows, batch, pins, summary = collect()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal416.json').read_bytes())
        require(seal['summary']==summary and seal['blocks']==len(pins)
                and seal['observations']==seal_digest(pins))
    else:
        commit(pins, dict(summary=summary), 'seal416.json')
    from score416 import evaluate
    result = evaluate(rows, batch, summary)
    verify_or_write('results416.json',result)
    print('Scored', result['groups']['total']['full']['actual']['relative'])
