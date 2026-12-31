"""Paired, passive predictions on the same calls as 407B. No raw files written."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture407b as old
from capture407b import (c, digest, require, commit, seal_digest, Kernel, fit,
                         train, ResponseBranches, verify_or_write)
from phase_line_completion413 import Completion

ARMS = ('joint', 'no0', 'clock', 'profile', 'guard', 'both', 'both_guard')
MODES = ('full', 'loss')


def trace(row, kernel, control, flip=False):
    servers = [(e['received_s'], i, e) for i, e in c.calls(row).items()]
    returns = [(e['time_s'], None, e) for e in row['clients']
               if e['time_s'] < row['observation_end_s']]
    series = sorted(servers + returns, key=lambda a: a[0])
    require(row['clock'] == 'common_monotonic_in_one_process')
    models = [(Completion(kernel, timed=False), Completion(kernel, timed=True))
              for _ in MODES]
    out, counts, stats = {}, [0,0], Counter()
    for stamp, i, e in series:
        t = int(stamp*1_000_000_000)
        channel = int(i is None)
        missing = counts[channel] % 32 < 4
        counts[channel] += 1
        if channel:
            lane = c.ref.ACTORS.index(e['actor']) ^ int(flip)
            for k, (plain, timed) in enumerate(models):
                code = None if k and missing else e['status']
                plain.returned(t, lane, code)
                timed.returned(t, lane, code, elapsed=int(e['latency_ms']*1_000_000))
            continue
        forecasts = []
        op = c.operation(e)
        for k, (plain, timed) in enumerate(models):
            u = plain.issue_at(t, e['method'], op)
            v = timed.issue_at(t, e['method'], op)
            orig = tuple(control[i][0][old.ARMS.index(('loss_' if k else '')+a)]
                         for a in ('joint','no0'))
            require(u.joint[::(-1 if flip else 1)] == orig[0])
            answers = (u.joint,orig[1],v.joint,u.local,u.guarded,v.local,v.guarded)
            if flip:
                answers = tuple(x if j == 1 else x[::-1] for j,x in enumerate(answers))
            pairs = u.probability0, v.probability0
            forecasts.append((answers, tuple(1-p for p in pairs) if flip else pairs,
                              tuple(bool(x) for x in v.support[::(-1 if flip else 1)])))
        out[i] = tuple(forecasts)
        for k, (plain, timed) in enumerate(models):
            code = None if k and missing else e['status']
            plain.observe(code)
            timed.observe(code, occurred=int(e['occurred_s']*1_000_000_000),
                          elapsed=int(e['latency_ms']*1_000_000))
    for mode, ms in zip(MODES, models, strict=True):
        for name, stream in zip(('order','nested'), ms, strict=True):
            stats[mode+'_'+name] = stream.unresolved
    return out, stats


def generate():
    source, table = fit()
    require(digest([sorted((repr(k), v) for k, v in t.items()) for t in table])
            == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rules, edges, training = train()
    kernel = Kernel(ResponseBranches(source, table), edges)
    print('Training',dict(training),flush=True)
    total, swapped, checks, pins = Counter(), set(), [], []
    for name, sub, row, rec in c.inputs(False):
        control, _ = old.trace(row, kernel, rules)
        checks.append(digest((name, sub, rec['id'], control)))
        forecasts, stats = trace(row, kernel, control)
        if name not in swapped:
            mirror, ms = trace(row, kernel, control, True)
            require(stats == ms and forecasts.keys() == mirror.keys())
            for i, item in forecasts.items():
                for (a, p, s), (b, q, z) in zip(item, mirror[i], strict=True):
                    require(a == b and s == z and all(abs(x-y)<1e-14
                            for x,y in zip(p,q,strict=True)))
            swapped.add(name)
        total.update(stats)
        total['operations'] += len(forecasts)
        pins.append(digest((name, sub, rec['id'], forecasts)))
        if len(pins) % 50 == 0:
            print(len(pins), total['operations'], flush=True)
        yield name, row, rec, forecasts
    ref = json.loads((HERE/'seal407b.json').read_bytes())
    require(len(pins)==276 and total['operations']==204786 and
            seal_digest(checks)==ref['observations'] and len(swapped)==3)
    yield pins, dict(training=training, original=ref['observations'],
                     checks=total, forecasts=digest(pins), arms=list(ARMS))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows = list(generate())
    pins, summary = rows.pop()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal413.json').read_bytes())
        require(seal['summary']==summary and seal['blocks']==len(pins)
                and seal['observations']==seal_digest(pins))
    else:
        commit(pins, dict(summary=summary), 'seal413.json')
    from score413 import score
    result = score(rows, summary)
    verify_or_write('results413.json', result)
    print('Scored', result['groups']['total']['full']['actual']['both'])
