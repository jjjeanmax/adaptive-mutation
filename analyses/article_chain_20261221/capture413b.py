"""Compare stable and switchable anonymous transition graphs after a 413 replay."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture413 as prior
from capture413 import (c, commit, digest, seal_digest, require, verify_or_write,
                        fit, train, Kernel, ResponseBranches, Completion, MODES)
from phase_request_channel import column
from phase_line_family413 import Tracker, variants

ARMS = ('joint','no0','clock','both','fixed','pooled','agree','protect')


def learn():
    graphs = set(), set()
    counts = Counter()
    for name, _, row, _ in c.inputs(True):
        require(name in ('r04','r05'))
        links = c.ref.compatibility(c.ref.direct(row), row['clients'])
        returns = [[e['time_s'] for e in row['clients'] if e['actor'] == who]
                   for who in c.ref.ACTORS]
        last = [None, None]
        counts[name] += 1
        for i, e in sorted(c.calls(row).items(), key=lambda x:x[1]['received_s']):
            who = links[i][0]
            if who not in c.ref.ACTORS:
                counts['ambiguous'] += 1
                continue
            lane = c.ref.ACTORS.index(who)
            rank = bisect_right(returns[lane], e['received_s'])
            op = column(e['method'], c.operation(e))
            if last[lane] is not None:
                prev, ok, index = last[lane]
                require(index < rank)
                if index + 1 == rank:
                    graphs[lane].add((prev,ok,op))
                    counts['edges'] += 1
            require(type(e['status']) is int)
            last[lane] = op, e['status']==200, rank
            counts['used'] += 1
    require(counts['used']==37936 and counts['ambiguous']==362)
    return tuple(map(frozenset,sorted(graphs,key=sorted))), counts


def trace(row, kernel, graphs, original, flip=False):
    servers = [(e['received_s'], i, e) for i, e in c.calls(row).items()]
    returns = [(e['time_s'], None, e) for e in row['clients']
               if e['time_s'] < row['observation_end_s']]
    series = sorted(servers + returns, key=lambda a:a[0])
    streams = [Completion(kernel,timed=True) for _ in MODES]
    for s in streams:
        s.profiles = Tracker(graphs), Tracker(graphs)
    out, counts, stats = {}, [0,0], Counter()
    for stamp, i, e in series:
        t = int(stamp*1_000_000_000)
        channel = int(i is None)
        missing = counts[channel] % 32 < 4
        counts[channel] += 1
        if channel:
            lane = c.ref.ACTORS.index(e['actor']) ^ int(flip)
            for k, s in enumerate(streams):
                s.returned(t, lane, None if k and missing else e['status'],
                           elapsed=int(e['latency_ms']*1_000_000))
            continue
        forecasts = []
        op = c.operation(e)
        for k, s in enumerate(streams):
            v = s.issue_at(t, e['method'], op)
            x, probs, support = original[i][k]
            ref = tuple(x[prior.ARMS.index(a)] for a in ARMS[:4])
            extra = variants(v.joint,v.local,s.proposals[0],s.profiles)
            step = -1 if flip else 1
            require((v.joint[::step],v.local[::step])==ref[2:])
            stats[MODES[k]+'_out_of_support'] += int(
                not all(p.fixed.possible for p in s.profiles))
            forecasts.append((ref+tuple(a[::step] for a in extra), probs, support))
        out[i] = tuple(forecasts)
        for k, s in enumerate(streams):
            s.observe(None if k and missing else e['status'],
                      occurred=int(e['occurred_s']*1_000_000_000),
                      elapsed=int(e['latency_ms']*1_000_000))
    return out, stats


def generate():
    graphs, training = learn()
    source, table = fit()
    _, edges, _ = train()
    kernel = Kernel(ResponseBranches(source,table),edges)
    print('Training',dict(training),[len(g) for g in graphs],flush=True)
    total, swapped, pins = Counter(), set(), []
    for item in prior.generate():
        if len(item)==2:
            checks, previous = item
            break
        name, row, rec, original = item
        forecasts, stats = trace(row,kernel,graphs,original)
        if name not in swapped:
            require((forecasts,stats)==trace(row,kernel,graphs,original,True))
            require((forecasts,stats)==trace(row,kernel,graphs[::-1],original))
            swapped.add(name)
        total.update(stats)
        total['operations'] += len(forecasts)
        pins.append(digest((name,rec['id'],forecasts)))
        yield name,row,rec,forecasts
    ref = json.loads((HERE/'seal413.json').read_bytes())
    require(len(pins)==276 and total['operations']==204786 and
            seal_digest(checks)==ref['observations'] and previous==ref['summary']
            and len(swapped)==3)
    yield pins, dict(training=training, original=ref['observations'],
                     graph_sizes=[len(g) for g in graphs],
                     graphs=digest([sorted(g) for g in graphs]),
                     checks=total, forecasts=digest(pins), arms=list(ARMS))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows = list(generate())
    pins, summary = rows.pop()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal413b.json').read_bytes())
        require(seal['summary']==summary and seal['blocks']==len(pins)
                and seal['observations']==seal_digest(pins))
    else:
        commit(pins, dict(summary=summary), 'seal413b.json')
    from score413 import score
    result = score(rows, summary, ARMS, 'fixed')
    ref = json.loads((HERE/'results413.json').read_bytes())
    require(result.pop('calibration')==ref['calibration'])
    for name, modes in result['groups'].items():
        for mode, tags in modes.items():
            for tag, data in tags.items():
                for a in ARMS[:4]:
                    require(data[a]==ref['groups'][name][mode][tag][a])
    verify_or_write('results413b.json', result)
    print('Scored', result['groups']['total']['full']['actual']['fixed'])
