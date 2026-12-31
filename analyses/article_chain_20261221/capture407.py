"""Passive two-lane replay. Bind the forecasts before evaluating assignments."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import capture402 as c
from calibration369 import fit, digest, require, verify_or_write
from channel368 import commit, digest as seal_digest
from phase_response_branches import ResponseBranches
from phase_joint_paths406 import Kernel
from phase_line_marginals407 import Counts, Rules, Marginal

MODES = ('paths', 'step', 'joint', 'odds', 'pick')
ARMS = ('op_all', 'op_mode', *MODES, *('loss_'+m for m in MODES))


def train():
    tables = {'r04': Counts(), 'r05': Counts()}
    stats = Counter()
    for name, _, row, rec in c.inputs(True):
        ev = c.ref.direct(row)
        links = c.ref.compatibility(ev, row['clients'])
        returns = [[e['time_s'] for e in row['clients'] if e['actor'] == who]
                   for who in c.ref.ACTORS]
        last, ranks = [None, None], [-1, -1]
        stats[name] += 1
        used = 0
        for i, e in sorted(c.calls(row).items(), key=lambda x: x[1]['received_s']):
            who = links[i][0]
            if who not in c.ref.ACTORS:
                stats['ambiguous'] += 1
                continue
            lane = c.ref.ACTORS.index(who)
            t = e['received_s']
            rank = bisect_right(returns[lane], t)
            r = rec['rows'][used]
            require([e['target'], e['method'], e['path'], e['status'], who, t] ==
                    r[:2]+r[3:6]+[r[7]])
            require(rank > ranks[lane])
            op = c.operation(e)
            adjacent = rank == ranks[lane]+1
            tables[name].add(op, r[6], last[lane], adjacent=adjacent)
            stats['skipped_edges'] += not adjacent
            last[lane], ranks[lane] = op, rank
            used += 1
        require(used == len(rec['rows']))
        stats['used'] += used
    old = json.loads((HERE/'seal406.json').read_bytes())['summary']
    require(all(stats[k] == old['training'][k]
                for k in ('r04', 'r05', 'ambiguous', 'used', 'skipped_edges')))
    a, b = tables.values()
    edges = {(u, v) for u, v in a.transitions + b.transitions if u is not None}
    require(len(edges) == old['op_edges'])
    stats['edges'] = len(edges)
    return Rules(a, b), edges, stats


def trace(row, kernel, rules):
    joint = Marginal(kernel, rules), Marginal(kernel, rules)
    series = [(e['received_s'], i, e) for i, e in c.calls(row).items()]
    series.extend((e['time_s'], None, e) for e in row['clients']
                  if e['time_s'] < row['observation_end_s'])
    series.sort(key=lambda x: x[0])
    out = {}
    counts = [0, 0]
    for stamp, i, e in series:
        t = round(stamp*1_000_000_000)
        channel = int(i is None)
        missing = counts[channel] % 32 < 4
        counts[channel] += 1
        if channel:
            lane = c.ref.ACTORS.index(e['actor'])
            status = e['status']
            for k in (0, 1):
                joint[k].returned(t, lane, None if k and missing else status)
            continue
        method, op = e['method'], c.operation(e)
        x, p = joint[0].issue_at(t, method, op)
        y, q = joint[1].issue_at(t, method, op)
        forecasts = (*rules.controls[op], *x, *y)
        require(len(forecasts) == len(ARMS))
        out[i] = forecasts, (p[0], q[0])
        status = e['status']
        for k in (0, 1):
            joint[k].observe(None if k and missing else status)
    return out, dict(operations=counts[0], returns=counts[1],
                     full_peak=joint[0].peak, loss_peak=joint[1].peak)


def records():
    source, table = fit()
    expected = json.loads((HERE/'seal369.json').read_bytes())['tables']
    require(digest([sorted((repr(k), v) for k, v in t.items()) for t in table])
            == expected)
    rules, edges, training = train()
    kernel = Kernel(ResponseBranches(source, table), edges)
    print('training', dict(training), flush=True)
    total = Counter()
    checksums = []
    for name, sub, row, rec in c.inputs(False):
        forecasts, stats = trace(row, kernel, rules)
        for k, v in stats.items():
            total[k] = max(total[k], v) if k.endswith('_peak') else total[k]+v
        checksums.append(digest((name, sub, rec['id'], forecasts)))
        if len(checksums) % 60 == 0:
            print('Observed', len(checksums), dict(total), flush=True)
        yield name, sub, row, rec, forecasts
    require(len(checksums) == 276 and total ==
            json.loads((HERE/'seal406.json').read_bytes())['summary']['checks'])
    yield checksums, dict(training=training, checks=total,
                          forecasts=digest(checksums), arms=list(ARMS))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows = list(records())
    signatures, summary = rows.pop()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal407.json').read_bytes())
        require(seal['summary'] == summary and seal['blocks'] == len(signatures)
                and seal['observations'] == seal_digest(signatures))
    else:
        commit(signatures, dict(summary=summary), 'seal407.json')
    from score407 import score
    result = score(rows, summary, ARMS)
    verify_or_write('results407.json', result)
    print('Scored', len(rows), result['archives']['total']['actual']['pick'])
