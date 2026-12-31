"""Passive joint reconstruction on the full archives from study 402.

No primary data written. Freeze forecasts for all calls before opening the
evaluation joins. The stream receives anonymous return lanes only at return.
"""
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
from phase_joint_paths406 import ARMS as MODES, Joint, Kernel

ARMS = ('prev', 'graph', *MODES, 'loss_graph', *('loss_'+m for m in MODES))


def trace(row, params, g, kernel):
    base = c.Observer(*params)
    graphs = c.Parallel(g), c.Parallel(g)
    joint = Joint(kernel), Joint(kernel)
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
            base.return_at(t, lane, status)
            for k in (0, 1):
                code = None if k and missing else status
                graphs[k].returned(lane, code)
                joint[k].returned(t, lane, code)
            continue
        method, op = e['method'], c.operation(e)
        prev = base.issue_at(t, method, op)[-1].masks
        out[i] = (prev, graphs[0].issue(op), *joint[0].issue_at(t, method, op),
                  graphs[1].issue(op), *joint[1].issue_at(t, method, op))
        require(len(out[i]) == len(ARMS))
        status = e['status']
        base.observe(status)
        for k in (0, 1):
            code = None if k and missing else status
            graphs[k].observe(code)
            joint[k].observe(code)
    return out, dict(operations=counts[0], returns=counts[1],
                     full_peak=joint[0].peak, loss_peak=joint[1].peak)


def records():
    params = c.fit()
    source, table = fit()
    expected = json.loads((HERE/'seal369.json').read_bytes())['tables']
    for rules in (table, params[1]):
        require(digest([sorted((repr(k), v) for k, v in t.items()) for t in rules])
                == expected)
    learner, train = c.training()
    edges = {(u[1], v[1]) for u, v in learner.edges if u is not None}
    kernel = Kernel(ResponseBranches(source, table), edges)
    graph = learner.freeze()
    print('training', dict(train), len(edges), flush=True)
    total = Counter()
    checksums = []
    for name, sub, row, rec in c.inputs(False):
        forecasts, stats = trace(row, params, graph, kernel)
        for k, v in stats.items():
            total[k] = max(total[k], v) if k.endswith('_peak') else total[k]+v
        checksums.append(digest((name, sub, rec['id'], forecasts)))
        if len(checksums) % 60 == 0:
            print('Observed', len(checksums), dict(total), flush=True)
        yield name, sub, row, rec, forecasts
    require(len(checksums) == 276 and total['operations'] == 204786)
    yield checksums, dict(training=train, op_edges=len(edges), checks=total,
                          forecasts=digest(checksums), arms=list(ARMS))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows = list(records())
    signatures, summary = rows.pop()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal406.json').read_bytes())
        require(seal['summary'] == summary and seal['blocks'] == len(signatures)
                and seal['observations'] == seal_digest(signatures))
    else:
        commit(signatures, dict(summary=summary), 'seal406.json')
    from score406 import score
    result = score(rows, summary, ARMS)
    verify_or_write('results406.json', result)
    print('Scored', len(rows), result['archives']['total']['after_gap']['rank'])
