"""Passive two-lane replay. Bind the forecasts before evaluating assignments."""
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
from capture407 import train, ARMS as PREVIOUS
from phase_line_guards407b import Cautious

MODES = ('paths', 'step', 'joint', 'odds', 'pick', 'common0', 'overlap', 'no0')
ARMS = ('op_all', 'op_mode', *MODES, *('loss_'+m for m in MODES))


def trace(row, kernel, rules):
    joint = Cautious(kernel, rules), Cautious(kernel, rules)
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
    controls = []
    indices = tuple(ARMS.index(name) for name in PREVIOUS)
    for name, sub, row, rec in c.inputs(False):
        forecasts, stats = trace(row, kernel, rules)
        for k, v in stats.items():
            total[k] = max(total[k], v) if k.endswith('_peak') else total[k]+v
        old = {i: (tuple(arms[k] for k in indices), probs)
               for i, (arms, probs) in forecasts.items()}
        controls.append(digest((name, sub, rec['id'], old)))
        checksums.append(digest((name, sub, rec['id'], forecasts)))
        if len(checksums) % 60 == 0:
            print('Observed', len(checksums), dict(total), flush=True)
        yield name, sub, row, rec, forecasts
    require(len(checksums) == 276 and total ==
            json.loads((HERE/'seal406.json').read_bytes())['summary']['checks'])
    previous = json.loads((HERE/'seal407.json').read_bytes())['observations']
    require(seal_digest(controls) == previous)
    yield checksums, dict(training=training, checks=total,
                          forecasts=digest(checksums), original=previous, arms=list(ARMS))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--score']))
    rows = list(records())
    signatures, summary = rows.pop()
    if sys.argv[1:]:
        seal = json.loads((HERE/'seal407b.json').read_bytes())
        require(seal['summary'] == summary and seal['blocks'] == len(signatures)
                and seal['observations'] == seal_digest(signatures))
    else:
        commit(signatures, dict(summary=summary), 'seal407b.json')
    from score407 import score
    result = score(rows, summary, ARMS)
    reference = json.loads((HERE/'results407.json').read_bytes())
    for name in reference['archives']:
        for tag, values in reference['archives'][name].items():
            for arm, metrics in values.items():
                require(result['archives'][name][tag][arm] == metrics)
    require(result['reliability'] == reference['reliability'])
    concise = {name: {tag: {arm: v for arm, v in data.items() if arm not in PREVIOUS}
                     for tag, data in groups.items()}
               for name, groups in result['archives'].items()}
    verify_or_write('results407b.json', dict(summary=summary, archives=concise))
    print('Scored', len(rows), result['archives']['total']['actual']['common0'])
