"""One balanced comparison with the previous partial table under the same load."""
from itertools import permutations
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel368 import setup, selected, require, collect, commit, score, Channel
from phase_request_factored import Fused, factor

ARMS = ('control', 'channel', 'factor', 'fused')


def compare(blocks):
    changes = {}
    for group in ('single', 'paired'):
        for arm in ('factor', 'fused'):
            for view in ('admit', 'executor'):
                def timely(block, name):
                    return sum(v[4] for v in block['arms'][name]['phases'][view].values())
                diffs = [timely(b, arm)-timely(b, 'channel') for b in blocks
                         if b['group'] == group]
                changes['/'.join((arm, view, group))] = dict(
                    more=sum(x>0 for x in diffs), less=sum(x<0 for x in diffs),
                    equal=diffs.count(0), delta=sum(diffs), per_block=diffs)
    return changes


if __name__ == '__main__':
    check = json.loads((HERE/'equality368b.json').read_bytes())
    require(check['archives'] == json.loads((HERE/'equality367.json').read_bytes()))
    source, compiled, prepared, timing = setup()
    before = perf_counter_ns()
    full = factor(compiled)
    timing['factor_ns'] = perf_counter_ns()-before
    require(len(prepared.rows) == 16384)
    require(check['exact'] == len(full.rows.exact) and check['methods'] == len(full.rows.methods))
    plans = list(permutations(ARMS))
    Random(368_019).shuffle(plans)
    data = list(selected())
    require(len(data) == len(plans) == 24)
    models = dict(intake=compiled, control=None, channel=prepared, factor=full, fused=full)
    factories = dict(factor=Channel, fused=Fused)
    rows = [collect(j, rec, plans[j], models, factories) for j, rec in enumerate(data)]
    for row in rows:
        count = len(row['live']['control'][0])
        for arm in ('factor', 'fused'):
            require(row['live'][arm][3] == {'hit': count})
    seal = commit(rows, timing, 'seal368b.json')
    result = score(rows, data, ARMS, arrival_bound=True)
    result['diff'] = compare(result['records'])
    result['hits'] = {a:sum(r['live'][a][3]['hit'] for r in rows) for a in ARMS[1:]}
    with (HERE/'results368b.json').open('x', encoding='utf8', newline='\n') as f:
        json.dump(dict(seal=seal, **result), f, sort_keys=True, separators=(',', ':'))
        f.write('\n')
    print(result['hits'], result['live']['factor/admit/paired/all'])
