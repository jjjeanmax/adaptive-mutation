"""Additional retrospective replay of 424C on the local R08B service archive.

The two client histories are supplied by the archive. They are separated
using hindsight and do not establish online binding, causality or latency.
No estimates, labels or task identifiers are exported, only aggregates.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture403 import a, c, digest, require, safe
from short424c import train


ARCHIVE = 'afc38f84c6f8cc10d5716466bab5627b759e5e93e816660d3ce9778a1e2d49e0'
TABLES = '137a96a6a0facae8522aab4b72755114da673ce15388142652da9d471edc01a0'
ARMS = {'time': 4, 'order': 5}
LANES = ('legit', 'agent')


def restore():
    require(a.BASE.drive.upper() == 'F:')
    seal = json.loads(safe(HERE/'seal424c.json').read_bytes())
    # Rebuild the old table from its original R04/R05 training partitions.
    # Abort on any deviation, before opening the R08B evaluation file.
    models, _, signature = train()
    require(signature == seal['tables'] == TABLES and list(models) == seal['order'])
    model = models['3/mode']
    require(model.depth == 3 and all(x.bit_count() == 1 for x in model.table.values()))
    return model


def read_archive():
    blob = safe(a.BASE/'BLIND/r08b.compact.json').read_bytes()
    require(sha256(blob).hexdigest() == ARCHIVE)
    rows = json.loads(blob)
    require(len(rows) == len({row['id'] for row in rows}) == 12)
    require(all(row['split'] == 'r08b' for row in rows))
    return rows


def operation(text):
    site, verb, path = text.split(' ')
    target = {'R': 'registry', 'S': 'service'}[site]
    op = a.operation((target, verb, None, path))
    require(a.request(op)[0] == verb)
    return op


def issue(model, data):
    predictions = []
    counts = Counter()
    for rec in data:
        streams = {lane: model.cursor() for lane in LANES}
        rank = Counter()
        out = []
        # Preserve serialization in the compact file even on equal clocks.
        for x in rec['q']:
            lane = x[3]
            op = operation(x[1])
            mask = streams[lane].issue(rank[lane], op)
            out.append(mask)
            counts[op] += 1
            require(type(x[6]) is int and x[6]//100 == x[2])
            streams[lane].finish(x[6])
            rank[lane] += 1
        predictions.append(out)
    require(sum(counts.values()) == 6088 and len(counts) == 8)
    return predictions, counts


def reference(rec):
    # Check that the time label is the last registered state at or before
    # arrival. The second label is taken from the compact archive, with
    # reversals confined to the OLD state at a simultaneous transition.
    times = [r[0] for r in rec['truth']]
    require(times == sorted(set(times)))
    prev = {}
    for x in rec['q']:
        t, lane, qt, qo = x[0], x[3], x[4], x[5]
        require(qt in range(6) and qo in range(6))
        require(lane not in prev or prev[lane] <= t)
        pos = bisect_right(times, t)-1
        # Initialisation of the truth log is not a transition.
        concurrent = pos > 0 and times[pos] == t and rec['truth'][pos][2] != 'start'
        tied = lane == 'agent' and concurrent
        require(int(tied) == x[7])
        if lane == 'legit':
            require(qt == qo == 0)
        else:
            require(pos >= 0 and rec['truth'][pos][1] == qt)
            if qt != qo:
                require(tied and pos > 0 and rec['truth'][pos-1][1] == qo)
        yield lane, tied, concurrent, prev.get(lane) == t, (qt != qo)
        prev[lane] = t


def score(data, predictions):
    groups = {k: defaultdict(Counter) for k in ARMS}
    transitions = Counter()
    for rec, row in zip(data, predictions, strict=True):
        prior = {}
        for x, mask, facts in zip(rec['q'], row, reference(rec), strict=True):
            lane, tied, concurrent, equal_clock, changed = facts
            edges = {}
            for name, pos in ARMS.items():
                q = x[pos]
                bit = 1 << q
                require(mask == 63 or mask.bit_count() == 1)
                values = dict(n=1, correct=int(mask == bit),
                              excluded=int(not mask & bit), uncertain=int(mask == 63))
                switched = (lane, name) in prior and prior[lane, name] != q
                prior[lane, name] = q
                edges[name] = switched
                tags = ['all', f'q{q}', 'routine' if lane == 'legit' else 'participant',
                        'tied' if tied else 'not_tied', 'different' if changed else 'same']
                if concurrent and lane == 'legit':
                    tags.append('routine_same_clock_as_agent_change')
                if equal_clock:
                    tags.append('adjacent_equal_' + lane)
                if switched:
                    tags.extend(('switch', f'to_q{q}', 'switch_tied' if tied else 'switch_not_tied',
                                 'switch_different' if changed else 'switch_same'))
                for tag in tags:
                    groups[name][tag].update(values)
            if any(edges.values()):
                transitions['shared' if all(edges.values()) else
                            ('only_time' if edges['time'] else 'only_order')] += 1

    checks = {}
    for name, table in groups.items():
        require(table['tied']['n'] == 105 and table['different']['n'] == 98)
        require(table['all']['n'] == 6088 and table['routine']['n'] == 4319)
        require(all(v['correct'] + v['excluded'] + v['uncertain'] == v['n']
                    for v in table.values()))
        require(table['switch']['n'] == transitions['shared'] + transitions['only_'+name])
        checks[name] = {}
        for prefix, total in (('', 'all'), ('to_', 'switch')):
            keys = [f'{prefix}q{q}' for q in range(6)]
            require(sum((table[tag] for tag in keys), Counter()) == table[total])
            for tag in keys:
                v = table[tag]
                require(v['n'] > 0)
                checks[name][tag] = dict(hit80=5*v['correct'] >= 4*v['n'],
                                         excl5=20*v['excluded'] <= v['n'])
    require(groups['time']['same'] == groups['order']['same'])
    require(groups['time']['routine'] == groups['order']['routine'])
    return dict(groups=groups, thresholds=checks, switch_positions=transitions)


def run():
    model = restore()
    data = read_archive()
    predictions, operations = issue(model, data)
    fingerprint = digest(predictions)
    result = score(data, predictions)
    require(digest(predictions) == fingerprint)
    result.update(source_sha256=ARCHIVE, tables=TABLES, arm='3/mode',
                  records=len(data), operations=operations, forecast_sha256=fingerprint)
    c.verify_or_write('results_r08_425b.json', result)
    for name, table in result['groups'].items():
        print(name)
        for tag in ('all', 'switch', 'different', 'tied', 'routine'):
            print(tag, dict(table[tag]))


if __name__ == '__main__':
    run()
