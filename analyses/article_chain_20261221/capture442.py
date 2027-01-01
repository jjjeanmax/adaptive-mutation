"""442. Passive replay, per-task retirement flags and arbitrary missing codes."""
from collections import Counter, defaultdict, deque
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from bounds441d import empty, accumulate, KEYS, STATES, METRICS, pattern, self_test
from capture441c import fit, TYPES, require, PHASES
from capture402 import inputs, a, calls, PINS
from capture403 import records
from channel368 import commit, digest
from verify424c import read_set
from phase_retirement442 import Retirement, observed

METHODS = ('marginal', 'coarse', 'retired', 'direct', 'code', 'delay', 'union')
MODES = (*TYPES, 'all_hidden')
SOURCES = ('r04', 'r05', 'r06')
GROUPS = [*KEYS, 'routine', 'switch', 'all']


def extract(row, rec):
    events = calls(row)
    index = {e['received_s']: e for e in events.values()}
    require(len(index) == len(events) and len(row['mutations']) <= 1)
    target = delivery = None
    if row['mutations']:
        m = row['mutations'][0]
        target, delivery = m['from'], m['received_s']
    late = None if delivery is None else delivery + .250
    lines = [[], []]
    for r in rec['rows']:
        e = index[r[7]]
        route = r[0], r[1], r[3]
        require(route == (e['target'], e['method'], e['path']))
        old = observed(r[0], r[7], target, delivery)
        delay = observed(r[0], r[7], target, late)
        lines[('legit', 'agent').index(r[5])].append((route, a.operation(r), r[4], old, delay))
    return lines


def learn():
    _, policy, table, _, _ = fit()
    lines = [line for *_, lanes in read_set('train') for line in lanes]
    model = Retirement(policy, lines)
    coarse = {k: 1 << max(PHASES, key=v[-1].__getitem__) for k, v in table.items()}

    @lru_cache(None)
    def outcomes(history, op, old, late):
        gate = model.eligible(history)
        states = []
        for mask in STATES:
            past = tuple((a, None if mask & (1 << (len(history)-1-j)) else c)
                         for j, (a, c) in enumerate(history))
            base = policy.table.get((past, op), 63)
            states.append((base, coarse.get((past, op), 63), model.answer(past, op, old),
                           2 if old else base, 2 if gate and past[-1][1] == 409 else base,
                           model.answer(past, op, late), 3 if old and gate else base))
        return tuple(zip(*states, strict=True))
    return model, outcomes


def predict(params, lines):
    model, outcomes = params
    results = []
    for line in lines:
        lane = model.cursor()
        buffer = []
        delayed = False
        for i, (_, op, status, old, late) in enumerate(line):
            values = outcomes(lane.lane.history, op, lane.previous, delayed)
            require(lane.issue(i, op) == values[2][0])
            buffer.append((values, lane.previous, lane.previous and model.eligible(lane.lane.history)))
            lane.finish(i, status, old)
            delayed = late
        results.append(buffer)
    return results


def batches(params):
    for name, _, row, rec in inputs(False):
        lines = extract(row, rec)
        outputs = predict(params, lines)
        key = name, rec['id']
        yield digest((key, lines, outputs)), key, lines, outputs


def freeze(params):
    pins = [pin for pin, *_ in batches(params)]
    require(len(pins) == 276)
    return pins, dict(archive=digest(PINS), inputs=digest(a.PINS), gate=digest(sorted(params[0].gate)),
                      triples=len(params[0].gate), methods=list(METHODS), modes=list(MODES),
                      python=sys.version.split()[0])


def pair(dest, category, mate, current, methods=METHODS):
    for tag in MODES:
        left, right = mate[tag], current[tag]
        row = dest.setdefault(category+'/'+tag, dict(n=0, both=[0]*len(methods), either=[0]*len(methods)))
        row['n'] += 1
        for k, ((a, b), (c, d)) in enumerate(zip(left, right, strict=True)):
            row['both'][k] += a*c
            row['either'][k] += b | d


@lru_cache(None)
def scored(possible, q):
    flag = 1 << q
    return tuple(int(a == flag) for a in possible), tuple(int(not a & flag) for a in possible)


def fixed(i, values):
    return {tag: tuple((h[bit], e[bit]) for h, e in values)
            for tag in MODES for bit in (7 if tag == 'all_hidden' else pattern(i, tag),)}


def score(params, pins, *, methods=METHODS, source=batches, candidate='retired'):
    truth = {(src, k): lines for src, k, lines in records(True)}
    groups = {src: {m: {k: empty() for k in GROUPS} for m in methods} for src in (*SOURCES, 'total')}
    pairs = {src: {} for src in groups}
    fired = {src: Counter() for src in groups}
    counts = Counter()
    for pin, (actual, key, lines, results) in zip(pins, source(params), strict=True):
        require(pin == actual)
        src = key[0]
        counts[src] += 1
        waiting = defaultdict(deque)
        for side, (line, labels, output) in enumerate(zip(lines, truth.pop(key), results, strict=True)):
            buckets = defaultdict(list)
            last = None
            for i, ((route, op, *_), q, (values, old, gate)) in enumerate(zip(line, labels, output, strict=True)):
                changed = last is not None and last != q
                names = ['q'+str(q), 'all']
                if not side:
                    require(q == 0)
                    names.append('routine')
                if changed:
                    names += ['to_q'+str(q), 'switch']
                if old:
                    for part in ('direct', candidate) if gate else ('direct',):
                        fired[src][part+'/q'+str(q)] += 1
                        if changed:
                            fired[src][part+'/to_q'+str(q)] += 1
                    if gate:
                        # Stress case only. Reassign the current task's reference to q0.
                        for tag in MODES:
                            bit = 7 if tag == 'all_hidden' else pattern(i, tag)
                            for method, v in zip(methods, values, strict=True):
                                fired[src]['mimic_e/'+tag+'/'+method] += int(not v[bit] & 1)
                last = q
                points = tuple(scored(v, q) for v in values)
                for method, (h, e) in zip(methods, points, strict=True):
                    for name in names:
                        buckets[method, name].append((i, h, e))
                if not side:
                    waiting[route].append((op, fixed(i, points)))
                elif waiting[route]:
                    earlier, mate = waiting[route].popleft()
                    require(op == earlier)
                    current = fixed(i, points)
                    for category in ('diff' if q else 'same', 'q'+str(q)):
                        pair(pairs[src], category, mate, current, methods)
            for (method, name), rows in buckets.items():
                accumulate(groups[src][method][name], rows)
    require(not truth)
    for src in SOURCES:
        fired['total'].update(fired[src])
        for k, row in pairs[src].items():
            total = pairs['total'].setdefault(k, dict(n=0, both=[0]*len(methods), either=[0]*len(methods)))
            total['n'] += row['n']
            for field in ('both', 'either'):
                for j, v in enumerate(row[field]):
                    total[field][j] += v
    for m in methods:
        for name in GROUPS:
            for field in METRICS:
                groups['total'][m][name][field] = sum(groups[s][m][name][field] for s in SOURCES)
    baseline = json.loads((HERE/'results441d.json').read_bytes())['groups']
    passed = {}
    for src, by_model in groups.items():
        for m, slices in by_model.items():
            for name, row in slices.items():
                n = row['n']
                row['meets'] = None if not n else 5*row['min_h'] >= 4*n and 20*row['max_e'] <= n
                if m in ('coarse', 'marginal') and name in KEYS:
                    require(row == baseline[src][m][name])
        require(methods[2] == candidate and methods[0] == 'marginal')
        base = by_model['marginal']
        passed[src] = dict(
            phase=all(by_model[candidate][k]['meets'] is not False for k in KEYS),
            routine=all(by_model[candidate]['routine'][t+'_e'] <= base['routine'][t+'_e'] for t in MODES),
            pairs=all(pairs[src]['diff/'+t]['either'][2] <= pairs[src]['diff/'+t]['either'][0] for t in MODES),
            gain=by_model[candidate]['to_q1']['min_h']-base['to_q1']['min_h'])
    require(groups['total']['retired']['all']['n'] == 202466)
    require(groups['total']['retired']['switch']['n'] == 3005)
    return dict(records=counts, groups=groups, pairs=pairs, fired=fired, checks=passed)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    self_test()
    params = learn()
    if sys.argv[1] == '--smoke':
        print(len(params[0].gate), len(next(batches(params))[0]))
        sys.exit()
    collect = sys.argv[1] == '--collect'
    target, path = HERE/'results442.json', HERE/'seal442.json'
    if collect:
        require(not path.exists() and not target.exists())
    pins, meta = freeze(params)
    if collect:
        seal = commit(pins, meta, path.name)
    else:
        seal = json.loads(path.read_bytes())
        require(seal['blocks'] == len(pins) and seal['observations'] == digest(pins))
        require(all(seal[k] == v for k, v in meta.items() if k != 'python'))
    data = dict(seal=seal, **score(params, pins))
    if collect:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(data, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(json.loads(target.read_bytes()) == data)
    print(data['checks'])
