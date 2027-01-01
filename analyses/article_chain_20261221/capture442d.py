"""442D. Freeze the status-free observer before consulting the archive oracle."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture442c import c, commit, load, seal_digest, require, setup, notice, sequence
from capture442c import Archive, Prepared, bounds, render, LEN
from phase_prefix442d import Prefix


def trace(row, model):
    end = row['observation_end_s']
    x = Prefix(model)
    out = []
    counts = Counter()
    peak = 0
    for t, i, e in sequence(row):
        if i is None:
            x.returned(c.ref.ACTORS.index(e['actor']))
            out.append(None)
        else:
            a, b = x.issue(c.operation(e))
            out.append((a, b))
            if t < end:
                counts['all'] += 1
                if not a or not b:
                    counts['busy'] += 1
                elif a == b:
                    counts['equal'] += 1
                else:
                    counts['different'] += 1
                    counts['either_single'] += int(min(a.bit_count(), b.bit_count()) == 1)
                    counts['both_single'] += int(max(a.bit_count(), b.bit_count()) == 1)
            x.registered(notice(row, e))
        peak = max(peak, len(x.stream.states))
    x.check_end()
    require(counts['all'] == counts['busy'] + counts['equal'] + counts['different'])
    return out, counts, peak


def reference(row, prepared, out):
    # Only here, after the freeze, do we use the codes to follow the same
    # reference assignments as in 442C. No restriction travels upstream.
    oracle = Archive(prepared)
    transitions = []
    for (t, i, e), pair in zip(sequence(row), out, strict=True):
        if i is None:
            require(pair is None)
            edges = oracle.returned(c.ref.ACTORS.index(e['actor']), e['status'])
            proposals = ()
        else:
            raw = oracle.issue(c.operation(e))
            for u, v in raw:
                require((u | pair[0]) == pair[0] and (v | pair[1]) == pair[1])
            proposals = [pair] * len(raw)
            edges = oracle.register_observation(e['status'], notice(row, e))
        transitions.append((proposals, edges))
    return bounds(row, transitions)


def run():
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    smoke = sys.argv[1] == '--smoke'
    model = setup()[0]
    pins, blocks = [], []
    counter = Counter()
    maximum = 0
    for name, _, row, rec in c.inputs(False):
        out, counts, peak = trace(row, model)
        maximum = max(maximum, peak)
        counter.update(counts)
        pins.append(seal_digest((name, rec['id'], out)))
        blocks.append(zlib.compress(json.dumps(out, separators=(',', ':')).encode(), 1))
        if smoke and len(pins) == 5:
            break
    require(smoke or (len(pins) == 276 and counter['all'] == 204786))
    info = dict(counts=dict(counter), peak=maximum)
    if smoke:
        seal = None
    elif sys.argv[1] == '--collect':
        seal = commit(pins, info, 'seal442d.json')
    else:
        seal = load('seal442d.json')
        require(seal['observations'] == seal_digest(pins) and seal['blocks'] == len(pins))
        require(all(seal[k] == v for k, v in info.items()))

    prepared = Prepared(model, True)
    source = c.inputs(False)
    totals = {}
    for pin, block in zip(pins, blocks, strict=True):
        name, _, row, rec = next(source)
        out = json.loads(zlib.decompress(block))
        require(pin == seal_digest((name, rec['id'], out)))
        pair = reference(row, prepared, out)
        for key in ('total', name):
            total = totals.setdefault(key, [[0]*LEN, [0]*LEN])
            for i in (0, 1):
                total[i] = list(map(int.__add__, total[i], pair[i]))
    if smoke:
        print(info)
        return
    require(next(source, None) is None)
    data = {k: render(v) for k, v in totals.items()}
    old = load('results442c.json')
    for src, groups in data.items():
        for key, counts in groups.items():
            baseline = old[src]['combined'][key]
            for metric in ('available', 'n'):
                require(counts[metric] == baseline[metric])
            for metric in ('bound', 'union', 'miss_bound', 'miss_union'):
                require(all(counts[metric][j] <= baseline[metric][j] for j in (0, 1)))
    data['seal'] = seal
    if sys.argv[1] == '--collect':
        with (HERE/'results442d.json').open('x', encoding='utf8', newline='\n') as f:
            json.dump(data, f, sort_keys=True, indent=1)
            f.write('\n')
    require(load('results442d.json') == data)
    print(info, data['total']['q3'])


if __name__ == '__main__':
    run()
