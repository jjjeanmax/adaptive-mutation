"""Prespecified extension to other scenario families. Uses frozen 363 predictions code."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import erased363 as a

require = a.require
targets = {(n, mode) for n in range(2, 6) for mode in ('mutated', 'static')}


def extra(*, truth=False):
    for name, pin in a.PINS.items():
        path = a.BASE / name
        for parent in (*reversed(path.parents), path):
            require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                         & stat.FILE_ATTRIBUTE_REPARSE_POINT))
        blob = path.read_bytes()
        require(sha256(blob).hexdigest() == pin)
        chosen = set()
        number = -1
        for rec in json.loads(zlib.decompress(blob)):
            mode = rec['split']
            if mode == 'validation' or (truth and mode == 'train'):
                continue
            cases = [[], []]
            for row in rec['rows']:
                side = ('legit', 'agent').index(row[5])
                op = a.operation(row)
                require(a.request(op)[0] == row[1])
                if truth:
                    value = row[6]
                    require(type(value) is int and 0 <= value < 6)
                else:
                    value = (op, row[4])
                    if mode == 'train':
                        value += (row[6],)
                cases[side].append(value)
            if mode == 'train':
                yield mode, path.stem, None, cases
                continue
            require(mode in ('held_out_test', 'test'))
            if not all(cases):
                continue
            number += 1
            key = rec['scenario'], rec['mode']
            if key in targets and key not in chosen:
                require(number >= 2)
                chosen.add(key)
                yield mode, path.stem, number, cases
        require(chosen == targets)


def forecast():
    original = json.loads((HERE/'seal363.json').read_bytes())
    for name, pin in original['files'].items():
        folder = a.LAB if name.startswith('phase_') else HERE
        require(sha256((folder/name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == pin)
    train = ([], [])
    test = []
    j = 0
    for mode, name, pair, cases in extra():
        if mode == 'train':
            train[j % 2].extend(cases)
            j += 1
        else:
            test.append((name, pair, cases))
    require(j == 72 and len(test) == 24)
    require([sum(map(len, g)) for g in train] == original['training_events'])
    b = a.Boundary(*train)
    out = []
    for name, pair, cases in test:
        shift = sha256(f'363/{name}/{pair}'.encode()).digest()[0]
        for events in cases:
            clean = b.stream()
            full = []
            for op, status in events:
                full.append(clean.issue(*a.request(op))[1])
                clean.finish(status)
            arms = {'4/32': list(a.predictions(b, events, shift, 4, 32))}
            out.append((name, full, arms))
    pins = {}
    for p in (Path(__file__), HERE/'PLAN363B.md', HERE/'seal363.json'):
        pins[p.name] = sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    seal = dict(inputs=a.PINS, files=pins, training_streams=list(map(len, train)),
                test_streams=len(out), test_events=sum(len(r[1]) for r in out),
                arms=a.ARMS, sha256=sha256(a.encode(out)).hexdigest())
    return out, seal


def score(out):
    stats = defaultdict(lambda: [0]*5)
    def add(arm, where, name, q, mask):
        kind = (4 if mask is None else 1 if mask == 1 << q else
                2 if not mask & (1 << q) else 3)
        for cohort in (name, 'overall'):
            for stage in (f'q{q}', 'all'):
                cell = stats['|'.join((where, cohort, stage, arm))]
                cell[0] += 1
                cell[kind] += 1

    paired = Counter()
    wins = []
    idx = 0
    for _, name, _, cases in extra(truth=True):
        diff = 0
        for line in cases:
            source, full, arms = out[idx]
            idx += 1
            require(source == name)
            for i, (q, clean, data) in enumerate(zip(line, full, arms['4/32'], strict=True)):
                after, wrong, masks = data
                groups = ['all']
                if i and line[i-1] != q:
                    groups.append('transition')
                if masks[0] is not None:
                    groups.append('visible')
                if after:
                    groups.append('after_gap')
                    if 'transition' in groups:
                        groups.append('transition_after_gap')
                    flag = tuple(int(v == 1 << q) for v in masks[:2])
                    paired['->'.join(map(str, flag))] += 1
                    diff += flag[1]-flag[0]
                if wrong:
                    groups.append('changed_totals')
                for where in groups:
                    add('full', where, name, q, clean)
                    for arm, mask in zip(a.ARMS, masks):
                        add(arm, where, name, q, mask)
        wins.append([name, diff])
    require(idx == len(out))
    for k, v in stats.items():
        require(v[0] == sum(v[1:]))
        require(v[0] == stats[k.rsplit('|', 1)[0]+'|full'][0])
    require(sum(paired.values()) == stats['after_gap|overall|all|number'][0])
    require(sum(d for _, d in wins) == paired['0->1'] - paired['1->0'])
    return dict(columns=a.COLUMNS, keys=['subset', 'archive', 'phase', 'arm'],
                after_gap_compressed_to_number=paired, pair_deltas=wins, rows=stats)


def main():
    require(sys.argv[1:] in ([], ['--score']))
    out, seal = forecast()
    path = HERE/'seal363b.json'
    if not sys.argv[1:]:
        data = seal
    else:
        require(a.encode(json.loads(path.read_bytes())) == a.encode(seal))
        data = dict(seal=seal['sha256'], **score(out))
        path = HERE/'results363b.json'
    body = json.dumps(data, sort_keys=True, indent=1)
    if 'rows' in data:
        body = json.dumps(dict(data, rows={}), sort_keys=True).replace(
            '"rows": {}', '"rows": {\n' + ',\n'.join('  '+json.dumps(k)+': '+json.dumps(v)
            for k, v in sorted(data['rows'].items()))+'\n}')
    require(a.encode(json.loads(body)) == a.encode(data))
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(data))
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(body+'\n')
    print(path.name, seal['test_events'], seal['sha256'])


if __name__ == '__main__':
    main()
