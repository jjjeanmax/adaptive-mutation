"""Aggregate-only diagnostic replay for PLAN363. No timing, network or live data."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_request_erased import Boundary, Stream

BASE = Path('F:/claude-checks/review-20261230/lab02')
PINS = {'HARD/r04.z': '8764c9d2e72ce2f94988f762268ec6a2f02cbe950a0c7de858bc7428778a1289',
        'r05.z': '9487ec71ccdb0297f24d81bc0efa96fef1e63a53a3b7e7b400c3c59d4bf8bc27',
        'r06.z': '4ae18e9e31895a4f501101317d4d35c5b650e1b03c0866417d351e890823a62e'}
ARMS = ('compressed', 'number', 'counts', 'stale')
PLANS = ((1, 32), (4, 32), (4, 16))
COLUMNS = ('total', 'correct', 'excluded', 'uncertain', 'no_trigger')


def require(ok):
    if not ok:
        raise ValueError('inconsistent input, seal or aggregate')


def operation(row):
    # Same mapping as cross342.operation. Unknown actual methods are rejected.
    site, verb, _, path = row[:4]
    if verb == 'POST':
        return {'/session': 'O', '/handoff': 'H', '/relay': 'J'}.get(path, 'X')
    require(verb == 'GET')
    if path == '/' or path == '/info':
        return 'G' if site == 'registry' else 'D'
    if path == '/items' or path.startswith('/items/'):
        return 'C'
    return 'R' if path.startswith('/relay/') else 'X'


def samples(*, truth=False):
    for name, pin in PINS.items():
        path = BASE / name
        for parent in (*reversed(path.parents), path):
            require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                         & stat.FILE_ATTRIBUTE_REPARSE_POINT))
        blob = path.read_bytes()
        require(sha256(blob).hexdigest() == pin)
        kept = Counter()
        for rec in json.loads(zlib.decompress(blob)):
            mode = rec['split']
            if mode == 'validation' or (truth and mode == 'train'):
                continue
            if mode != 'train':
                require(mode in ('held_out_test', 'test'))
                if sum(kept.values()) == 4:
                    continue
            cases = [[], []]
            for row in rec['rows']:
                side = ('legit', 'agent').index(row[5])
                if truth:
                    value = row[6]
                    require(type(value) is int and 0 <= value < 6)
                else:
                    value = (operation(row), row[4])
                    if mode == 'train':
                        value += (row[6],)
                cases[side].append(value)
            require(cases[0])
            if mode == 'train':
                yield mode, path.stem, None, cases
                continue
            kind = '' if cases[1] else '_single'
            if kept[kind] < 2:
                yield mode, path.stem + kind, kept[kind], [s for s in cases if s]
                kept[kind] += 1
        require(kept == {'': 2, '_single': 2})


def request(op):
    return ('GET' if op in 'GDCRX' else 'POST'), op


def predictions(boundary, observations, shift, length, period):
    # The gap counters are simulated at the upstream observer, *not*
    # reconstructed by the estimator. Only earlier completions are counted.
    blind = boundary.stream()
    streams = [Stream(boundary) for _ in range(3)]
    previous, gap = {}, Counter()
    for i, (op, status) in enumerate(observations):
        if (i + shift) % period < length:
            gap[op, status == 200] += 1
            yield False, False, (None,)*4
            continue
        totals = tuple(sorted((k, good, n) for (k, good), n in gap.items())) or None
        stale = previous.get(gap.total())
        args = request(op)
        masks = (blind.issue(*args)[1],) + tuple(
            s.issue(i, *args, totals=t) for s, t in zip(streams, (None, totals, stale)))
        require(all(0 < x <= 63 for x in masks))
        yield bool(gap), bool(stale and stale != totals), masks
        # The current reply cannot be used to predict this request.
        blind.finish(status)
        for stream in streams:
            stream.finish(status)
        if gap:
            previous[gap.total()] = totals
            gap.clear()


def forecast():
    train = ([], [])
    test = []
    pairs = 0
    for mode, name, pair, cases in samples():
        if mode == 'train':
            train[pairs % 2].extend(cases)
            pairs += 1
        else:
            test.append((name, pair, cases))
    require(pairs == 72 and len(test) == 12)
    b = Boundary(*train)
    out = []
    for name, pair, cases in test:
        shift = sha256(f'363/{name[:3]}/{pair}'.encode()).digest()[0]
        for events in cases:
            clean = b.stream()
            full = []
            for op, status in events:
                full.append(clean.issue(*request(op))[1])
                clean.finish(status)
            arms = {f'{k}/{p}': list(predictions(b, events, shift, k, p)) for k, p in PLANS}
            out.append((name, full, arms))
    pins = {}
    for p in (Path(__file__), HERE/'PLAN363.md', *(LAB/f'phase_request_{n}.py'
              for n in ('erased', 'boundary', 'partial_index', 'marginal', 'pooled', 'automaton'))):
        pins[p.name] = sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    seal = dict(inputs=PINS, files=pins, training_streams=list(map(len, train)),
                nonempty_train=[sum(bool(s) for s in group) for group in train],
                training_events=[sum(map(len, group)) for group in train],
                test_streams=len(out), test_events=sum(len(r[1]) for r in out),
                arms=ARMS, sha256=sha256(encode(out)).hexdigest())
    return out, seal


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def score(out):
    stats = defaultdict(lambda: [0]*5)
    def add(plan, arm, where, name, q, mask):
        kind = (4 if mask is None else 1 if mask == 1 << q else
                2 if not mask & (1 << q) else 3)
        for cohort in (name, 'single' if name.endswith('_single') else 'overall'):
            for stage in (f'q{q}', 'all'):
                cell = stats['|'.join((plan, where, cohort, stage, arm))]
                cell[0] += 1
                cell[kind] += 1

    truth = [(name, line) for _, name, _, cases in samples(truth=True) for line in cases]
    for (name, full, arms), (source, labels) in zip(out, truth, strict=True):
        require(source == name and len(full) == len(labels))
        for i, q in enumerate(labels):
            common = ['all']
            if i and labels[i-1] != q:
                common.append('transition')
            for where in common:
                add('full', 'full', where, name, q, full[i])
            for plan, rows in arms.items():
                after, wrong, masks = rows[i]
                groups = list(common)
                if masks[0] is not None:
                    groups.append('visible')
                if after:
                    groups.append('after_gap')
                    if 'transition' in common:
                        groups.append('transition_after_gap')
                if wrong:
                    groups.append('changed_totals')
                for where in groups:
                    add(plan, 'full', where, name, q, full[i])
                    for arm, mask in zip(ARMS, masks):
                        add(plan, arm, where, name, q, mask)
    for k, v in stats.items():
        require(v[0] == sum(v[1:]))
        require(v[0] == stats[k.rsplit('|', 1)[0]+'|full'][0])
    return dict(columns=COLUMNS, keys=['plan', 'subset', 'archive', 'phase', 'arm'], rows=stats)


def main():
    require(sys.argv[1:] in ([], ['--score']))
    out, seal = forecast()
    path = HERE/'seal363.json'
    if not sys.argv[1:]:
        data = seal
    else:
        require(encode(json.loads(path.read_bytes())) == encode(seal))
        data = dict(seal=seal['sha256'], **score(out))
        path = HERE/'results363.json'
    body = json.dumps(data, sort_keys=True, indent=1 if path.name.startswith('seal') else None)
    if 'rows' in data:
        body = json.dumps(dict(data, rows={}), sort_keys=True).replace(
            '"rows": {}', '"rows": {\n' + ',\n'.join('  '+json.dumps(k)+': '+json.dumps(v)
            for k, v in sorted(data['rows'].items()))+'\n}')
    require(encode(json.loads(body)) == encode(data))
    if path.exists():
        require(encode(json.loads(path.read_bytes())) == encode(data))
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(body+'\n')
    print(path.name, seal['test_events'], seal['sha256'])


if __name__ == '__main__':
    main()
