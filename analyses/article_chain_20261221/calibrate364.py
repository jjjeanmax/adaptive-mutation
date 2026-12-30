"""One fold per archive split. Inputs are never copied to the repository."""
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
from phase_request_calibrated import Calibration, Calibrated, Contiguous

require = a.require
ARMS = ('number', 'contiguous', 'calibrated')
PLANS = ('full', '4/32')


def read_set(part):
    require(part in ('train', 'validation', 'test', 'labels'))
    evaluation = part in ('test', 'labels')
    for filename, pin in a.PINS.items():
        path = a.BASE / filename
        if evaluation != (path.stem == 'r06'):
            continue
        for parent in (*reversed(path.parents), path):
            require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                         & stat.FILE_ATTRIBUTE_REPARSE_POINT))
        blob = path.read_bytes()
        require(sha256(blob).hexdigest() == pin)
        positions = Counter()
        index = Counter()
        earlier = set()
        chosen = set()
        for j, rec in enumerate(json.loads(zlib.decompress(blob))):
            if rec['split'] != ('held_out_test' if evaluation else part):
                continue
            events = [[], []]
            for row in rec['rows']:
                op = a.operation(row)
                require(a.request(op)[0] == row[1])
                side = ('legit', 'agent').index(row[5])
                entry = (op, row[4])
                if part != 'test':
                    q = row[6]
                    require(type(q) is int and 0 <= q < 6 and (side or q == 0))
                    entry += (q,)
                events[side].append(entry)
            require(events[0])
            group = 'paired' if events[1] else 'single'
            ordinal = index[group]
            index[group] += 1
            if evaluation:
                key = rec['scenario'], rec['mode']
                require(key[0] in range(6) and key[1] in ('static', 'mutated'))
                require((key[0] == 0) == (group == 'single'))
                positions[key] += 1
                if positions[key] < 4:
                    earlier.add((group, ordinal))
                if positions[key] != 4:
                    continue
                require(ordinal >= 2)
                chosen.add((group, ordinal))
            shift = sha256(f'363/{path.stem}/{ordinal}'.encode()).digest()[0]
            yield path.stem, j, rec['mode'], group, shift, events
        if evaluation:
            require(len(chosen) == 12 and len(earlier) == 36 and not (earlier & chosen))


def visible(plan, i, shift):
    return plan == 'full' or (i + shift) % 32 >= 4


def fit():
    train = ([], [])
    for i, (_, _, mode, _, _, lines) in enumerate(read_set('train')):
        require(mode == ('mutated', 'static')[i % 2])
        train[i % 2].extend(lines)
    require([sum(map(len, c)) for c in train] == [19097, 18839])
    base = Contiguous(*train)
    c = Calibration()
    n = Counter()
    for archive, record, _, _, shift, lines in read_set('validation'):
        n[archive] += 1
        for side, events in enumerate(lines):
            for plan in PLANS:
                stream = base.stream()
                for i, (op, status, truth) in enumerate(events):
                    if not visible(plan, i, shift):
                        continue
                    old, _, new = stream.compare(i, *a.request(op))
                    stream.finish(status)
                    c.record(('r04', 'r05').index(archive), record, op, old, new,
                             truth=truth, preparation=bool(side and truth == 0))
    require(n == {'r04':12,'r05':36})
    return Calibrated(base, c.freeze()), c.summary()


def forecast():
    original = json.loads((HERE/'seal363d.json').read_bytes())
    files = [Path(__file__), HERE/'PLAN364.md', a.LAB/'phase_request_calibrated.py']
    for name in ('seal363d.json', 'seal363.json'):
        seal = json.loads((HERE/name).read_bytes())
        for fn, pin in seal['files'].items():
            f = (a.LAB if fn.startswith('phase_') else HERE)/fn
            require(sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == pin)
        files.append(HERE/name)
    require(original['inputs'] == a.PINS)
    model, calibration = fit()
    rows = []
    for _, _, _, group, shift, lines in read_set('test'):
        for events in lines:
            if not events:
                continue
            views = {}
            for plan in PLANS:
                stream = model.stream()
                masks = []
                for i, (op, status) in enumerate(events):
                    if not visible(plan, i, shift):
                        masks.append((None,)*3)
                        continue
                    prediction = stream.compare(i, *a.request(op))
                    before, proposed, after = prediction
                    require(0 < after <= 63 and after in (before, proposed))
                    require(not after & ~before)
                    if before.bit_count() == 1:
                        require(before == after)
                    masks.append(prediction)
                    stream.finish(status)
                views[plan] = masks
            rows.append((group, views))
    pins = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in files}
    counts = Counter(k for k, _ in rows)
    require(counts == {'paired':20, 'single':2})
    return rows, dict(files=pins, inputs=a.PINS, arms=ARMS, calibration=calibration,
                      test_streams=counts, test_events=sum(len(v['full']) for _, v in rows),
                      sha256=sha256(a.encode(rows)).hexdigest())


def score(rows):
    cells = defaultdict(lambda: [0]*8)
    def kind(mask, bit):
        if mask is None:
            return 3
        return 0 if mask == bit else 1 if not mask & bit else 2
    pos = 0
    for _, _, _, group, _, lines in read_set('labels'):
        for side, events in enumerate(lines):
            if not events:
                continue
            source, views = rows[pos]
            pos += 1
            require(source == group)
            for plan in PLANS:
                for i, (event, masks) in enumerate(zip(events, views[plan], strict=True)):
                    op, _, q = event
                    tags = ['all', f'q{q}']
                    if not side:
                        tags.append('routine')
                    elif q == 0:
                        require(op == 'G')
                        tags.append('preparation')
                    if i and events[i-1][2] != q:
                        tags.extend(('transition', f'into_q{q}'))
                    if i and masks[0] is not None and views[plan][i-1][0] is None:
                        tags.append('after_gap')
                    old = kind(masks[0], 1 << q)
                    for arm, mask in zip(ARMS, masks, strict=True):
                        new = kind(mask, 1 << q)
                        for tag in tags:
                            c = cells['|'.join((group,plan,tag,arm))]
                            c[0] += 1
                            c[1+new] += 1
                            c[5] += int(old != 0 and new == 0)
                            c[6] += int(old == 0 and new != 0)
                            c[7] += int(old != 1 and new == 1)
    require(len(rows) == pos)
    for k, c in cells.items():
        b = cells[k.rsplit('|',1)[0]+'|number']
        require(sum(c[1:5]) == b[0] == c[0] and c[6] == 0)
        require(c[1] == b[1]+c[5] and c[2] == b[2]+c[7])
    criteria = {}
    for plan in PLANS:
        before = cells[f'paired|{plan}|transition|number']
        after = cells[f'paired|{plan}|transition|calibrated']
        criteria[plan] = bool(after[1] > before[1] and all(
            cells[f'{group}|{plan}|all|calibrated'][7] == 0 and
            cells[f'{group}|{plan}|routine|calibrated'][6] == 0
            for group in ('paired','single')))
    return dict(columns=a.COLUMNS+('gains','losses','added_exclusions'),
                keys=['type','plan','group','arm'], criteria=criteria, rows=cells)


def main():
    require(sys.argv[1:] in ([], ['--score']))
    rows, seal = forecast()
    path = HERE/'seal364.json'
    if not sys.argv[1:]:
        data = seal
    else:
        require(a.encode(json.loads(path.read_bytes())) == a.encode(seal))
        data = dict(seal=seal['sha256'], **score(rows))
        path = HERE/'results364.json'
    body = json.dumps(data, sort_keys=True, indent=1)
    if 'rows' in data:
        body = json.dumps(dict(data, rows={}), sort_keys=True).replace(
            '"rows": {}', '"rows": {\n' + ',\n'.join('  '+json.dumps(k)+': '+json.dumps(v)
            for k, v in sorted(data['rows'].items()))+'\n}')
    require(a.encode(json.loads(body)) == a.encode(data))
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(data))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(body+'\n')
    print(path.name, seal['test_events'], seal['sha256'])


if __name__ == '__main__':
    main()
