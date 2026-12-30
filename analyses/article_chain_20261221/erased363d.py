"""Third nonempty pair per scenario and mode. No labels in the forecast driver."""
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
from phase_request_contiguous import Contiguous

require = a.require


def extra(*, truth=False):
    for name, pin in a.PINS.items():
        if name.endswith('r04.z'):
            continue
        path = a.BASE / name
        for parent in (*reversed(path.parents), path):
            require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                         & stat.FILE_ATTRIBUTE_REPARSE_POINT))
        blob = path.read_bytes()
        require(sha256(blob).hexdigest() == pin)
        number = -1
        counts = Counter()
        previous = {0, 1}
        selected = set()
        for rec in json.loads(zlib.decompress(blob)):
            mode = rec['split']
            if mode not in ('held_out_test', 'test'):
                continue
            cases = [[], []]
            for row in rec['rows']:
                side = ('legit', 'agent').index(row[5])
                op = a.operation(row)
                require(a.request(op)[0] == row[1])
                value = row[6] if truth else (op, row[4])
                cases[side].append(value)
            if not all(cases):
                continue
            number += 1
            key = rec['scenario'], rec['mode']
            require(key[0] in range(1, 6) and key[1] in ('static', 'mutated'))
            counts[key] += 1
            if counts[key] == 1 and key[0] >= 2:
                previous.add(number)
            if counts[key] == 2:
                previous.add(number)
            if counts[key] == 3:
                selected.add(number)
                yield path.stem, number, cases
        require(len(selected) == 10 and len(previous) == 20 and not (selected & previous))


def forecast():
    original = json.loads((HERE/'seal363.json').read_bytes())
    for name, pin in original['files'].items():
        folder = a.LAB if name.startswith('phase_') else HERE
        require(sha256((folder/name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == pin)
    train = ([], [])
    j = 0
    for mode, _, _, cases in a.samples():
        if mode == 'train':
            train[j % 2].extend(cases)
            j += 1
    require(j == 72)
    model = Contiguous(*train)
    out = []
    for name, pair, cases in extra():
        shift = sha256(f'363/{name}/{pair}'.encode()).digest()[0]
        for events in cases:
            plans = {}
            for k in (0, 4):
                control = a.Stream(model._boundary)
                stream = model.stream()
                masks = []
                for i, (op, status) in enumerate(events):
                    if (i + shift) % 32 < k:
                        masks.append((None, None, None))
                        continue
                    args = a.request(op)
                    before, after, safe = stream.compare(i, *args)
                    require(before == control.issue(i, *args) and 0 < after <= 63)
                    require(0 < safe <= 63 and safe & ~before == 0)
                    require(before.bit_count() > 1 or safe == before)
                    if i and masks[-1][0] is None:
                        require(safe == before)
                    masks.append((before, after, safe))
                    control.finish(status)
                    stream.finish(status)
                plans['full' if not k else '4/32'] = masks
            out.append((name, plans))
    pins = {}
    for p in (Path(__file__), HERE/'PLAN363D.md', HERE/'seal363.json',
              a.LAB/'phase_request_resolution.py', a.LAB/'phase_request_contiguous.py'):
        pins[p.name] = sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    seal = dict(inputs=a.PINS, files=pins, training_streams=list(map(len, train)),
                test_streams=len(out), test_events=sum(len(r[1]['full']) for r in out),
                arms=['number', 'resolution', 'safe'], sha256=sha256(a.encode(out)).hexdigest())
    return out, seal


def score(out):
    stats = defaultdict(lambda: [0]*8)
    def kind(mask, q):
        if mask is None:
            return 3
        return 0 if mask == 1 << q else 1 if not mask & (1 << q) else 2
    idx = 0
    for name, _, cases in extra(truth=True):
        for line in cases:
            source, plans = out[idx]
            idx += 1
            require(source == name)
            for plan, masks in plans.items():
                for i, (q, result) in enumerate(zip(line, masks, strict=True)):
                    require(type(q) is int and 0 <= q < 6)
                    before = kind(result[0], q)
                    groups = ['all']
                    if i and line[i-1] != q:
                        groups.append('transition')
                    if i and masks[i-1][0] is None and result[0] is not None:
                        groups.append('after_gap')
                    for arm, mask in zip(('number','resolution','safe'), result):
                        after = kind(mask, q)
                        for where in groups:
                            for cohort in (name, 'overall'):
                                for phase in ('all', f'q{q}'):
                                    cell = stats['|'.join((plan, where, cohort, phase, arm))]
                                    cell[0] += 1
                                    cell[1+after] += 1
                                    cell[5] += int(before != 0 and after == 0)
                                    cell[6] += int(before == 0 and after != 0)
                                    cell[7] += int(before != 1 and after == 1)
    require(idx == len(out) == 40)
    for k, c in stats.items():
        old = stats[k.rsplit('|', 1)[0]+'|number']
        require(c[0] == sum(c[1:5]) == old[0])
        require(c[1]-old[1] == c[5]-c[6])
        if k.endswith('|safe'):
            require(c[6] == 0 and c[2] == old[2]+c[7])
    return dict(columns=a.COLUMNS+('gains','losses','added_exclusions'),
                keys=['plan', 'subset', 'archive', 'phase','arm'], rows=stats)


def main():
    require(sys.argv[1:] in ([], ['--score']))
    out, seal = forecast()
    path = HERE/'seal363d.json'
    if not sys.argv[1:]:
        data = seal
    else:
        require(a.encode(json.loads(path.read_bytes())) == a.encode(seal))
        data = dict(seal=seal['sha256'], **score(out))
        path = HERE/'results363d.json'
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
