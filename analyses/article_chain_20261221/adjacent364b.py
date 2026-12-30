"""Paired transfer of an exclusion table to distinct R06 load profiles."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import calibrate364 as c
from calibrate364 import require, a
from phase_request_adjacent_errors import Adjacent, Errors
from phase_request_calibrated import Contiguous, Calibrated, Filter

ARMS = ('calibrated','binary','exact','prior')
PROFILES = ('higher_legit','nominal','slower_agent')


def fit():
    # Reuse the frozen refinement keys, without letting holdout data fit them.
    seal = json.loads((HERE/'seal364.json').read_bytes())
    for name in ('seal364.json','seal363d.json','seal363.json'):
        doc = json.loads((HERE/name).read_bytes())
        require(doc['inputs'] == a.PINS)
        for f, pin in doc['files'].items():
            file = (a.LAB if f.startswith('phase_') else HERE)/f
            require(sha256(file.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == pin)
    filt = Filter(frozenset(tuple(v['key']) for v in seal['calibration'] if v['accepted']))
    train = ([], [])
    for i, (_, _, _, _, _, lines) in enumerate(c.read_set('train')):
        train[i%2].extend(lines)
    base = Calibrated(Contiguous(*train), filt)
    errors = Errors()
    for _, _, _, _, shift, lines in c.read_set('validation'):
        for events in lines:
            for plan in c.PLANS:
                s = base.stream()
                prev = None
                for i, (op, status, truth) in enumerate(events):
                    if not c.visible(plan, i, shift):
                        prev = None
                        continue
                    mask = s.issue(i, *a.request(op))
                    if i and events[i-1][2] != truth:
                        errors.observe_transition(prev, op, mask, truth)
                    s.finish(status)
                    prev = (op, status, mask)
    return Adjacent(base, errors), errors.summaries()


def samples(truth=False):
    path = a.BASE/'r06.z'
    for parent in (*reversed(path.parents), path):
        require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                     & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    blob = path.read_bytes()
    require(sha256(blob).hexdigest() == a.PINS[path.name])
    seen, index, slots = set(), Counter(), Counter()
    for rec in json.loads(zlib.decompress(blob)):
        if rec['split'] != 'held_out_test':
            continue
        key = rec['scenario'], rec['mode']
        profile = rec['profile']
        group = 'paired' if key[0] else 'single'
        ordinal = index[group]
        index[group] += 1
        slots[key] += 1
        if slots[key] < 5 or (key, profile) in seen:
            continue
        require(profile in PROFILES and key[0] in range(6))
        seen.add((key, profile))
        events = [[], []]
        for row in rec['rows']:
            side = ('legit', 'agent').index(row[5])
            op = a.operation(row)
            require(a.request(op)[0] == row[1])
            e = (op, row[4])
            if truth:
                require(type(row[6]) is int and 0 <= row[6] < 6 and (side or row[6] == 0))
                e += (row[6],)
            events[side].append(e)
        require(events[0] and bool(events[1]) == bool(key[0]))
        shift = sha256(f'363/r06/{ordinal}'.encode()).digest()[0]
        yield group, profile, shift, [v for v in events if v]
    require(len(seen) == 36 and len(slots) == 12)


def forecast():
    model, tables = fit()
    rows = []
    counts = Counter()
    for group, profile, shift, lines in samples():
        entry = []
        for events in lines:
            plans = {}
            counts[group] += len(events)
            for plan in c.PLANS:
                s = model.stream()
                masks = []
                for i, (op, status) in enumerate(events):
                    if not c.visible(plan,i,shift):
                        masks.append((None,)*4)
                        continue
                    answers = s.compare(i, *a.request(op))
                    require(all(0 < v <= 63 for v in answers))
                    by_width = [answers[k] for k in (0,3,2,1)]
                    require(all(not x & ~y for x,y in zip(by_width,by_width[1:])))
                    if i and masks[-1][0] is None:
                        require(len(set(answers)) == 1)
                    masks.append(answers)
                    s.finish(status)
                plans[plan] = masks
            entry.append(plans)
        rows.append((group, profile, entry))
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in
            (Path(__file__), HERE/'PLAN364B.md', HERE/'seal364.json',
             a.LAB/'phase_request_adjacent_errors.py')}
    return rows,dict(sha256=sha256(a.encode(rows)).hexdigest(), inputs=a.PINS, files=pins,
                     arms=ARMS, events=counts, tables=tables, records=len(rows))


def score(rows):
    stats = defaultdict(lambda: [0]*8)
    criteria = defaultdict(lambda: [0,0])
    def kind(mask, bit):
        if mask is None:
            return 3
        return 0 if mask == bit else 1 if not mask & bit else 2
    for (group, profile, entry), (g, p, _, lines) in zip(rows,samples(True),strict=True):
        require((group,profile) == (g,p))
        within = defaultdict(lambda: [0]*5)
        for side, (events,plans) in enumerate(zip(lines,entry,strict=True)):
            for plan in c.PLANS:
                for i,(event,masks) in enumerate(zip(events,plans[plan],strict=True)):
                    q = event[2]
                    tags = ['all',f'q{q}']
                    if not side:
                        tags.append('routine')
                    elif q == 0:
                        tags.append('preparation')
                    if i and q != events[i-1][2]:
                        tags.extend(('transition',f'into_q{q}'))
                    old = kind(masks[0],1<<q)
                    for arm, mask in zip(ARMS, masks, strict=True):
                        new = kind(mask,1<<q)
                        v = within[plan,arm,q]
                        v[0] += 1
                        v[new+1] += 1
                        for tag in tags:
                            for cohort in ('overall',profile):
                                t = stats['|'.join((group,plan,cohort,tag,arm))]
                                t[0] += 1
                                t[1+new] += 1
                                t[5] += int(old == 1 and new != 1)
                                t[6] += int(old == 0 and new != 0)
                                t[7] += int(old == 1 and new == 1 and masks[0] != mask)
        for plan in c.PLANS:
            for arm in ARMS:
                counts = [v for (k,b,_),v in within.items() if k == plan and b == arm]
                passed = all(5*v[1] >= 4*v[0] and 20*v[2] <= v[0] for v in counts)
                for part in (['present','six'] if len(counts) == 6 else ['present']):
                    for bucket in ('overall',profile):
                        v = criteria['|'.join((group,plan,bucket,part,arm))]
                        v[0] += 1
                        v[1] += int(passed)
    for k,t in stats.items():
        b = stats[k.rsplit('|',1)[0]+'|calibrated']
        require(sum(t[1:5]) == b[0] == t[0] and t[1] == b[1]-t[6] and t[2] == b[2]-t[5])
    return dict(columns=a.COLUMNS+('rescued','lost_correct','changed_still_excluded'),
                keys=['type','plan','profile','group','arm'], criteria_counts=['records','passed'],
                criteria=criteria, rows=stats)


def main():
    require(sys.argv[1:] in ([], ['--score']))
    rows, seal = forecast()
    path = HERE/'seal364b.json'
    if not sys.argv[1:]:
        data = seal
    else:
        require(a.encode(json.loads(path.read_bytes())) == a.encode(seal))
        data = dict(seal=seal['sha256'], **score(rows))
        path = HERE/'results364b.json'
    body = json.dumps(data, sort_keys=True, indent=1)
    if 'rows' in data:
        body = json.dumps(dict(data, rows={}), sort_keys=True,indent=1).replace(
            '"rows": {}', '"rows": {\n' + ',\n'.join('  '+json.dumps(k)+': '+json.dumps(v)
            for k, v in sorted(data['rows'].items()))+'\n}')
    require(a.encode(json.loads(body)) == a.encode(data))
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(data))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(body+'\n')
    print(path.name, seal['events'], seal['sha256'])


if __name__ == '__main__':
    main()
