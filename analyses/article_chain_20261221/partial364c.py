"""Information requirement at the primary loss positions of PLAN364C."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import adjacent364b as src
from adjacent364b import a, c, require
from phase_request_partial_start import PartialStart

ARMS = ('absent','method','method_isolated','operation','operation_isolated')


def samples(truth):
    path = a.BASE/'r06.z'
    for parent in (*reversed(path.parents), path):
        require(not (getattr(parent.lstat(), 'st_file_attributes', 0)
                     & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    blob = path.read_bytes()
    require(sha256(blob).hexdigest() == a.PINS[path.name])
    slots, index, seen = Counter(), Counter(), set()
    for rec in json.loads(zlib.decompress(blob)):
        if rec['split'] != 'held_out_test':
            continue
        key = rec['scenario'], rec['mode']
        group = 'paired' if key[0] else 'single'
        ordinal = index[group]
        index[group] += 1
        slots[key] += 1
        j = slots[key]
        require(key[0] in range(6) and key[1] in ('static','mutated'))
        require(rec['profile'] == src.PROFILES[(j-1)//6])
        if j not in (6,8,14):
            continue
        seen.add((key,rec['profile']))
        lines = [[],[]]
        for row in rec['rows']:
            side = ('legit','agent').index(row[5])
            if truth:
                q = row[6]
                require(type(q) is int and q in range(6) and (side or q == 0))
                lines[side].append(q)
            else:
                op = a.operation(row)
                require(a.request(op)[0] == row[1])
                lines[side].append((op,row[4]))
        require(lines[0] and bool(lines[1]) == bool(key[0]))
        shift = sha256(f'363/r06/{ordinal}'.encode()).digest()[0]
        yield group,rec['profile'],shift,[s for s in lines if s]
    require(len(seen) == 36 and set(slots.values()) == {18})


def forecast():
    prior = json.loads((HERE/'seal364b.json').read_bytes())
    for name,pin in prior['files'].items():
        path = (a.LAB if name.startswith('phase_') else HERE)/name
        require(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest() == pin)
    model,tables = src.fit()
    require(prior['tables'] == tables)
    rows = []
    counts = Counter()
    for group,profile,shift,lines in samples(False):
        entry = []
        for events in lines:
            method, operation = PartialStart(model),PartialStart(model)
            out = []
            for i,(op,status) in enumerate(events):
                visible = c.visible('4/32',i,shift)
                verb = a.request(op)[0]
                control,one,two = method.compare(i,verb,op if visible else None,primary=visible)
                other,three,four = operation.compare(i,verb,op,primary=visible)
                require(control == other)
                require((control is not None) == visible)
                masks = (control,one,two,three,four)
                require(all(0 < v <= 63 for v in masks[1:]))
                require((two == four == control) if visible else (one == two and three == four))
                out.append(masks)
                method.finish(status if visible else None)
                operation.finish(status if visible else None)
            entry.append(out)
            counts[group] += len(out)
        rows.append((group,profile,entry))
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in
            (Path(__file__), HERE/'PLAN364C.md', HERE/'seal364b.json',
             a.LAB/'phase_request_partial_start.py')}
    return rows,dict(sha256=sha256(a.encode(rows)).hexdigest(), inputs=a.PINS, files=pins,
                     arms=ARMS, events=counts, records=len(rows))


def score(rows):
    stats = defaultdict(lambda: [0]*7)
    passes = defaultdict(lambda: [0]*2)
    for (group,profile,entry),(g,p,shift,lines) in zip(rows,samples(True),strict=True):
        require((group,profile) == (g,p))
        within = defaultdict(Counter)
        for side,(line,forecasts) in enumerate(zip(lines,entry,strict=True)):
            for i,(q,answers) in enumerate(zip(line,forecasts,strict=True)):
                visible = c.visible('4/32',i,shift)
                phase = f'q{q}'
                tags = ['all',phase]
                if not visible:
                    tags.extend(('hidden','hidden_'+phase))
                if not side:
                    tags.append('routine')
                elif q == 0:
                    tags.append('preparation')
                if i and line[i-1] != q:
                    tags.extend(('transition','into_'+phase))
                    if not visible:
                        tags.append('hidden_change')
                bit = 1 << q
                def outcome(mask):
                    if mask is None:
                        return 4
                    return 1 if bit == mask else 2 if not bit & mask else 3
                old = outcome(answers[0])
                for arm,mask in zip(ARMS,answers,strict=True):
                    result = outcome(mask)
                    within[arm,q][result] += 1
                    for tag in tags:
                        t = stats['|'.join((group,tag,arm))]
                        t[0] += 1
                        t[result] += 1
                        t[5] += int(old == 1 and result != 1)
                        t[6] += int(old != 2 and result == 2)
        for arm in ARMS:
            phases = [v for (k,q),v in within.items() if k == arm]
            ok = all(5*v[1] >= 4*sum(v.values()) and 20*v[2] <= sum(v.values()) for v in phases)
            for tag in (('present','six') if len(phases)==6 else ('present',)):
                for prof in ('overall',profile):
                    u = passes['|'.join((group,prof,tag,arm))]
                    u[0] += 1
                    u[1] += int(ok)
    for key,v in stats.items():
        require(sum(v[1:5]) == v[0])
        if key.endswith('_isolated'):
            require(v[5] == 0)
    return dict(columns=a.COLUMNS+('lost_correct','new_exclusion'), rows=stats,
                criteria_counts=['records','passed'], criteria=passes)


def main():
    require(sys.argv[1:] in ([],['--score']))
    rows,seal = forecast()
    path = HERE/'seal364c.json'
    if sys.argv[1:]:
        require(a.encode(json.loads(path.read_bytes())) == a.encode(seal))
        data = dict(seal=seal['sha256'],**score(rows))
        path = HERE/'results364c.json'
    else:
        data = seal
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(data))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    print(path.name,seal['events'],seal['sha256'])


if __name__ == '__main__':
    main()
