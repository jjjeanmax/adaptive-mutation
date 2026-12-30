"""Anonymous replay, without passing the current caller or response to the predictor."""
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import stat
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ownership108 as ref
from adjacent364b import fit, a, require
from phase_request_anonymous import Anonymous

ROOT = Path('C:/Users/prizrak/Downloads/Telegram Desktop')


def safe(path):
    for p in (*reversed(path.parents), path):
        require(not (getattr(p.lstat(), 'st_file_attributes', 0)
                     & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    return path


def compact():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest() == a.PINS['r06.z'])
    slots, selected = Counter(), {}
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split'] != 'held_out_test':
            continue
        key = rec['scenario'], rec['mode']
        slots[key] += 1
        if slots[key] in (6, 8, 14):
            selected[rec['id']] = rec
    require(len(selected) == 36 and len(slots) == 12 and set(slots.values()) == {18})
    return selected


def raw_records():
    selected = set(compact())
    file, pin, size = ref.ARCHIVES['r06']
    with safe(ROOT/file).open('rb') as f:
        require(file_digest(f, 'sha256').hexdigest() == pin)
        f.seek(0)
        seen = set()
        with tarfile.open(fileobj=f, mode='r:gz') as arc:
            for m in arc:
                if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                    continue
                key = Path(m.name).stem
                require(key not in seen)
                seen.add(key)
                if key in selected:
                    row = json.load(arc.extractfile(m))
                    require(row['run_id'] == key)
                    yield row
        require(len(seen) == size and selected <= seen)


def records(row, reverse=False):
    # A stable handle on client returns. No actor, class, time or response at issue.
    lanes = ref.ACTORS[:1] if not row['scenario'] else ref.ACTORS
    if reverse:
        lanes = lanes[::-1]
    obs = [(e['received_s'], i, e) for i, e in ref.direct(row).items()]
    obs.extend((c['time_s'], None, c) for c in row['clients'])
    obs.sort(key=lambda t: t[0])
    require(all(x[0] < y[0] for x, y in zip(obs, obs[1:])))
    for t, index, e in obs:
        if t >= row['observation_end_s']:
            break
        if index is None:
            yield None, lanes.index(e['actor']), e['status']
        else:
            op = a.operation((e['target'], e['method'], None, e['path']))
            require(a.request(op)[0] == e['method'])
            yield index, op, e['status']


def replay(model, row, reverse):
    size = 2 if row['scenario'] else 1
    streams = [Anonymous(model, size, drop=d) for d in (True, False)]
    out = {}
    for i, item, status in records(row, reverse):
        if i is None:
            for s in streams:
                s.returned(item, status)
            continue
        base, kept = (s.issue(*a.request(item)) for s in streams)
        require(base.counts == kept.counts)
        order = slice(None, None, -1 if reverse else 1)
        out[i] = (base.masks[order], kept.masks[order], kept.counts[order])
        for s in streams:
            s.observe(status)
    s = streams[1]
    stats = dict(registrations=len(out), unresolved=s.uncertain,
                 exact=s.common, method=s.method, gaps=s.gaps,
                 pending_block=len(s.block))
    require(s.common + s.method + s.gaps == s.uncertain)
    return out, stats


def forecast():
    prior = json.loads((HERE/'seal364b.json').read_bytes())
    for name,pin in prior['files'].items():
        path = (a.LAB if name.startswith('phase_') else HERE)/name
        require(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest() == pin)
    model, tables = fit()
    require(tables == prior['tables'])
    hashes = {}
    for name in ('PLAN365.md','ownership108.py','adjacent364b.py','anonymous365.py',
                 'phase_request_anonymous.py','seal364b.json','live307b.json'):
        path = (a.LAB if name.startswith('phase_') else HERE)/name
        hashes[name] = sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
    outputs, totals = {}, defaultdict(Counter)
    for row in raw_records():
        group = 'paired' if row['scenario'] else 'single'
        out, stats = replay(model, row, False)
        if group == 'paired':
            require(replay(model, row, True) == (out, stats))
        totals[group].update(stats)
        outputs[row['run_id']] = out
    require(len(outputs) == 36)
    return outputs, dict(files=hashes, archive=ref.ARCHIVES['r06'][1],
                         inputs=a.PINS, population=totals, sha256=sha256(a.encode(outputs)).hexdigest())


def verify_or_write(name, obj):
    path = HERE/name
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(obj))
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(obj, f, sort_keys=True, indent=1)
            f.write('\n')


if __name__ == '__main__':
    _, seal = forecast()
    verify_or_write('seal365.json', seal)
    print(seal['population'], seal['sha256'])
