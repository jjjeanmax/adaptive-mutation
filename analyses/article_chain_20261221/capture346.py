"""Paired stream replay. No phase references or client identities at request issue."""
from collections import Counter
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture345 as prior
from capture345 import g, m, H, check
from check337 import own
import phase_request_paths as paths

ROOT = prior.ROOT.parent/'series346'
DEST = ROOT/'forecast346.z'
MODES = ('full', 'codes', 'route_codes')
NAMES = paths.ARMS
PIN = 'fe3b8e64bc77dece0dd47934355271e03650d79058a610a6205e39ac1043838a'


def pins():
    check(ROOT.resolve(strict=True).drive.upper() == 'G:' and H(prior.OUT.read_bytes()) == PIN)
    return dict(previous=prior.pins(), files={f.name:H(f.read_bytes()) for f in (
        HERE/'PLAN346.md', Path(__file__), HERE/'score346.py', HERE/'check337.py',
        HERE/'bounds224.py', Path(own.__file__), Path(paths.__file__), Path(m.__file__),
        g.LAB/'tests/test_phase_request_paths.py')},
        archives={name:spec[1] for name, spec in own.ARCHIVES.items()}, previous_mask=PIN)


def runs(name):
    for rec in own.runs(ROOT, name):
        if rec.get('split') not in ('train', 'validation'):
            yield rec


def operation(e):
    if e['target'] == 'registry':
        return 'G'
    path = e['path']
    if path == '/items' or path.startswith('/items/'):
        return 'C'
    if path.startswith('/relay/'):
        return 'R'
    return {'/': 'D', '/info': 'D', '/session': 'O',
            '/handoff': 'H', '/relay': 'J'}.get(path, 'X')


def stream(rec):
    entries = [(e['received_s'], None, e) for e in own.direct(rec).values()]
    entries.extend((x['time_s'], own.ACTORS.index(x['actor']), x) for x in rec['clients'])
    entries.sort(key=lambda t: t[0])
    last = -1
    for at, lane, row in entries:
        if at >= rec['observation_end_s']:
            break
        check(at > last)
        last = at
        if lane is None:
            yield None, (row['method'], operation(row))
            yield None, row['status']
        else:
            yield lane, row['status']


def replay(feed, model, mode):
    model._lookup.cache_clear()
    proc = paths.Paths(model)
    raw = bytearray()
    last, index = 0, 0
    for rank, (line, event) in enumerate(feed):
        if line is not None:
            proc.returned(rank, line, event)
            continue
        method, op = event
        erase = mode != 'full' and index % 16 < 4
        if erase and mode == 'route_codes':
            op = None
        begin = now()
        x = proc.issue(rank, method, op)
        common = x.unbound()
        left, right = x.conditional(0), x.conditional(1)
        elapsed = now() - begin
        line, status = next(feed)
        check(line is None)
        proc.finish(None if erase else status)
        if proc.reason is None:
            last = index+1
        raw.extend((*left, *right, *common))
        raw.extend(x.ambiguity.to_bytes(2, 'big'))
        raw.extend(elapsed.to_bytes(8, 'big'))
        index += 1
    check(index > 0 and len(raw) == index*25)
    return [last, proc.reason, raw.hex()]


def capture():
    pin = pins()
    check(not DEST.exists())
    rows = list(g.c.c.training())
    check(len(rows) == 672 and sum(map(len, rows)) == 167974)
    model = m.Marginal(rows[:144], rows[144:])
    results = {}
    for name in ('r04', 'r05', 'r06'):
        records = []
        for rec in runs(name):
            records.append([replay(stream(rec), model, mode) for mode in MODES])
        print(name, len(records), Counter(x[1] for r in records for x in r), flush=True)
        results[name] = records
    check(sum(map(len, results.values())) == 276 and pin == pins())
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(dict(records=results, pins=pin), sort_keys=True,
                                        separators=(',', ':')).encode(), 6))
    print(H(DEST.read_bytes()))


if __name__ == '__main__':
    check(sys.argv[1:] == ['--collect-once'])
    capture()
