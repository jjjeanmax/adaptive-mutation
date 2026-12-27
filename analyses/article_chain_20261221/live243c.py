"""Numerical negative controls only. All calls are ordinary Python functions."""
from base64 import b64decode
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns, sleep
import zlib

HERE = Path(__file__).resolve().parent
PLAN = HERE / 'PLAN243C.md'
TAPE = HERE / 'records243c.json'
PLAN_SHA = 'b3b7fa89c308c36a7518c702cfb0a2b5ae688d4f2191ab1e5c6fa2768406c7db'
GAP = 250_000_000
TYPES = ('direct', 'relay', 'mixed')
ARCHIVES = ('204', '207', '207b', '207c', '212', '216', '216b')


def require(value):
    if not value:
        raise ValueError('inconsistent observation')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def archive():
    require(digest(PLAN) == PLAN_SHA)
    pins = PLAN.read_text(encoding='utf-8').split('```')[1].strip().splitlines()
    report = {}
    for label, expected in zip(ARCHIVES, pins, strict=True):
        source = HERE / f'live{label}.json'
        require(digest(source) == expected)
        obj = json.loads(source.read_bytes())
        rows = obj.get('records') or obj.get('rows') or obj['observed']
        if isinstance(rows, str):
            rows = json.loads(zlib.decompress(b64decode(rows, validate=True)))
        # 216 stores the return of A, not its opening. Never pool these intervals
        # with differences between successive opening times.
        if label.startswith('216'):
            for arm in (0, 1):
                samples = [pair[arm] for pair in rows]
                delays = [s[7] - s[4] for s in samples]
                require(min(delays) >= 0)
                report[label + '_' + str(arm)] = dict(
                    return_to_open_pairs=len(delays), max_ns=max(delays),
                    over_250ms=sum(d > GAP for d in delays),
                    long_reads_to_write=sum(len(s[3]) == 16 for s in samples))
            continue
        gaps = []
        switches = 0
        for row in rows:
            boundaries = set()
            if label == '204':
                stamps = [item[3][0][1] for item in row]
                verbs = 'G' * 4
            elif label == '207':
                stamps = [item[0] for item in row[2]]
                verbs = {'after_reads': 'G'*16 + 'P'*24, 'detail': 'GG',
                         'description': 'GG'}.get(row[0], 'P'*24)
            elif label in ('207b', '207c'):
                stamps = [item[2] for item in (row[0] if label == '207b' else row)]
                verbs = ('G'*20 + 'P'*16 if len(stamps) == 76 else '') + 'G'*16 + 'P'*24
            else:
                stamps = [item[1][0] for item in row[0]]
                boundaries = {j for j, item in enumerate(row[0]) if item[0]}
                require(0 in boundaries)
                verbs = 'G'*(len(stamps)-56) + 'P'*16 + 'G'*16 + 'P'*24
            require(len(verbs) == len(stamps))
            for j in range(1, len(stamps)):
                if j in boundaries:
                    continue
                gaps.append(stamps[j] - stamps[j-1])
                if j >= 4 and verbs[j-4:j+1] == 'GGGGP' and not boundaries.intersection(range(j-3, j)):
                    switches += 1
        require(min(gaps) > 0)
        report[label] = dict(open_pairs=len(gaps), max_ns=max(gaps),
                             over_250ms=sum(d > GAP for d in gaps),
                             long_reads_to_write=switches)
    return report


def jobs():
    design = list(product((3, 4, 8, 16), TYPES, ('info', 'items'), (0, 1), range(4)))
    Random(24303).shuffle(design)
    return design


class Table:
    def __init__(self, base):
        self.data = tuple(base + i*i for i in range(32))

    def read(self, path):
        if path == '/info':
            return len(self.data)
        require(path.startswith('/items/'))
        return self.data[int(path.split('/')[-1])]


class Local:
    def __init__(self, base):
        self.tables = (Table(base), Table(base))

    def get(self, service, path):
        if path.startswith('/relay/'):
            return self.tables[1-service].read('/items/' + path.split('/')[-1])
        return self.tables[service].read(path)


def execute(n, previous, current, other, repeat):
    worker = Local(10 + repeat)
    calls = []
    def read(service, path):
        start = perf_counter_ns()
        value = worker.get(service, path)
        end = perf_counter_ns()
        calls.append([service, path, start, end, value])
        return value

    total = 0
    for i in range(n):
        relay = previous == 'relay' or (previous == 'mixed' and i % 2)
        total += read(0, ('/relay/' if relay else '/items/') + str(i))
    sleep(0.300)
    total += read(other, '/info' if current == 'info' else '/items/' + str(n))
    return [calls, total]


def capture():
    old = archive()
    require(all(v['over_250ms'] == 0 for v in old.values()))
    require(not TAPE.exists())
    pin = digest(Path(__file__))
    records = [execute(*job) for job in jobs()]
    require(pin == digest(Path(__file__)) and digest(PLAN) == PLAN_SHA)
    with TAPE.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(dict(plan=PLAN_SHA, script=pin, records=records), stream,
                  separators=(',', ':'))
        stream.write('\n')
    print(digest(TAPE))


if __name__ == '__main__':
    if sys.argv[1:] == ['--capture']:
        capture()
    elif not sys.argv[1:]:
        print(json.dumps(archive(), indent=2))
    else:
        raise SystemExit('usage: live243c.py [--capture]')
