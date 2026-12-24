"""Passive line adapter for the two frozen blind-window models. No labels or controls."""
from math import ceil
from pathlib import Path
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PIN = '166e1946014adf3f954ed8a945e6a046a5f76147bd3e80543157ed8d0041d488'
REV = '13dc0c2904d1e4f89d35945253fbecc274d4880e'
sys.path.insert(0, str(ROOT / 'experiments' / 'article2-attack-state-lab-v02'))
from phase_replay.blind_windows import (CUT, MODELS, digest, key, pack, parse, predict,
                                        predictors, require, symbols)
from phase_replay.blind_timing import fingerprint, validated


def verify():
    raw = (HERE / 'manifest87.json').read_bytes().replace(b'\r\n', b'\n')
    require(digest(raw) == PIN)
    m = parse(raw)
    require(m['revision'] == REV and m['selection'] == MODELS and len(m['files']) == 35)
    for path, expected in m['files'].items():
        require(digest((ROOT / path).read_bytes().replace(b'\r\n', b'\n')) == expected)


def line(blob):
    require(blob.endswith(b'\n') and b'\r' not in blob and blob.count(b'\n') == 1)
    return parse(blob)


def request(row):
    require(type(row) is dict and set(row) == {'session', 'task', 'window', 'events', 'sources'})
    k = row['window']
    require(type(k) is int and 0 < k <= 10_000_000)
    return key(row), k


class Block:
    """A fresh instance per block. The number of windows per task is unknown."""
    def __init__(self):
        verify()
        self.heads = predictors()
        self.last = {}

    def answer(self, blob):
        row = line(blob)
        scope, k = request(row)
        require(k == self.last.get(scope, 0) + 1)
        events = list(symbols(row['events'], k, row['sources']))
        answers = {}
        for name, (model, state) in self.heads.items():
            ans = model.score(*state.cut(scope, k * .2, events, row['sources']))
            answers[name] = dict(possible=list(ans.possible), reason=ans.reason,
                                 probabilities=list(ans.probabilities))
        self.last[scope] = k
        return pack(dict(session=scope[0], task=scope[1], window=k, answers=answers))


def serve(source, sink):
    block = Block()
    sink.write(pack({'ready': PIN}))
    sink.flush()
    for raw in source:
        sink.write(block.answer(raw))
        sink.flush()


def receipt(expected, reply, opened_ns, before_ns, after_ns, resolution_ns):
    """Convert monotonic readings to the task origin, never the first arrival."""
    scope, k = request(expected)
    require(all(type(v) is int for v in (opened_ns, before_ns, after_ns, resolution_ns)))
    require(resolution_ns >= 1 and 0 <= opened_ns <= before_ns <= after_ns)
    require(before_ns - opened_ns >= k * CUT)
    row = line(reply)
    require(type(row) is dict and set(row) == {'session', 'task', 'window', 'answers'})
    require(key(row) == scope and type(row['window']) is int and row['window'] == k)
    require(type(row['answers']) is dict and set(row['answers']) == set(MODELS))
    for name in MODELS:
        validated(row['answers'][name], name)
    require(pack(row) == reply)
    return dict(session=scope[0], task=scope[1], window=k, before_ns=before_ns - opened_ns,
                after_ns=after_ns - opened_ns, resolution_ns=resolution_ns, row_sha256=digest(reply),
                fingerprints={name: fingerprint(row, name) for name in MODELS})


def exchange(proc, row, opened_ns):
    """Local sender and receiver share one monotonic clock and an explicit task origin."""
    data = pack(row)
    _, k = request(row)
    resolution = max(1, ceil(time.get_clock_info('monotonic').resolution * 1e9))
    require(type(opened_ns) is int and 0 <= opened_ns <= time.monotonic_ns() - k * CUT)
    # This duration is diagnostic only. It never sets the task clock or its error.
    start = time.perf_counter_ns()
    proc.stdin.write(data)
    proc.stdin.flush()
    before = time.monotonic_ns()
    reply = proc.stdout.readline()
    after = time.monotonic_ns()
    duration = time.perf_counter_ns() - start
    return reply, receipt(row, reply, opened_ns, before, after, resolution), duration


def sample():
    """Two interleaved fixture tasks with the same session and different clock origins."""
    for k in range(1, 7):
        for task in ('a', 'b'):
            flags = dict(http=True, flow=True, auth=True)
            left = (k - 1) * CUT
            events = [dict(source='http', occurred_ns=max(0, left-5), received_ns=left,
                           method='GET', status=200, bytes=64),
                      dict(source='flow', occurred_ns=left, received_ns=k * CUT - 1, bytes=32)]
            if task == 'b':
                events = [dict(source='auth', occurred_ns=left, received_ns=left, success=True)]
            if task == 'a' and k == 2:
                flags['auth'] = False
            if task == 'b' and k == 3:
                events = []
            yield dict(session='s'*24, task=task*24, window=k, sources=flags, events=events)


def check_sample(cross_check=None):
    """Local, synthetic and unlabelled. Nothing written to disk or exported as receiver data."""
    verify()
    rows = list(sample())
    observations = b''.join(map(pack, rows))
    records, delivered, latencies = [], [], []
    with subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--stream'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            require(proc.stdout.readline() == pack({'ready': PIN}))
            start = time.monotonic_ns()
            origins = {key(rows[i]): start + i * 25_000_000 for i in range(2)}
            for row in rows:
                origin = origins[key(row)]
                due = origin + row['window'] * CUT
                while (remaining := due - time.monotonic_ns()) > 0:
                    time.sleep(remaining / 1e9)
                reply, record, duration = exchange(proc, row, origin)
                delivered.append(reply)
                records.append(record)
                latencies.append(duration)
        finally:
            proc.stdin.close()
        require(proc.wait(timeout=15) == 0 and not proc.stdout.read())
    # No plan, future task length or label is passed to the streaming model.
    plan = pack(dict(version='blind-windows/1', models=MODELS,
                     tasks=[dict(session=s, task=t, windows=6) for s,t in origins],
                     observation_sha256=digest(observations)))
    answers = predict(plan, digest(plan), observations)
    expected = parse(answers)['rows']
    for ref, wire, rec in zip(expected, delivered, records, strict=True):
        require(pack(ref) == wire and rec['row_sha256'] == digest(pack(ref)))
        require(rec['fingerprints'] == {n: fingerprint(ref, n) for n in MODELS})
    if cross_check is not None:
        cross_check(plan, answers, b''.join(map(pack, records)))
    return dict(mode='local_unlabelled_fixture', origins=len(origins), windows=len(rows),
                matching_rows=len(expected), matching_fingerprints=len(expected) * len(MODELS),
                task_clock=time.get_clock_info('monotonic').implementation,
                duration_clock=time.get_clock_info('perf_counter').implementation,
                exchange_ns=latencies, receipt_lag_ns=[r['after_ns']-r['window']*CUT for r in records],
                error_ns=[r['after_ns']-r['before_ns']+r['resolution_ns'] for r in records],
                observations_sha256=digest(observations), answers_sha256=digest(answers))


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        sys.stdout.buffer.write(pack(check_sample()))
    elif sys.argv[1:] == ['--stream']:
        try:
            serve(sys.stdin.buffer, sys.stdout.buffer)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            sys.exit('invalid stream or model snapshot')
    else:
        sys.exit('use --stream or --check')
