"""Local pipe timing of frozen ranked decisions on the pinned r06 archive.

The measured round trip starts after event selection. Its duration is added
to the historical cut time. Original sensor and network delays are unknown.
"""
from bisect import bisect_left
from decimal import Decimal
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from phase_observations import observe
from phase_rank import RankedStream
from phase_replay.order_delivery import packet, quantile, replay_one
from phase_replay.rank_check import load, PIN
from phase_replay.rank_fit import frames, SOURCES, write
from phase_replay.replay import GRID, PROFILES, check, runs, stream, targets

KIND = 'offline.local.process.roundtrip.ranked.v1'
LIMIT_NS = 250_000_000
PHASES = range(6)


def serve(model, state):
    sys.stdout.buffer.write(packet('ready'))
    sys.stdout.buffer.flush()
    for line in sys.stdin.buffer:
        body = json.loads(line)
        check(set(body) == {'key', 'end', 'events', 'sources'}, 'unexpected input')
        scope, end = tuple(body['key']), body['end']
        row, status = state.cut(scope, end, map(observe, body['events']), body['sources'])
        answer = model.score(row, status)
        sys.stdout.buffer.write(packet(dict(key=scope, end=end, phases=answer.possible,
                                           reason=answer.reason, probabilities=answer.probabilities)))
        sys.stdout.buffer.flush()
        if end == GRID[-1]:
            state.close(scope)


def measure(records, path, *, script=__file__, kind=KIND, pin=PIN):
    log = dict(kind=kind, selection=pin, python=platform.python_version(), os=platform.system(),
               timer=time.get_clock_info('perf_counter').implementation, runs=[])
    with subprocess.Popen([sys.executable, '-I', '-B', str(Path(script).resolve()), '--worker'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline()) == 'ready', 'worker not ready')
            for n, record in enumerate(records):
                log['runs'].append([record['run_id'], replay_one(p, n, record)])
        finally:
            p.stdin.close()
        check(p.wait(timeout=20) == 0, 'worker failed')
    with path.open('xb') as f:
        f.write(packet(log))
    return log


def validate(obs, expected):
    # Matching aggregate confusion matrices would miss permutations of answers.
    for (lag, call), prediction in zip(obs, expected, strict=True):
        check(type(lag) is int and lag > 0, 'invalid duration')
        check(type(call) is int and 0 <= call <= 6 and call == prediction, 'answer mismatch')


def predictions(record, model, settings, project=frames):
    check(all(record['source_status'][k] == 'available' for k in SOURCES), 'missing source')
    for row, status in project(stream(record), settings):
        possible = model.score(row, status).possible
        yield possible[0] if len(possible) == 1 else 6


def summarize(samples, ends=GRID):
    """Keep the original denominator even when delivery is right-censored."""
    times = []
    confusion = [[0]*7 for _ in PHASES]
    timely, changes, hits = ([0]*6 for _ in range(3))
    crossed = censored = 0
    cuts = [Decimal(str(t)) for t in ends]
    horizon = cuts[-1]
    for record, obs in samples:
        truth = sorted(record['truth'], key=lambda x: x['time_s'])
        shifts = [(Decimal(str(b['time_s'])), b['state']) for a, b in zip(truth, truth[1:])
                  if a['state'] != b['state'] and b['time_s'] < ends[-1]]
        stops = [t for t, _ in shifts] + [horizon]
        arrivals = []
        for end, (lag, call), (q, _) in zip(cuts, obs, targets(record, ends), strict=True):
            times.append(lag)
            confusion[q][call] += 1
            arrival = end + Decimal(lag).scaleb(-9)
            arrivals.append(arrival)
            # At t == end the archive still labels this cut with the old phase.
            if end == horizon:
                censored += 1
            elif arrival >= stops[bisect_left(stops, end)]:
                crossed += 1
            elif call == q and lag <= LIMIT_NS:
                timely[q] += 1
        for i, (start, dest) in enumerate(shifts):
            changes[dest] += 1
            stop = stops[i+1]
            hits[dest] += int(any(start < end and arrival < stop and
                                  arrival-start <= Decimal('0.250') and call == dest
                                  for end, arrival, (_, call) in zip(cuts, arrivals, obs)))
    denominators = list(map(sum, confusion))
    excluded = [n-row[q]-row[6] for q, (n, row) in enumerate(zip(denominators, confusion))]
    def rates(counts):
        return [v/n if n else None for v, n in zip(counts, denominators)]
    return dict(n=len(times), ns_p50=quantile(times, 50), ns_p95=quantile(times, 95),
                ns_p99=quantile(times, 99), ns_max=max(times),
                within_250ms=sum(t <= LIMIT_NS for t in times), last_censored=censored,
                other_crossings=crossed, denominators=denominators, confusion=confusion,
                timely_same_state=timely, timely_rate=rates(timely),
                excluded=excluded, exclusion_rate=rates(excluded),
                transitions=sum(changes), delivered_250ms_before_next=sum(hits),
                transitions_by_phase=changes, delivered_250ms_by_phase=hits,
                pass_phase=[q for q, n in enumerate(denominators)
                            if n and 5*timely[q] >= 4*n and 20*excluded[q] <= n])


def check_timing(records, log, head, *, kind=KIND, pin=PIN, project=frames):
    check(log['kind'] == kind and log['selection'] == pin, 'wrong replay')
    check(len(records) == len(log['runs']) == 216, 'population')
    model, settings = head
    groups = {p: [] for p in PROFILES}
    for record, (rid, obs) in zip(records, log['runs']):
        check(record['run_id'] == rid and len(obs) == len(GRID), 'wrong run or cut count')
        validate(obs, predictions(record, model, settings, project))
        groups[record['profile']].append((record, obs))
    check(all(len(rows) == 72 for rows in groups.values()), 'profile population')
    return {p: summarize(rows) for p, rows in groups.items()}


def verify(records, log):
    return check_timing(records, log, load()['ranked'])


if __name__ == '__main__':
    if sys.argv[1:] == ['--worker']:
        model, settings = load()['ranked']
        serve(model, RankedStream(**settings))
    else:
        check(len(sys.argv) in (2, 4), 'expected archive directory [new trace new results]')
        held = runs(Path(sys.argv[1]), 'r06')
        if len(sys.argv) == 4:
            result = verify(held, measure(held, Path(sys.argv[2])))
            write(Path(sys.argv[3]), result)
        else:
            result = verify(held, json.loads((HERE/'rank_trace.json').read_bytes()))
            check(result == json.loads((HERE/'rank_delivery.json').read_bytes()), 'results changed')
        for name, row in result.items():
            print(name, row['timely_same_state'], row['excluded'], row['denominators'],
                  row['delivered_250ms_before_next'], row['transitions'], row['pass_phase'])
