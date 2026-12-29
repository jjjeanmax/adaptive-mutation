"""Local read-only telemetry with parent-clock registration of paired decisions."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import platform
import secrets
import subprocess as sp
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pilot132 as pilot

MS = 1_000_000
STEP = pilot.STEP
DUE = pilot.DUE
DEST = HERE / 'records306b.json'
ENGINE = '6d133ff0d19778bf435db942ca452c494bad66abde8f3435534cfca9f4f541e4'
PLAN = '58758b41246bff08c6685e73413f494019c07ddca2dd916bea2aca64a84a2f81'
MODES = dict(full=(0, True), lost8=(8, True), lost9=(9, True),
             no_marker=(0, False), lost_both=(9, False))
RULES = ('grid', 'event', 'confirmed')
TICKS = range(4, 12)


def check(ok, where):
    if not ok:
        raise ValueError(where)


def pins():
    names = ('PLAN306B.md', 'worker306b.py', 'live306b.py', 'pilot132.py',
             'live96.py', 'measure95.py', 'adaptive95.py')
    p = {n: sha256((HERE/n).read_bytes().replace(b'\r\n', b'\n')).hexdigest() for n in names}
    check(p['PLAN306B.md'] == PLAN, 'plan')
    check(p['pilot132.py'] == '1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c',
          'pilot')
    return dict(p, engine=ENGINE)


def schedule(index):
    late, end = index % 2, (325, 525)[(index // 2) % 2]
    base = list(range(20, 141, 15))
    times = [base, base]
    times[late] = base[:7] + [270, end]
    return late, end, times


def gate(q, seq, marker):
    """Only consistency. No return of q0 in response to an unknown input."""
    if seq != list(range(1, len(seq)+1)):
        return 6
    if marker is not None and len(seq) != marker:
        return 6
    return q


def test_gate():
    for q in range(7):
        check(gate(q, [1, 2], 2) == gate(q, [1, 2], None) == q, 'changed phase')
        check(gate(q, [1, 2], 3) == gate(q, [1, 3], 2) == 6, 'unobserved loss')


class Policies:
    """One task's candidates. A missing phase is always represented by 6."""
    def __init__(self):
        self.grid = None
        self.last_grid = 0
        self.waiting = None

    def step(self, tick, raw, interval, batch, total):
        cut = tick*STEP
        updates = {}
        if tick % 4 == 0:
            self.grid = raw if raw == interval and raw < 6 else None
        if tick % 4 == 1:
            stop = cut if self.grid is None else cut-STEP
            if any(self.last_grid <= e[1] < stop for e in total):
                updates['grid'] = [cut-STEP, stop, raw if self.grid is None else self.grid]
            self.last_grid = stop
        if batch:
            updates['event'] = [cut, cut, raw]
            if raw == interval and raw < 6:
                updates['confirmed'] = [cut, cut, raw]
                self.waiting = None
            else:
                self.waiting = cut
        elif self.waiting is not None:
            check(cut == self.waiting+STEP, 'confirmation tick')
            updates['confirmed'] = [self.waiting, cut, raw]
            self.waiting = None
        return updates


def update_model(engine, session, task, tick, batch):
    row = dict(session=session, task=task, tick=tick, final=tick == TICKS[-1],
               events=[dict(occurred_s=e[0]/1e9, received_s=e[1]/1e9, source='flow',
                            bytes=e[2]) for e in batch],
               sources=dict(flow=True, auth=True, http=True))
    out = engine.update(row)
    return [out['current'], out['interval']]


def observe_marker(proc, origin):
    line = proc.stderr.readline()
    count, started, issued = map(int, line.split())
    return [count, started, issued, now()-origin]


def view(events, drop, tick):
    lo = 0 if tick == 4 else (tick-1)*STEP
    total = [e for e in events if e[3] != drop and e[1] < tick*STEP]
    return [e for e in total if e[1] >= lo], total


def guard(updates, total, marker):
    seq = [e[3] for e in total]
    return {rule: data + [gate(data[2], seq, None), gate(data[2], seq, marker)]
            for rule, data in updates.items()}


def wait(target):
    while (delay := target-now()) > 0:
        time.sleep(delay/1e9)


def measure(index, engine):
    _, _, plan = schedule(index)
    session = secrets.token_hex(10)
    ids = [[secrets.token_hex(10) for _ in range(3)] for _ in range(2)]
    policies = {(k, mode): Policies() for k in range(2) for mode in MODES}
    events, trace = [[], []], []
    with ExitStack() as stack:
        cmd = [sys._base_executable, '-I', '-B', '-S', str(HERE/'worker306b.py')]
        processes = [stack.enter_context(sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE,
                     stderr=sp.PIPE, creationflags=sp.CREATE_NO_WINDOW)) for _ in range(2)]
        check(all(p.stdout.readline().strip() == b'ready' for p in processes), 'startup')
        actions = sorted([(ts, (k + index//4) % 2, k) for k, times in enumerate(plan)
                          for ts in times] + [(tick*50, 0, 2) for tick in TICKS])
        pool = ThreadPoolExecutor(max_workers=2)
        origin = now()
        futures = []
        for proc in processes:
            proc.stdin.write((str(origin)+'\n').encode())
            proc.stdin.flush()
            futures.append(pool.submit(observe_marker, proc, origin))
        for ms, _, target in actions:
            wait(origin + ms*MS)
            if target < 2:
                p = processes[target]
                p.stdin.write(bytes(range(256))*4)
                p.stdin.flush()
                seq, arrival = map(int, p.stdout.readline().split())
                events[target].append([arrival, now()-origin, 1024, seq])
                continue
            tick = ms//50
            for k in (index % 2, 1-index % 2):
                start = now()-origin
                values = {}
                for part, drop in enumerate((0, 8, 9)):
                    batch, total = view(events[k], drop, tick)
                    values[drop] = update_model(engine, session, ids[k][part], tick, batch)
                marker = futures[k].result() if futures[k].done() else None
                inspected = now()-origin
                gates = {}
                for name, (drop, use_marker) in MODES.items():
                    batch, total = view(events[k], drop, tick)
                    x = policies[k, name].step(tick, *values[drop], batch, total)
                    gates[name] = guard(x, total, marker[0] if use_marker and marker else None)
                trace.append(dict(k=k, tick=tick, start=start, inspected=inspected,
                                  marker=marker is not None, seen=now()-origin,
                                  values=list(values.values()), gates=gates))
        markers = [f.result(timeout=3) for f in futures]
        pool.shutdown()
        workers = [json.loads(p.stdout.readline()) for p in processes]
        check(all(p.wait(timeout=10) == 0 for p in processes), 'workers')
    return dict(session=session, ids=ids, events=events, markers=markers, trace=trace, workers=workers)


def replay(row, index, engine=None):
    late, end, plan = schedule(index)
    positions = []
    check(len(row['ids']) == len(row['workers']) == len(row['events']) == len(row['markers']) == 2,
          'pair')
    for k, w in enumerate(row['workers']):
        check(len(row['events'][k]) == len(w['arrivals']) == 9, 'population')
        for j, (occur, registered, size, number) in enumerate(row['events'][k]):
            check(plan[k][j]*MS <= occur == w['arrivals'][j] <= registered
                  and size == 1024 and number == j+1, 'data')
            positions.append((plan[k][j], (k+index//4) % 2, occur, registered))
        n, b, send, recv = row['markers'][k]
        check(n == 9 and max(475*MS, w['arrivals'][-1]) <= b == w['start'] <= send
              == w['marker'] <= recv and send <= w['compute'] < w['done']
              and w['compute'] >= 575*MS and w['result'] == 36*255*256//2 + 65536*65537*131073//6,
              'arithmetic/marker')
    policies = {(k, mode): Policies() for k in range(2) for mode in MODES}
    order = [(tick, k) for tick in TICKS for k in (index % 2, 1-index % 2)]
    for (tick, k), entry in zip(order, row['trace'], strict=True):
        check((tick, k) == (entry['tick'], entry['k']) and
              tick*STEP <= entry['start'] <= entry['inspected'] <= entry['seen'], 'process')
        positions.append((tick*50, int(k != index % 2), entry['start'], entry['seen']))
        marker = row['markers'][k]
        check(not entry['marker'] or marker[-1] <= entry['inspected'], 'marker clock')
        values = dict(zip((0, 8, 9), entry['values'], strict=True))
        for part, drop in enumerate(values):
            batch, _ = view(row['events'][k], drop, tick)
            check(len(values[drop]) == 2 and all(type(v) is int and 0 <= v <= 6 for v in values[drop]),
                  'scores')
            if engine is not None:
                check(update_model(engine, row['session'], row['ids'][k][part], tick, batch)
                      == values[drop], 'model')
        check(set(entry['gates']) == set(MODES), 'branches')
        for name, (drop, use_marker) in MODES.items():
            batch, total = view(row['events'][k], drop, tick)
            x = policies[k, name].step(tick, *values[drop], batch, total)
            check(guard(x, total, marker[0] if use_marker and entry['marker'] else None)
                  == entry['gates'][name], 'gate')
    prev = 0
    for _, _, observed, registered in sorted(positions):
        check(prev <= observed <= registered, 'clock')
        prev = registered


def status(row, k, name, rule, at, counter=True):
    """What could be retained at time at? Use past receipts only."""
    drop, marker = MODES[name]
    observed = [e for e in row['events'][k] if e[3] != drop and e[1] < at]
    latest = None
    for entry in row['trace']:
        if entry['k'] == k and rule in entry['gates'][name] and entry['seen'] < at:
            latest = entry
    if latest is None:
        return 6, 'unissued', None
    request, cut, _, plain, guarded = latest['gates'][name][rule]
    marker_count, _, _, marker_arrival = row['markers'][k]
    count = marker_count if marker and counter and marker_arrival < at else None
    if gate(0, [e[3] for e in observed], count) == 6:
        return 6, 'missing_record', None
    if at >= request+DUE:
        return 6, 'expired', None
    if any(e[1] >= cut for e in observed):
        return 6, 'new_data', None
    q = guarded if counter else plain
    if q == 6:
        return 6, 'uncertain', None
    check(observed and observed[-1][1] < cut <= latest['seen'], 'delivery')
    return q, 'single', (latest['seen']-observed[-1][1], at-latest['seen'])


def summarize(data, engine=None):
    check(len(data['rows']) == len({row['session'] for row in data['rows']}) == 16, 'count')
    check(data['pins'] == pins(), 'sources')
    counts, latencies = defaultdict(Counter), defaultdict(list)
    for i, row in enumerate(data['rows']):
        replay(row, i, engine)
        late, end, _ = schedule(i)
        for k, w in enumerate(row['workers']):
            start, done = w['compute'], w['done']
            marker = row['markers'][k]
            latencies['marker'].append(marker[-1]-marker[2])
            latencies['lead'].append(start-marker[-1])
            for mode in MODES:
                for rule in RULES:
                    for guard_on in (False, True):
                        arm = mode+'/'+rule+('' if guard_on else '/plain')
                        q, reason, delays = status(row, k, mode, rule, start, guard_on)
                        for tag in ('all', str(end) if k == late else 'early'):
                            key = arm+'/'+tag
                            record = counts[key]
                            record.update(['n', 'q0' if q == 0 else ('unknown' if q == 6 else 'error')])
                            if q == 6:
                                record[reason] += 1
                            elif MODES[mode][0]:
                                record['incomplete_single'] += 1
                            if delays:
                                latencies[key+'/delay'].append(delays[0])
                                latencies[key+'/slack'].append(delays[1])
    return dict(counts=dict(counts), ns={k: [len(v), min(v), max(v)]
                                       for k, v in latencies.items()})


def collect(engine):
    fixed = pins()
    print('pre-collection', json.dumps(fixed, sort_keys=True), flush=True)
    rows = [measure(i, engine) for i in range(16)]
    check(fixed == pins(), 'drift')
    return dict(rows=rows, pins=fixed, python=platform.python_version(),
                clock=time.get_clock_info('perf_counter').implementation)


def main():
    args = sys.argv[1:]
    check(args in ([], ['--replay']) or (args == ['--collect'] and not DEST.exists()), 'usage')
    test_gate()
    if args:
        import live96
        check(live96.frozen.PIN == ENGINE, 'model')
        with live96.frozen.threadpool_limits(limits=1):
            engine = live96.Stream()
            if args == ['--collect']:
                data = collect(engine)
                with DEST.open('x', encoding='utf8', newline='\n') as f:
                    f.write(json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n')
            else:
                summarize(json.loads(DEST.read_text('utf8')), engine)
                print('replay OK')
    result = summarize(json.loads(DEST.read_text('utf8')))
    print(sha256(DEST.read_bytes().replace(b'\r\n', b'\n')).hexdigest())
    for arm, totals in sorted(result['counts'].items()):
        if arm.endswith('/all'):
            print(arm, dict(totals))
    print('full/event', result['ns'].get('full/event/all/delay'))


if __name__ == '__main__':
    main()
