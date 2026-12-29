"""Two local arithmetic workers. All time arithmetic is in integer ns."""
from collections import Counter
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
OUT = HERE / 'records305b.json'
PLAN = 'f288a925afaef2b8115045a0eba7d1a97958c237a425fbcf5cb659877daa2af8'
ENGINE = '6d133ff0d19778bf435db942ca452c494bad66abde8f3435534cfca9f4f541e4'
ARMS = ('first', 'repeat', 'revoke')


def check(ok, where):
    if not ok:
        raise ValueError(where)


def pins():
    names = ('PLAN305B.md', 'worker305b.py', 'live305b.py', 'pilot132.py',
             'live96.py', 'measure95.py', 'adaptive95.py')
    p = {n: sha256((HERE/n).read_bytes().replace(b'\r\n', b'\n')).hexdigest() for n in names}
    check(p['PLAN305B.md'] == PLAN, 'plan')
    check(p['pilot132.py'] == '1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c',
          'pilot')
    return dict(p, engine=ENGINE)


def schedule(index):
    late, end = index % 2, (325, 525)[(index // 2) % 2]
    base = list(range(20, 141, 15))
    times = [base, base]
    times[late] = base[:7] + [270, end]
    return late, end, times


def prefix(session, ids, events, stop):
    return dict(session=session, until_ns=stop, tasks=[
        dict(task=key, complete=True, events=[e for e in part if e['received_ns'] < stop])
        for key, part in zip(ids, events, strict=True)])


def wait_until(target):
    while (delay := target-now()) > 0:
        time.sleep(delay/1e9)


def measure(index, engines):
    _, _, plan = schedule(index)
    session, one, two = (secrets.token_hex(10) for _ in range(3))
    ids = [one, two]
    observations, outputs = [[], []], []
    with ExitStack() as stack:
        cmd = [sys._base_executable, '-I', '-B', '-S', str(HERE/'worker305b.py')]
        processes = [stack.enter_context(sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE,
                     creationflags=sp.CREATE_NO_WINDOW)) for _ in range(2)]
        check(all(p.stdout.readline().strip() == b'ready' for p in processes), 'startup')
        actions = sorted([(ts, (k + index//4) % 2, k) for k, times in enumerate(plan)
                          for ts in times] + [(250, 0, 2), (450, 0, 3)])
        origin = now()
        for p in processes:
            p.stdin.write((str(origin)+'\n').encode())
            p.stdin.flush()
        for ms, _, k in actions:
            wait_until(origin + ms*MS)
            if k < 2:
                p = processes[k]
                p.stdin.write(bytes(range(256))*4)
                p.stdin.flush()
                arrival = int(p.stdout.readline())
                observations[k].append(dict(occurred_ns=arrival, received_ns=now()-origin, bytes=1024))
            else:
                start = now()-origin
                block = prefix(session, ids, observations, ms*MS)
                reply = pilot.estimate(engines[k-2], block)
                verified = now()-origin
                pilot.at_use(block, reply, verified-ms*MS)
                seen = now()-origin
                outputs.append(dict(start=start, verified=verified, seen=seen, reply=reply))
        # Neither arithmetic result nor timing trace is used for inference.
        workers = [json.loads(p.stdout.readline()) for p in processes]
        check(all(p.wait(timeout=10) == 0 for p in processes), 'worker')
    return dict(session=session, ids=ids, events=observations, outputs=outputs, workers=workers)


def collect():
    import live96
    check(ENGINE == live96.frozen.PIN, 'different model')
    fixed = pins()
    print('pre-collection', json.dumps(fixed, sort_keys=True), flush=True)
    with live96.frozen.threadpool_limits(limits=1):
        engines = [live96.Stream(), live96.Stream()]
        rows = [measure(i, engines) for i in range(16)]
    check(fixed == pins(), 'drift')
    return dict(rows=rows, pins=fixed, python=platform.python_version(),
                clock=time.get_clock_info('perf_counter').implementation)


def interval(answer, request, seen, arrivals):
    check(answer['request_ns'] == request, 'request')
    phase = answer['possible']
    reason = answer['reason']
    check(reason in ('immediate', 'refreshed', 'uncertain'), 'terminal')
    if reason == 'uncertain':
        check(phase == list(range(6)) and answer['label'] is None, 'uncertainty')
    else:
        check(len(phase) == 1 and answer['label'] == ('quiet' if phase == [0] else 'active'), 'single')
    cut = request + (0 if reason == 'immediate' else pilot.STEP)
    end = request + pilot.DUE
    label = phase[0] if seen < end and len(phase) == 1 else None
    stop = min([end] + [v for v in arrivals if v >= cut])
    return cut, seen, end, stop, label


def score(item, w, arrivals, arm):
    start, done = w['compute'], w['done']
    stats = Counter(tasks=1, math_ns=done-start)
    valid = []
    for i, (cut, seen, expiry, revoked, label) in enumerate(item):
        fresh = i == 0 or any(item[0][0] <= t < cut for t in arrivals)
        allowed = i == 0 or (arm != 'first' and fresh)
        end = revoked if arm == 'revoke' else expiry
        if allowed and label is not None and seen < end:
            valid.append((seen, end, label))
            stats['admitted'+str(i)] += 1
        if i == 1:
            stats['fresh'] += int(fresh)
            stats['late_data'] += int(any(t >= cut and t <= start for t in arrivals))
    if len(valid) == 2:
        check(valid[0][1] <= valid[1][0], 'overlap')
        gap = valid[1][0] - valid[0][1]
        stats['gaps'] += int(gap > 0)
        stats['gap_ns'] += gap
    reply = [q for s, e, q in valid if s <= start < e]
    check(len(reply) < 2, 'duplicate decision')
    stats['unknown' if not reply else ('error' if reply[0] else 'q0')] += 1
    for s, e, q in valid:
        stats['error_ns' if q else 'q0_ns'] += max(0, min(e, done) - max(s, start))
    stats['unknown_ns'] = done-start-stats['q0_ns']-stats['error_ns']
    require_timing = stats['unknown_ns'] >= 0
    check(require_timing, 'timing')
    return stats


def evaluate(data):
    check(data['pins'] == pins() and len(data['rows']) == 16, 'register')
    totals = {}
    diagnostics = Counter()
    sessions = set()
    for i, row in enumerate(data['rows']):
        late, end, plan = schedule(i)
        ids, session = row['ids'], row['session']
        check(len(ids) == len(row['events']) == len(row['workers']) == 2
              and session not in sessions and len(ids) == len(set(ids)), 'pair')
        sessions.add(session)
        stamps = []
        for k, w in enumerate(row['workers']):
            events = row['events'][k]
            check(len(events) == len(w['arrival']) == 9, 'population')
            for j, event in enumerate(events):
                time_in, registered = event['occurred_ns'], event['received_ns']
                check(plan[k][j]*MS <= time_in == w['arrival'][j] <= registered
                      and event['bytes'] == 1024, 'arrival')
                stamps.append(((plan[k][j], (k + i//4) % 2), time_in, registered))
            check(w['compute'] >= max(575*MS, w['arrival'][-1]) and w['compute'] < w['done']
                  and w['result'] == 36*255*256//2 + 65536*65537*131073//6, 'work')
        parts = [[], []]
        for j, out in enumerate(row['outputs']):
            request = (j+1)*pilot.REQUEST
            stop = request + pilot.STEP
            b = prefix(session, ids, row['events'], stop)
            check(stop <= out['start'] <= out['verified'] <= out['seen'], 'registration')
            stamps.append(((stop//MS, 0), out['start'], out['seen']))
            pilot.at_use(b, out['reply'], out['seen']-stop)
            for k, reply in enumerate(out['reply']['tasks']):
                check(reply['task'] == ids[k], 'binding')
                times = [e['received_ns'] for e in row['events'][k]]
                parts[k].append(interval(reply, request, out['seen'], times))
                diagnostics[f"{j}_{reply['reason']}_{reply['label']}"] += 1
                diagnostics[f'{j}_expired'] += int(out['seen'] >= request+pilot.DUE)
        prev = 0
        for _, observed, registered in sorted(stamps):
            check(prev <= observed <= registered, 'clock')
            prev = registered
        for k in range(2):
            name = str(end) if k == late else 'early'
            times = [e['received_ns'] for e in row['events'][k]]
            for arm in ARMS:
                c = score(parts[k], row['workers'][k], times, arm)
                for tag in ('all', name):
                    totals.setdefault(tag+'_'+arm, Counter()).update(c)
    return dict(counts=totals, diagnostic=diagnostics)


def main():
    args = sys.argv[1:]
    check(args == [] or (args == ['--collect'] and not OUT.exists()), 'usage')
    if args:
        data = collect()
        with OUT.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n')
    print(sha256(OUT.read_bytes().replace(b'\r\n', b'\n')).hexdigest())
    print(json.dumps(evaluate(json.loads(OUT.read_text('utf8'))), sort_keys=True))


if __name__ == '__main__':
    main()
