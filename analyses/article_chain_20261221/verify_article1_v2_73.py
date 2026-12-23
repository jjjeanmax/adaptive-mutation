"""Passive article 1 recount. Read only the pinned Git object and never extract files."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import random
import subprocess
from zipfile import ZipFile

SOURCE = ('9f168766689e5d7446b7d980b5d9babb8f81ad50:analyses/claude_validation/'
          'article1/evidence/main_51331828409/evidence.zip')
PIN = '4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255'
CACHE, REFRESH, EACH, GATEWAY = METHODS = (
    'cached_ip', 'refresh_after_failure', 'resolve_each_request', 'gateway')


def check(ok):
    if not ok:
        raise ValueError('article 1 aggregate or archive mismatch')


def recount(z):
    members = z.infolist()
    check(len(members) == len(set(z.namelist())) < 5000)
    check(sum(m.file_size for m in members) < 80_000_000)
    digests = json.loads(z.read('main/SHA256SUMS.json'))
    check(len(digests) == 3364)
    for name, digest in digests.items():
        check(sha256(z.read('main/' + name)).hexdigest() == digest)
    plan = json.loads(z.read('main/plan.json'))
    check(len(plan) == len({row['run_id'] for row in plan}) == 240)
    contrast_cells, legitimate_cells, legit, refresh = {}, {}, Counter(), Counter()
    long_calls, linked, gateway, margin = Counter(), Counter(), Counter(), []
    starts, durations, gateway_offsets, each = [], [], [], Counter()
    timings = {'from_switch_end': [], 'from_attempt_start': [], 'from_attempt_end': []}
    for row in plan:
        method, block, mode = row['strategy'], row['block'], row['mode']
        folder = 'main/runs/' + row['run_id'] + '/'
        run = json.loads(z.read(folder + 'run.json'))
        check(run['assignment'] == row and mode in ('static', 'switch'))
        check(method in METHODS and block in range(1, 31))
        check((run['timing']['deadline_ns'], run['timing']['interval_ns']) == (800_000_000, 500_000_000))

        def rows(name):
            return map(json.loads, z.read(folder + name + '.jsonl').splitlines())

        def slots(role):
            data = sorted((s for s in rows(role) if s['type'] == 'slot'), key=lambda s: s['slot'])
            check([s['slot'] for s in data] == list(range(60)))
            check(all(s['run_id'] == row['run_id'] and s['role'] == role for s in data))
            window = [s for s in data if 10**10 <= s['scheduled_offset_ns'] < 3 * 10**10]
            check(window == data[20:] and all(s['outcome'] == 'ok' for s in data[:20]))
            return data, [s for s in window if s['outcome'] != 'ok']

        p, missed = slots('probe')
        l, lost = slots('legit')
        key = block, method, mode
        check(key not in contrast_cells)
        contrast_cells[key] = len(missed)
        legitimate_cells[key] = len(lost)
        calls = list(rows('gateway.slice'))
        slow = [g for g in calls if g['latency_ms'] >= 1000]
        check(len(slow) <= 1 and not any(50 <= g['latency_ms'] < 1000 for g in calls))
        gateway['calls'] += len(calls)
        if mode == 'static':
            check(not missed and not lost and not slow)
            continue
        commands = run['intervention']['commands']
        a, b = commands[0]['start_mono_ns'], commands[-1]['end_mono_ns']
        check(a < b)
        starts.append(a - run['intervention']['requested_mono_ns'])
        durations.append(b - a)
        if method == EACH:
            hit_resolver = any(a <= e['start_mono_ns'] < b for e in rows('probe_resolver'))
            each[hit_resolver, bool(missed)] += 1
        for s in lost + (missed if method == GATEWAY else []):
            start = s['start_mono_ns'] if s['admitted'] else s['scheduled_mono_ns']
            gateway_offsets.append(start - b)
        # Count runs with a client beginning an actual gateway action in [a,b).
        # A separate sensitivity check infers gateway start from its end stamp
        # and rounded latency, using both wall-to-monotonic clock calibrations.
        clients = l + (p if method == GATEWAY else [])
        hit = any(a <= s['start_mono_ns'] < b for s in clients if s['admitted'])
        for pair in ('clock_pair_start', 'clock_pair_end'):
            left, wall, right = run[pair]
            offset = wall - (left + right) // 2

            def begin(g):
                return round(g['ts'] * 10**9) - offset - round(g['latency_ms'] * 10**6)

            check(hit == any(a <= begin(g) < b for g in calls))
            for g in slow:
                margin.append(min(begin(g) - a, b - begin(g)))
        linked[hit, bool(slow)] += 1
        check(bool(slow) == bool(lost))
        if slow:
            code = slow[0]['status']
            long_calls[code, 'runs'] += 1
            long_calls[code, 'lost'] += len(lost)
        legit.update((s['outcome'], s['deadline_stage']) for s in lost)
        gateway[method] += len(lost)
        if method == REFRESH:
            first, skipped = missed
            nxt = p[skipped['slot'] + 1]
            refresh[first['slot']] += 1
            check((first['outcome'], first['deadline_stage']) == ('deadline_exceeded', 'connect'))
            check(first['deadline_mono_ns'] - first['scheduled_mono_ns'] == 800_000_000)
            check(skipped['slot'] == first['slot'] + 1 and skipped['outcome'] == 'skipped_busy')
            check(skipped['scheduled_mono_ns'] < first['end_mono_ns'] < nxt['scheduled_mono_ns'])
            check(nxt['resolved_this_action'] and nxt['outcome'] == 'ok' and nxt['responder_instance'] == 'B')
            timings['from_switch_end'].append(nxt['end_mono_ns'] - b)
            timings['from_attempt_start'].append(nxt['end_mono_ns'] - first['start_mono_ns'])
            timings['from_attempt_end'].append(nxt['end_mono_ns'] - first['end_mono_ns'])

    check(linked == Counter({(True, True): 27, (True, False): 16, (False, False): 77}))
    check(min(margin) > 21_000_000)
    check(long_calls == Counter({(200, 'runs'): 18, (503, 'runs'): 9, (200, 'lost'): 85, (503, 'lost'): 23}))
    check(legit == Counter({('deadline_exceeded', 'read'): 47, ('skipped_busy', None): 61}))
    check(gateway['calls'] == 17917 and [gateway[m] for m in METHODS] == [23, 14, 34, 37])
    check(refresh == Counter({20: 27, 21: 3}))
    check(len(starts) == 120 and min(starts) >= 0 and max(starts) == 235018)
    check((min(durations), sorted(durations)[59], max(durations)) ==
          (86702394, 103818129, 751675471))
    check(sum(d > 200_000_000 for d in durations) == 19)
    check(max(gateway_offsets) == 3414961593 and len(gateway_offsets) == 108 + 38)
    check(each == Counter({(True, True): 8, (True, False): 1, (False, False): 21}))
    print('start max, switch rank 60, last gateway loss onset (ns):',
          max(starts), sorted(durations)[59], max(gateway_offsets))
    print('resolve each: losses by in-switch resolver start (yes/no):',
          each[True, True], '/', sum(each[True, s] for s in (True,False)), each[False, True], '/', each[False, False])

    def delta(i, m):
        return contrast_cells[i, m, 'switch'] - contrast_cells[i, m, 'static']

    blocks = range(1, 31)
    check([sum(delta(i, m) for i in blocks) for m in METHODS] == [1199, 60, 16, 38])
    diff = [delta(i, CACHE) - delta(i, REFRESH) for i in blocks]
    check(diff == [38 - int(i == 29) for i in blocks])
    rng = random.Random(2026110101)
    draws = sorted(sum(rng.choice(diff) for _ in blocks) for _ in range(5000))
    check((sum(diff), draws[124], draws[4874]) == (1139, 1137, 1140))
    print('gateway slow runs by in-switch start (yes/no):', linked[True, True], '/',
          sum(linked[True, s] for s in (True, False)), linked[False, True], '/', linked[False, False])
    print('legit missed / 4800, switch and static:', sum(legit.values()), 0, dict(legit))
    print('refresh first timeout slot counts:', dict(refresh))
    print('contrast and nearest-rank block bootstrap CI, denominator 1200:', sum(diff), draws[124], draws[4874])
    for name, sample in timings.items():
        print('refresh ns min, nearest-rank p50, max:', name, min(sample), sorted(sample)[14], max(sample))
    expected = json.loads(z.read('main/metrics.json'))['bootstrap']['quantities']
    figure = []
    rng = random.Random(2026110101)
    samples = [[rng.choice(blocks) for _ in blocks] for _ in range(5000)]
    for label, cells in (('D_', contrast_cells), ('D_legit_with_probe_', legitimate_cells)):
        for method in METHODS:
            differences = {i:cells[i,method,'switch']-cells[i,method,'static'] for i in blocks}
            values = sorted(sum(differences[i] for i in sample) for sample in samples)
            numbers = sum(differences.values()), values[124], values[4874]
            row = expected[label+method]
            check([n/1200 for n in numbers] == [row['mean'],*row['ci95']])
            figure.append(numbers)
    return figure


if __name__ == '__main__':
    data = subprocess.check_output(['git', 'show', SOURCE], cwd=Path(__file__).parent)
    check(sha256(data).hexdigest() == PIN)
    with ZipFile(BytesIO(data)) as archive:
        print('figure 4 numerator, lower, upper / 1200:', recount(archive))
