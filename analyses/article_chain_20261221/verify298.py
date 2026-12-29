"""Independent offline check of the 32 paired observations; standard library only."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
MS = 1_000_000
LIMIT = 250 * MS
EXPIRY = 200 * MS + LIMIT
VALUE = sum(x**2 for x in range(1, 65537)) + sum(bytes(range(256)) * 12)
REGISTER = 'efc024253277a972011ae18cc663007d883ed6ca05d6259ed298f09dc51af728'


def check(ok, where):
    if not ok:
        raise ValueError(where)


def unique(items):
    result = dict(items)
    check(len(items) == len(result), 'duplicate JSON key')
    return result


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def check_pins(data):
    names = ('PLAN298.md SPEC298.md live298.py job298.py worker298.py '
             'pilot132.py live96.py score298.py').split()
    files = [HERE / name for name in names]
    files += [LAB / 'phase_task_completion.py', LAB / 'phase_task_tree.py',
              LAB / 'tests/test_phase_task_tree.py']
    check(data['pins'] == {p.name: digest(p) for p in files}, 'source hashes')


def schedule():
    # The low two bits select depth/masking, bit 2 selects the exit code.
    rng = Random(298)
    rows = [[None, None] for _ in range(32)]
    for tier in (0, 1):
        ids = list(range(32))
        rng.shuffle(ids)
        for i, x in enumerate(ids):
            rows[i][tier ^ (i % 2)] = [x % 4, tier * 320, 7 * ((x // 4) % 2)]
    return rows


def ints(seq):
    return all(type(x) is int and x >= 0 for x in seq)


def validate_worker(w, plan, release, where):
    kind, lag, code = plan
    fields = 'begin compute declared done dropped empty exit join root root_exit value'.split()
    check(set(w) == set(fields + ['payload', 'census']) and ints(w[f] for f in fields), where)
    check(w['value'] == VALUE and w['exit'] == w['declared'] == code
          and w['root_exit'] == (code if kind == 0 else 0), where + ' arithmetic/exit')
    check(release <= w['begin'] <= w['compute'] < w['done'] <= w['join']
          and release <= w['root'], where + ' work clock')
    check(w['compute'] - w['begin'] >= lag * MS, where + ' pause')
    check(bool(w['dropped']) == (kind == 3), where + ' loss')
    # No PID or handle is archived. Verify consistency of all count changes
    # and final population, not an independent proof of IsProcessInJob.
    expected = 1 + (0, 1, 2, 1)[kind]
    prev_t, created, exited = release, 1, 0
    check(bool(w['census']), where + ' missing census')
    for index, (t, total, active) in enumerate(w['census']):
        check(ints((t, total, active)) and prev_t <= t and created <= total <= expected
              and exited <= total - active and created > exited, where + ' census')
        check(not index or (total, total - active) != (created, exited), where + ' duplicate')
        prev_t, created, exited = t, total, total - active
    check(created == exited == expected and prev_t == w['empty']
          and w['done'] <= prev_t, where + ' final count')


def validate_pair(i, record, plans):
    where = f'pair {i}'
    check(set(record) == {'plan', 'base', 'release', 'rx', 'workers'}
          and record['plan'] == plans and all(ints(p) for p in record['plan'])
          and len(record['workers']) == len(record['base']) == 2, where + ' layout')
    release = record['release']
    check(ints([release]) and release >= LIMIT, where + ' snapshot')
    prev = 0
    for b, ms in enumerate((25, 90, 150)):
        for k in (i % 2, 1 - i % 2):
            events = record['workers'][k]['payload']
            check(len(events) == 3, where + ' blocks')
            e = events[b]
            check(set(e) == {'bytes', 'occurred_ns', 'received_ns'} and ints(e.values())
                  and e['bytes'] == 1024 and max(prev, ms * MS) <= e['occurred_ns']
                  <= e['received_ns'] < LIMIT, where + ' payload order')
            prev = e['received_ns']
    consumer = release
    for side, w in enumerate(record['workers']):
        validate_worker(w, plans[side], release, where + f' side {side}')
        mask, label, seen = record['base'][side]
        check(ints((mask, seen)) and 0 < mask < 64 and seen >= consumer, where + ' base')
        if label is not None:
            check(mask.bit_count() == 1 and label == ('quiet' if mask == 1 else 'active')
                  and seen < EXPIRY, where + ' label')
        consumer = seen
    producer = release
    pending = {(k, method) for k in range(2) for method in ('group', 'root')}
    for k, method, source, issue, at, checked, end, status in record['rx']:
        check(ints((k, source, issue, at, checked, end)) and (k, method) in pending,
              where + ' repeated or foreign receipt')
        pending.remove((k, method))
        check(producer <= source <= issue <= at <= checked <= end and consumer <= at
              and status == ('retired' if checked > at else 'coincident'), where + ' receipt')
        producer, consumer = issue, end
        w = record['workers'][k]
        if method == 'root':
            check(source == w['root'], where + ' root signal')
        elif plans[k][0] == 3:
            check(source - w['empty'] >= 50 * MS, where + ' loss interval')
        else:
            check(source == w['empty'], where + ' group signal')
    check(not pending, where + ' missing receipt')


def stats(ns):
    v = sorted(ns)
    n = len(v)
    check(n == 64, 'missing observation in distribution')
    return dict(min=v[0], median=(v[n // 2 - 1] + v[n // 2]) / 2,
                p95=v[(95 * n + 99) // 100 - 1], max=v[-1])


def observations(data):
    check(set(data) == {'rows', 'pins'} and len(data['rows']) == 32, 'incomplete register')
    for i, plan in enumerate(schedule()):
        record = data['rows'][i]
        validate_pair(i, record, plan)
        for k, (kind, pause, code) in enumerate(plan):
            work = record['workers'][k]
            _, label, seen = record['base'][k]
            done, join = work['done'], work['join']
            tags = ('all', f'kind_{kind}', f'pause_{pause}', f'code_{code}',
                    f'side_{k}', 'direct' if kind == 0 else 'delegated')
            timer = work['payload'][2]['received_ns'] + LIMIT - done
            yield tags, 'timer', dict(n=1, early=timer < 0, equal=timer == 0,
                                      strict=0 < timer < LIMIT, late=timer >= LIMIT), {}
            for side, method, *times, status in record['rx']:
                if side != k:
                    continue
                source, issue, _, _, end = times
                elapsed = end - done
                chain = [done, *times, done + LIMIT]
                strict = all(a < b for a, b in zip(chain, chain[1:]))
                live = label is not None and seen < done and end < EXPIRY
                results = dict(n=1, early=elapsed < 0, late=elapsed >= LIMIT,
                               strict=strict, unresolved=0 <= elapsed < LIMIT and not strict,
                               before_compute=end < work['compute'], issued_before_done=issue < done,
                               joined_before=join < end, overlap=done <= end <= join,
                               retired_in_lifetime=strict and live, expired=end >= EXPIRY,
                               seen_before_done=seen < done, label=label is not None, quiet=label == 'quiet')
                times_ns = dict(registration_from_work=elapsed, registration_from_issue=end - issue,
                                exit_upper_from_work=join - done, first_empty_from_work=work['empty'] - done)
                yield tags, method, results, times_ns


def verify(data, score):
    check_pins(data)
    counts, ns = defaultdict(Counter), defaultdict(list)
    gaps = defaultdict(list)
    for tags, method, measures, delays in observations(data):
        for tag in tags:
            for name, value in measures.items():
                counts[tag + '/' + method][name] += int(value)
        for name, delay in delays.items():
            ns[method + '/' + name].append(delay)
        if delays:
            gaps[method + '_minus_join'].append(
                delays['registration_from_work'] - delays['exit_upper_from_work'])
            if method == 'group':
                gaps['empty_minus_join'].append(
                    delays['first_empty_from_work'] - delays['exit_upper_from_work'])
    check(len(counts) == 39 and len(ns) == 8, 'incomplete grouping')
    for key, c in counts.items():
        check(c['n'] == c['early'] + c['strict'] + c['late'] + c.get('equal', c.get('unresolved')),
              key + ' incomplete partition')
    # Compare every leaf and key, including explicit zeros. Counter equality
    # alone would silently accept omissions of zero-valued fields.
    expected = dict(counts={k: dict(v) for k, v in counts.items()},
                    ns={k: stats(v) for k, v in ns.items()},
                    corporate=None, phase_gain=None, pin=REGISTER)
    check(json.dumps(expected, sort_keys=True) == json.dumps(score, sort_keys=True),
          'score differs or omits fields')
    for tag in ('all', 'pause_0', 'pause_320'):
        for method in ('group', 'root', 'timer'):
            key = tag + '/' + method
            print(key, dict(counts[key]))
    for key, values in gaps.items():
        print(key, 'ns', stats(values), 'negative', sum(x < 0 for x in values),
              'ties', values.count(0))
    print('OK 32 pairs, 64 tasks, 128 receipts, 39 rows and 8 distributions')


if __name__ == '__main__':
    path = HERE / 'records298.json'
    check(digest(path) == REGISTER, 'register hash')
    verify(read(path), read(HERE / 'score298.json'))
