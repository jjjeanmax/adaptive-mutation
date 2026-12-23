"""Passive recount of article 1, GitHub run 51331828409. No archive extraction.

Pass the directory containing evidence.zip and transitions.json. The latter is
a descriptive analysis supplied by Claude after collection. It is read only
after independently counting planned slots in the sealed primary logs.
"""
import json
import sys
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile


def check(ok, *detail):
    if not ok:
        raise ValueError(detail)


def recount(z):
    sums = json.loads(z.read('main/SHA256SUMS.json'))
    check(len(sums) == 3364 and len(set(z.namelist())) == len(z.namelist()))
    for name, pin in sums.items():
        check(sha256(z.read('main/' + name)).hexdigest() == pin, name)
    plan = json.loads(z.read('main/plan.json'))
    check(len(plan) == len({row['run_id'] for row in plan}) == 240)
    buckets = defaultdict(Counter)
    for row in plan:
        prefix = 'main/runs/' + row['run_id'] + '/'
        run = json.loads(z.read(prefix + 'run.json'))
        check(run['assignment'] == row)
        change = run['intervention']
        if row['mode'] == 'static':
            start = end = change['actual_start_mono_ns']
        else:
            check(row['mode'] == 'switch')
            start = change['commands'][0]['start_mono_ns']
            end = change['commands'][-1]['end_mono_ns']
            check(start < end)
        for who in ('probe', 'legit'):
            key = '/'.join([row['strategy'], row['mode'], who])
            s = buckets[key]
            s['runs'] += 1
            data = z.read(prefix + who + '.jsonl').splitlines()
            slots = [t for t in map(json.loads, data) if t['type'] == 'slot']
            check(len(slots) == 60 and {t['slot'] for t in slots} == set(range(60)))
            affected = late = False
            for t in slots:
                check(t['run_id'] == row['run_id'] and t['role'] == who)
                s['moments'] += 1
                if not 10_000_000_000 <= t['scheduled_offset_ns'] < 30_000_000_000:
                    continue
                s['window_moments'] += 1
                if t['outcome'] == 'ok':
                    continue
                affected = True
                s['window_not_ok'] += 1
                skipped = t['start_mono_ns'] is None
                check(skipped == (t['end_mono_ns'] is None))
                a = t['scheduled_mono_ns'] if skipped else t['start_mono_ns']
                b = t['scheduled_mono_ns'] if skipped else t['end_mono_ns']
                if b < start:
                    window = 'pre'
                elif a <= end:
                    window = 'overlap'
                elif a - end <= 1_000_000_000:
                    window = 'start_within_1s_after_end'
                else:
                    window = 'later'
                    late = True
                s['window_not_ok_' + window] += 1
                s['skipped' if skipped else 'started'] += 1
                if window == 'later':
                    s['skipped_later' if skipped else 'started_later'] += 1
            s['affected'] += affected
            s['runs_with_later'] += late
    check(len(buckets) == 16)
    return buckets


def verify(folder):
    archive = folder / 'evidence.zip'
    check(sha256(archive.read_bytes()).hexdigest() ==
          '4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255')
    with ZipFile(archive) as z:
        counts = recount(z)
    report = json.loads((folder / 'transitions.json').read_bytes())['conditions']
    check(set(counts) == set(report))
    for k, s in counts.items():
        check(s['runs'] == 30 and s['window_moments'] == 1200)
        for field in ('runs', 'moments', 'window_moments', 'window_not_ok',
                      'window_not_ok_overlap', 'window_not_ok_later', 'runs_with_later',
                      'window_not_ok_start_within_1s_after_end', 'window_not_ok_pre'):
            check(report[k][field] == s[field], k, field)
    for group in ('static/legit', 'switch/legit', 'static/probe', 'switch/probe',
                  'cached_ip/switch/probe'):
        print(group, dict(sum((s for k, s in counts.items() if k.endswith(group)), Counter())))


if __name__ == '__main__':
    verify(Path(sys.argv[1]))
