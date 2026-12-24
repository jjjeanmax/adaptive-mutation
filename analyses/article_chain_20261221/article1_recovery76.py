"""Cross-check Claude 11 using the sealed per-slot client records and no imported analysis."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
import subprocess
from zipfile import ZipFile

from verify_article1_v2_73 import PIN, SOURCE, check

REVIEW = 'c1f009357137eea4c9153822e00a7b032915a24c'
DESIGN = 'acddf10483b00c85c8d98d0a24ac01d5956b406e'
PATH = 'analyses/claude_validation/article1/evidence/main_51331828409/'


def blob(revision, path):
    return subprocess.check_output(['git', 'show', revision + ':' + path])


def observations(z):
    phases = {}
    counts = Counter()
    seen = set()
    for r in json.loads(z.read('main/plan.json')):
        name = r['run_id']
        root = 'main/runs/' + name + '/'
        run = json.loads(z.read(root+'run.json'))
        check(run['assignment'] == r and name not in seen)
        seen.add(name)
        t0, change = run['t0_mono_ns'], run['intervention']
        commands = change['commands']
        check(change['requested_mono_ns'] == t0+10**10)
        if r['mode'] == 'switch':
            check(len(commands) == 3)
            a, b = commands[0]['start_mono_ns'], commands[-1]['end_mono_ns']
        else:
            check(not commands)
            a = b = change['actual_start_mono_ns']
        for who in ('probe', 'legit'):
            slots = sorted((s for s in map(json.loads, z.read(root+who+'.jsonl').splitlines())
                            if s['type'] == 'slot'), key=lambda s: s['slot'])
            check([s['slot'] for s in slots] == list(range(60)))
            phi = phases.setdefault((r['block'], who), slots[0]['scheduled_mono_ns'] - t0)
            check(0 <= phi < 500_000_000)
            prev = -1
            bad = {}
            served = []
            for s in slots:
                k = s['slot']
                planned = t0 + phi + k*500_000_000
                deadline = planned + 800_000_000
                start, end = s['start_mono_ns'], s['end_mono_ns']
                check(s['scheduled_mono_ns'] == planned and s['deadline_mono_ns'] == deadline)
                counts[s['outcome']] += 1
                late = s['decided_mono_ns'] - planned
                counts['ties'] += int(prev == planned or late == 50_000_000 or end == deadline)
                if prev > planned:
                    check(not s['admitted'] and s['outcome'] == 'skipped_busy' and start is end is None)
                else:
                    check(late <= 50_000_000 and s['decided_mono_ns'] < t0 + 30*10**9)
                    check(s['admitted'] and planned <= start <= end)
                    prev = end
                if s['outcome'] == 'ok':
                    check(s['http_status'] == 200 and end < deadline and s['responder_instance'] in ('A','B'))
                    served.append(k)
                elif (when := planned if end is None else end) >= a:
                    bad[k] = when
            n_ok = sum(k >= 20 for k in served)
            first = min(bad, default=None)
            if first is not None:
                counts['other_order'] += int(first != min(bad, key=bad.get))
            next_ok = min((k for k in served if first is not None and k > first), default=None)
            status = 'no_disruption' if first is None else 'recovered' if next_ok is not None else 'censored'
            row = dict(status=status, first_fail_slot=first, recovery_slot=next_ok,
                       served=n_ok, lost=40-n_ok, T_b_ns=None, T_e_ns=None, T_f_ns=None,
                       lower_b_ns=None, lower_e_ns=None, lower_f_ns=None)
            if first is not None:
                fail = slots[first]
                f = fail['start_mono_ns'] if fail['admitted'] else fail['scheduled_mono_ns']
                until = slots[next_ok]['end_mono_ns'] if next_ok is not None else t0 + 30*10**9
                for field, stamp in zip('bfe', (b, f, fail['end_mono_ns'])):
                    if stamp is not None:
                        row[('T_' if next_ok is not None else 'lower_') + field + '_ns'] = until - stamp
            yield (name, who), row
    check(len(seen) == 240 and len(phases) == 60 and counts['ties'] == 0)
    print('client slots and alternative ordering', dict(counts))


def main():
    raw = subprocess.check_output(['git', 'show', SOURCE])
    check(sha256(raw).hexdigest() == PIN)
    with ZipFile(BytesIO(raw)) as z:
        source = json.loads(z.read('source_snapshot.json'))
        check(len(source['files']) == 11)
        check(all(sha256(blob(rev, p)).hexdigest() == d
                  for rev in (source['git_commit_env'], REVIEW) for p, d in source['files'].items()))
        check(blob(DESIGN, 'experiments/adaptive-mtd-lab-v01/ARTICLE1_FINAL_PROTOCOL.json')
              == z.read('main/protocol.json'))
        pre = json.loads(z.read('preflight.json'))['checks']
        print('uncertainty_ns', [pre['clock_'+k]['result']['uncertainty_ns'] for k in ('probe','legit')])
        data = dict(observations(z))
        measures = json.loads(z.read('main/metrics.json'))['runs']
    # Unblind only after constructing the full local result.
    reference = json.loads(blob(REVIEW, PATH+'pairs120.json'))
    rows = {(r['run_id'], r['client']): r for r in reference['rows']}
    check(len(reference['rows']) == len(rows) == len(data) == 480 and data.keys() == rows.keys())
    losses, groups = {}, defaultdict(Counter)
    for (name, role), row in data.items():
        ref = rows[name, role]
        check(all(ref[k] == v for k, v in row.items()))
        original = measures[name][role]
        check(original['L'] == row['lost']/40 and original['n_ok'] == row['served'])
        rec = original['recovery']
        check((rec['status'], rec['first_not_ok_slot'], rec['first_ok_after_slot'])
              == (row['status'], row['first_fail_slot'], row['recovery_slot']))
        for key, field in [('T_b_ns', 'T_recovery_ms'), ('T_f_ns', 'T_after_failure_ms'),
                           ('lower_b_ns', 'censored_T_recovery_lower_bound_ms'),
                           ('lower_f_ns', 'censored_T_after_failure_lower_bound_ms')]:
            check(rec[field] == (None if row[key] is None else row[key]/1e6))
        key = (ref['block'], ref['strategy'], role, ref['mode'])
        check(key not in losses)
        losses[key] = row['lost']
        if ref['mode'] == 'switch':
            groups[key[1:3]][row['status']] += 1
            groups[key[1:3]]['T_e'] += int(row['T_e_ns'] is not None)
    pairs = {(r['block'], r['strategy'], r['client']): r for r in reference['pairs']}
    check(len(pairs) == len(reference['pairs']) == 240)
    for key, pair in pairs.items():
        x, y = losses[key+('static',)], losses[key+('switch',)]
        check((x, y, y-x) == (pair['lost_static'], pair['lost_switch'], pair['D_numerator_of_40']))
    print('verified', len(data), 'streams,', len(pairs), 'client comparisons')
    for key in sorted(groups):
        print(*key, dict(groups[key]))
    # Post hoc, compare streams in the very same run and keep ties.
    for method in sorted({key[0] for key in groups}):
        diff = [losses[b, method, 'legit', 'switch'] - losses[b, method, 'probe', 'switch']
                for b in range(1, 31)]
        print(method, 'more/equal/fewer missed by legit', sum(d > 0 for d in diff),
              diff.count(0), sum(d < 0 for d in diff))


if __name__ == '__main__':
    main()
