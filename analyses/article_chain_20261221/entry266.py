"""Reconcile elapsed-time bounds with 265D. No new work or predictions."""
from collections import Counter
import json
from pathlib import Path
import sys

import score265d as s

DEST = Path(__file__).with_suffix('.json')
NAMES = ('work', 'issue', 'joint', 'return', 'read', 'record')


def observation(row, previous, q, tied):
    a1, a2, l, r, _, work, _, ready, issue, _, _, returned, received, _, done, _, \
        _, _, _, mask, _, chosen, hit = row
    own = min(a1, a2, l, r, ready, s.run.LIMIT)
    cut = min(own, previous)
    truth = 1 << q
    ok = mask == truth
    read = bool(hit and issue < received < cut)
    recorded = read and work < done < cut and chosen == truth
    # A worker can see the shared value before the sender regains control.
    # The return condition is separate, never a prerequisite for read/record.
    waited = max(work, returned) < cut
    stages = (work < cut, issue < cut, max(work, issue) < cut,
              waited, read, recorded)
    s.check(not recorded or read)
    s.check(not (read or waited) or stages[2])
    out = Counter(n=1, correct=int(ok), excluded=int(not truth & mask),
                  used_excluded=int(not truth & chosen), missed=int(not hit),
                  issue_tie=int(ok and issue == cut), work_tie=int(ok and work == cut),
                  simultaneous=int(ok and hit and received == returned),
                  before_return=int(ok and hit and received < returned),
                  read_without_return=int(ok and read and not waited),
                  return_without_read=int(ok and waited and not read),
                  record_without_return=int(ok and recorded and not waited),
                  late_issue_only_prior=int(ok and cut <= issue < own),
                  late_issue_work_late=int(ok and min(issue, work) >= cut),
                  late_issue_single=int(ok and issue >= cut and not tied))
    for k, condition in zip(NAMES, stages, strict=True):
        out[k] = int(ok and condition)
    return out, work - cut, issue - cut


def summarize(rows, limits, refs, cells):
    times = Counter(r[0] for r in refs)
    parts = [Counter() for _ in range(6)]
    margins = [dict(work=[], issue=[]) for _ in range(6)]
    for row, lim, ref in zip(rows, limits, refs, strict=True):
        q = ref[3]
        counts, work, issue = observation(row, lim, q, times[ref[0]] > 1)
        parts[q].update(counts)
        if counts['correct']:
            margins[q]['work'].append(work)
            margins[q]['issue'].append(issue)
    for c, old, vectors in zip(parts, cells, margins, strict=True):
        for field, column in (('n','n'), ('correct','correct'), ('record','strict'),
                              ('excluded','excluded'), ('used_excluded','accepted_excluded')):
            s.check(c[field] == old[column])
        c['required'] = (4*c['n']+4)//5
        c['max_exclusions'] = c['n']//20
        for name in ('work', 'issue'):
            candidates = sorted(vectors[name])
            # At the critical position equality is a miss. If the threshold
            # cannot be reached even with zero delay there is no such value.
            if len(candidates) >= c['required']:
                c[name + '_critical_minus_limit_ns'] = candidates[c['required']-1]
                s.check((c[name + '_critical_minus_limit_ns'] < 0)
                        == (c[name] >= c['required']))
        for k in NAMES:
            s.check(0 <= c[k] <= c['correct'])
            c[k + '_late'] = c['correct'] - c[k]
            c[k + '_deficit'] = max(0, c['required'] - c[k])
            c[k + '_failed'] = int(c[k] < c['required']
                                    or max(c['excluded'], c['used_excluded']) > c['max_exclusions'])
    return parts


def report(root):
    old = json.loads(s.DEST.read_bytes())
    stages = s.HERE/'stages265d.json'
    saved = json.loads(stages.read_bytes())
    s.check(old['seal'] == s.LOCK == saved['seal'])
    s.check(saved['summary'] == s.a.c.digest(s.DEST))
    batches = iter(s.batches())
    result = {}
    for i, rec in enumerate(s.a.ARCH.m.source(root)):
        refs = s.reference(rec)
        for mode in s.MODES:
            for size in s.trial.SIZES:
                ii, m, k, rows, _, limits = next(batches)
                s.check((i, mode, size) == (ii, m, k))
                if {row[3] for row in refs} != set(range(6)):
                    continue
                key = f'{mode}/{size}'
                pieces = summarize(rows, limits, refs, old['runs'][key][i])
                buckets = result.setdefault(key, dict(all=Counter(), runs={}, passed=Counter()))
                buckets['runs'][str(i)] = pieces
                for c in pieces:
                    buckets['all'].update({k: v for k, v in c.items()
                                           if not k.endswith('_ns') and k != 'max_exclusions'})
                for step in NAMES:
                    buckets['passed'][step] += int(all(not c[step + '_failed'] for c in pieces))
    s.check(next(batches, None) is None and len(result) == 4)
    for key, buckets in result.items():
        counts = buckets['all']
        s.check((len(buckets['runs']), counts['n'], counts['required']) == (4, 2311, 1857))
        s.check(buckets['passed']['record'] == old['full_pass'][key]['strict'])
        for k, label in (('issue','issued'), ('joint','started'), ('read','received'),
                         ('record','done')):
            s.check(counts[k] == saved['results'][key][label + '_right'])
    return dict(results=result, seal=s.LOCK, method=s.a.c.digest(Path(__file__)),
                plan=s.a.c.digest(s.HERE/'PLAN266.md'), summary=s.a.c.digest(s.DEST),
                stages=s.a.c.digest(stages), retrospective=True, corporate=None)


if __name__ == '__main__':
    s.check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(s.t.verify_or_write(DEST, report(Path(sys.argv[1])), len(sys.argv) == 3))
