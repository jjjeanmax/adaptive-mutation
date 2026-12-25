"""Passive holder-side review of application before the first protected use.

Usage: python -E -B review157.py JOB SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS

The 151 observer and replay are unchanged. Only aggregates leave this verifier.
use_low brackets the use from below and use_high from above. Either may be null.
"""
import json
from io import BytesIO
import sys

import assure151 as base
from assure151 import clock, observer, original, require


FILES = (*base.FILES, 'applications')
TIMES = {'applied', 'use_low', 'use_high'}
STATUSES = ('before', 'late', 'uncertain')


def _applications(rows, answers, registry):
    """No new mask, caller, delivery, or request may be introduced here."""
    result = {}
    for row in rows:
        key = row['request']
        require(type(key) is str and key in answers and key not in result)
        ans = answers[key]
        require(row.keys() == ans.keys() | TIMES)
        require(all(type(row[k]) is type(v) and row[k] == v for k,v in ans.items()))
        require(all(row[k] == registry[key][k] for k in clock.COMMON))
        require(all(row[k] is None or clock._ns(row[k]) for k in TIMES))
        t, low, high = (row[k] for k in ('applied','use_low','use_high'))
        require(low is None or high is None or low <= high)
        require(t is None or t >= (row['arrival'] if row['arrival'] is not None else row['at']))
        result[key] = row
    return result


def timing(at, arrival, applied, low, high, ends, margin):
    """Return joint status and the separate comparison with first use.

    A receipt past the end precludes any timely application even if the
    application timestamp itself is missing. A lower bound is needed to
    prove earliness; an upper bound is needed to prove lateness.
    """
    latest = applied if applied is not None else arrival
    if latest is None:
        return 'uncertain', 'uncertain'
    ordered = arrival is not None and applied is not None and arrival + margin < applied
    use = 'uncertain'
    if high is not None and latest - margin >= high:
        use = 'late'
    elif ordered and low is not None and applied + margin < low:
        use = 'before'
    deadlines = (at + clock.LIMIT, *ends)
    if use == 'late' or any(t is not None and latest - margin >= t for t in deadlines):
        return 'late', use
    if use == 'before' and all(t is not None and applied + margin < t for t in deadlines):
        return 'before', use
    return 'uncertain', use


def _counts():
    return dict(before=0, late=0, uncertain=0, first_use_before=0, first_use_late=0,
                first_use_uncertain=0, late_without_applied=0)


def _thresholds(cells, complete):
    if not complete:
        return None
    require(set(cells)=={f'q{i}' for i in range(6)})
    return all(c['n'] > 0 and not c['unverified'] and
               5*c['timely_applied'] >= 4*c['n'] and 20*c['excluded'] <= c['n']
               for c in cells.values())


def audit(data, u):
    # First reproduce and verify the exact original run, including input
    # completion, all masks, registration, bindings and available lifetimes.
    previous = base.audit({k:data[k] for k in base.FILES}, u)
    return _application_counts(data, u, previous)


def _application_counts(data, u, previous):
    """Add the same deadlines to an already verified observation transcript."""
    masks, receipts, roster, spans = (original._rows(data[f]) for f in original.FILES)
    answers = {r['request']:r for r in original._join(masks,receipts)}
    registry = {r['request']:r for r in roster}
    uses = _applications(original._rows(data['applications']), answers, registry)
    index = clock._index(spans)
    # The validated stream alternates intake and closure. Never use a later
    # corroboration as the authority for a decision already made.
    expires = {}
    stream = BytesIO(data['stream'])
    for line, _ in zip(stream, stream, strict=True):
        for claim in observer.parse(line)['assignments']:
            expires.setdefault(claim['request'], []).append(observer.assignment(claim))

    phases = {name:dict(c, **_counts(), timely_applied=0)
              for name,c in previous['phases'].items()}
    totals = _counts()
    missing = dict(missing_record=len(roster)-len(uses),
                   missing_applied=0, missing_use_low=0, missing_use_high=0,
                   receipt_order_uncertain=0)
    margin = 2*u
    for key,row in registry.items():
        app = uses.get(key, {})
        for k in TIMES:
            missing['missing_'+k] += int(app.get(k) is None)
        ans = answers.get(key)
        if ans is None or not ans['bound'] or any(ans[k] != row[k] for k in clock.COMMON):
            continue
        interval = clock._resolve(index,row,row['at'],margin)
        end = interval[1] if interval else None
        proof, = expires[key]
        base.expiry(row,proof,margin)
        arrival,applied = ans['arrival'],app.get('applied')
        if arrival is not None and applied is not None and arrival + margin >= applied:
            missing['receipt_order_uncertain'] += 1
        state, use = timing(row['at'],arrival,applied,app.get('use_low'),app.get('use_high'),
                            (row['finish'],end,proof.expires,row['valid_until']),margin)
        counts = [totals]
        if interval:
            q = interval[0]
            c = phases[f'q{q}']
            counts.append(c)
            c['timely_applied'] += int(state=='before' and ans['mask']==1<<q)
        for counter in counts:
            counter[state] += 1
            counter['first_use_'+use] += 1
            counter['late_without_applied'] += int(state=='late' and applied is None)

    for c in (*phases.values(),dict(totals,n=len(roster),unverified=previous['unverified'])):
        for prefix in ('','first_use_'):
            require(sum(c[prefix+k] for k in STATUSES)+c['unverified'] == c['n'])
    require(all(c['timely_applied'] <= c['timely_with_lifetime'] for c in phases.values()))
    complete = (previous['numeric_thresholds_met'] is not None and
                not any(missing[k] for k in missing if k.startswith('missing_')))
    # Incomplete verification cannot return a positive overall verdict,
    # including via the original arrival-based field.
    return dict(previous, phases=phases, **totals, **missing, complete=complete,
                numeric_thresholds_met=_thresholds(phases,complete))


def review(job_path, pin, *paths):
    job = original._parse(original._pinned(job_path,pin))
    require(job.keys()==set(FILES)|{'uncertainty_ns','profile'} and job['profile']==base.PIN)
    data = {k:original._pinned(p,job[k]) for k,p in zip(FILES,paths,strict=True)}
    return audit(data,job['uncertainty_ns'])


def main(argv):
    if len(argv) != len(FILES)+2:
        print(__doc__,file=sys.stderr)
        return 2
    try:
        answer = review(*argv)
    except (ValueError,TypeError,KeyError,StopIteration,OSError,RecursionError,OverflowError,AttributeError):
        print('Invalid or incomplete observation.',file=sys.stderr)
        return 2
    print(json.dumps(answer,sort_keys=True,allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
