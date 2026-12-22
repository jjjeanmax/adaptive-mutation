"""Two-stage service guard for the paired, single-change pilot.

Subset of article 4 r07/r08 numerical feasibility and article 5 revalidation.
The caller supplies a scope-bound action and two readings for the same task.
Version covers its configuration and task identity. The error budget and
measured baseline may evolve and are checked at both readings. Age always
refers to the original decision. Validity is supplied by the caller.

One interrupted operation and 10 ms of additional latency are design
assumptions to audit against actual service records. No calibration, CPU
or readiness bound, ranking, reservation or execution is performed here.
The receiver must still check its authoritative state at the atomic write.
"""

MAX_AGE_NS = 250_000_000
LATENCY_LIMIT_NS = 100_000_000
EXTRA_LATENCY_NS = 10_000_000
ERROR_BOUND = 1
CHANGE_BUDGET = 1

_COUNTS = ('version', 'remaining', 'spent', 'age_ns', 'latency_ns')
_FIELDS = frozenset((*_COUNTS, 'active', 'valid'))


def _failure(row):
    if (type(row) is not dict or row.keys() != _FIELDS
            or any(type(row[k]) is not int or row[k] < 0 for k in _COUNTS)
            or type(row['active']) is not bool or type(row['valid']) is not bool):
        return 'invalid'
    if not row['valid']:
        return 'untrusted'
    if not row['active']:
        return 'inactive'
    if row['age_ns'] >= MAX_AGE_NS:
        return 'expired'
    if row['spent'] >= CHANGE_BUDGET:
        return 'spent'
    if row['remaining'] < ERROR_BOUND:
        return 'remaining'
    if row['latency_ns'] + EXTRA_LATENCY_NS > LATENCY_LIMIT_NS:
        return 'latency'
    return None


def decide(candidate, snapshot, current):
    """Return a held or provisionally admitted action without changing either row."""
    if type(candidate) is not str or candidate not in ('a0', 'aE', 'aS'):
        return dict(action='a0', reason='invalid_candidate')
    if candidate == 'a0':
        return dict(action='a0', reason='hold')
    for stage, row in (('snapshot', snapshot), ('current', current)):
        reason = _failure(row)
        if reason:
            return dict(action='a0', reason=stage + '_' + reason)
    if current['version'] != snapshot['version']:
        return dict(action='a0', reason='version_changed')
    if current['age_ns'] < snapshot['age_ns']:
        return dict(action='a0', reason='clock_regressed')
    return dict(action=candidate, reason='admitted')
