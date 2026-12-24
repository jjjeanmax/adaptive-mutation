"""Passive two-job attribution by committed debit order on one local clock.

The caller supplies a trusted, current batch registration, an independently
read recipient journal and the two workers' committed counter brackets.
The caller must revoke the batch on rollback, restart, reassignment, end of
use or any gap in writer coverage. Never infer intent from a debit.
"""
from .task_acceptance import Finding, number, text
from .task_capacity import AGE
from .task_continuation import ALL
from .task_demand_cut import _batch, _pair, reservation
from .task_source_agreement import SINGLE, SHARED, compatible


def commit_order(keys, units, lane, frame, *, generation, base, opened, tick):
    """Match two projections of a single, complete serialized debit interval.

    'base' is the last ordinal before this batch, known at enrollment.
    Worker entries are in registered task order. Journal entries are ordered
    by durable ordinal. The two projections contain no shared task ID.
    """
    if not (_batch(keys, units) and type(lane) is int and lane in (0, 1)
            and text(generation) and all(map(number, (base, opened, tick)))
            and type(frame) is dict and frame.keys() == {
                'generation', 'revision', 'complete', 'workers', 'journal', 'received'}
            and frame['generation'] == generation and frame['complete'] is True
            and type(frame['revision']) is int and frame['revision'] == 2):
        return Finding(None, 'unbound')
    received = frame['received']
    if not (number(received) and opened < received < tick < opened + AGE):
        return Finding(None, 'unavailable')
    workers, journal = frame['workers'], frame['journal']
    if not (_pair(workers) and _pair(journal)):
        return Finding(None, 'incomplete')
    ranks = []
    for key, entry in zip(keys, workers):
        if not (type(entry) is dict and entry.keys() == {'attempt', 'before', 'after', 'generation'}
                and entry['generation'] == generation
                and entry['attempt'] == key and number(entry['before'])
                and number(entry['after']) and entry['after'] == entry['before'] + 1):
            return Finding(None, 'worker_mismatch')
        ranks.append(entry['before'] - base)
    if sorted(ranks) != [0, 1]:
        return Finding(None, 'nonconsecutive')
    recipients = []
    for expected, entry in enumerate(journal, base + 1):
        if not (type(entry) is dict and entry.keys() == {'ordinal', 'unit', 'generation'}
                and entry['generation'] == generation
                and number(entry['ordinal']) and entry['ordinal'] == expected
                and text(entry['unit']) and entry['unit'] in units):
            return Finding(None, 'journal_mismatch')
        recipients.append(entry['unit'])
    if len(set(recipients)) != 2:
        return Finding(None, 'coverage')
    return Finding(recipients[ranks[lane]], 'conditional', opened + AGE)


def _dispatch(keys, units, lane, data, opened, tick):
    if (type(data) is dict and data.keys() == {'rows', 'received'}
            and number(data['received']) and opened < data['received'] < tick < opened + AGE
            and _pair(data['rows'])):
        pair = []
        for key, row in zip(keys, data['rows']):
            if not (type(row) is dict and row.keys() == {'attempt', 'revision', 'unit'}
                    and row['attempt'] == key and type(row['revision']) is int
                    and row['revision'] == 2 and text(row['unit']) and row['unit'] in units):
                return Finding(None, 'receipt_mismatch')
            pair.append(row['unit'])
        if pair[0] != pair[1]:
            return Finding(pair[lane], 'conditional', opened + AGE)
    return Finding(None, 'unavailable')


def recipient_sets(keys, units, lane, receipts, demand, order, *, generation, base, opened, tick):
    """Return conditional findings for two different predeclared fault models.

    Receipt and demand counters can share a dispatcher. The 'shared' variant
    allows both to be wrong together, or the order observation alone to be
    wrong. The 'single' variant assumes at most one incorrect channel.
    Neither model protects against a common fault spanning all three.
    """
    if not (_batch(keys, units) and type(lane) is int and lane in (0, 1)
            and text(generation) and all(map(number, (opened, base, tick)))
            and opened < tick < opened + AGE):
        return {k: Finding(None, 'unbound') for k in ('receipt','demand','order','single','shared')}
    receipt = _dispatch(keys, units, lane, receipts, opened, tick)
    change = reservation(keys, units, lane, demand, tick=tick)
    if change.unit is not None and demand['samples'][0][0] != opened:
        change = Finding(None, 'wrong_interval')
    rank = commit_order(keys, units, lane, order, generation=generation,
                        base=base, opened=opened, tick=tick)
    sources = dict(receipt=receipt, charge=change, revision=rank)
    return dict(receipt=receipt, demand=change, order=rank,
                single=compatible(units, sources, SINGLE, at=tick),
                shared=compatible(units, sources, SHARED, at=tick))


def exercise_set(finding, units, target, candidates, *, at, exercise=False):
    """Explicit exercise codebook only. No output grants a protective action."""
    if not (exercise is True and number(at) and _pair(units) and all(map(text, units))
            and units[0] != units[1] and text(target) and target in units
            and type(candidates) in (set, frozenset) and candidates
            and candidates <= set(ALL[1:]) and type(finding) is Finding):
        return frozenset(ALL)
    if (finding.status != 'conditional' or finding.unit not in units
            or not number(finding.valid_until) or at >= finding.valid_until):
        return frozenset({'q0'} | candidates)
    return frozenset({'q0'} if finding.unit == target else candidates)
