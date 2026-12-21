"""Audit independent fixture reads, two task-state snapshots and paired permission reviews."""
from . import mandate_journal
from .serial_journal import _UUID, _require, _same


def _project(calls, records, positions):
    """Check original envelopes and clocks before renumbering a separate copy for replay."""
    host = peer = 0
    kept, replies = [], []
    for i, (call, row) in enumerate(zip(calls, records)):
        _require(type(call) is dict and call.keys() == {'request', 'reply', 'sent_ns', 'arrived_ns'}
                 and type(call['request']) is dict and type(row) is dict, 'invalid original envelope')
        sent, arrived, local = call['sent_ns'], call['arrived_ns'], row.get('local_ns')
        _require(all(type(t) is int and t > 0 for t in (sent, arrived, local))
                 and host <= sent <= arrived and peer <= local, 'original clock error')
        host, peer = arrived, local
        _require(type(row.get('seq')) is int and row['seq'] == i + 1, 'wrong original sequence number')
        _same(call['reply'], row, i + 1)
        if i not in positions:
            renumbered = dict(row, seq=len(replies) + 1)
            replies.append(renumbered)
            kept.append(dict(call, reply=renumbered))
    return kept, replies


def verify(calls, journal, grants, mandates, *, stages):
    """Use only the coordinator's timestamps to compare the two channels."""
    _require(type(stages) in (tuple, list) and stages and len(stages) % 2 == 0,
             'two stages per session required')
    _require(all(type(rows) is list and len(rows) == width * len(stages)
                 for rows, width in ((calls, 15), (journal, 15), (grants, 6), (mandates, 6))),
             'incomplete service or permission journals')
    snapshots, lanes, probes = {}, [], []
    for i, plan in enumerate(stages):
        _require(type(plan) in (tuple, list) and len(plan) == 2 and plan[0] in ('before', 'between', 'running')
                 and type(plan[1]) is int and plan[1] in (0, 1), 'invalid probe plan')
        stage, early = plan
        base = 30 * (i // 2) + 14 * (i % 2)
        probe = base + (8 if stage == 'before' else 6)
        inspect = base + (8 if stage == 'running' else 10)
        probes.append(probe)
        lanes.append(0 if stage == 'running' else early)
        for lane in (0, 1):
            snapshots[probe + lane] = ('probe', base + lane, 3 if lane == early and stage == 'before' else 1)
            snapshots[inspect + lane] = ('inspect', base + lane, 3 if lane == early and stage != 'running' else 1)

    service, replies = _project(calls, journal, snapshots)
    reviews = {i for i in range(len(grants)) if i % 6 >= 4}
    requests, approved = _project(grants, mandates, reviews)
    # Includes serial_journal.verify on every real read, original token and fixture hash.
    counts = mandate_journal.verify(service, replies, requests, approved, early_lanes=lanes)
    _require(counts['out_of_scope'] == 0, 'not all operations initially authorized')
    seen = {row[k] for rows in (replies, approved) for row in rows
            for k in ('session', 'task', 'operation', 'nonce', 'ticket') if k in row}

    def fresh(request):
        nonce = request.get('nonce')
        _require(type(nonce) is str and _UUID.fullmatch(nonce) and nonce not in seen,
                 'invalid or repeated snapshot or review nonce')
        seen.add(nonce)
        return nonce

    for j, (action, begin, parts) in snapshots.items():
        state = journal[begin]
        req, row = calls[j]['request'], journal[j]
        expected = dict(op=action, task=state['task'], session=state['session'], nonce=fresh(req))
        _same(req, expected, j + 1)
        expected.update(operation=state['operation'], resource=state['resource'], version=state['version'],
                        parts=parts, local_ns=row['local_ns'], seq=j + 1)
        _same(row, expected, j + 1)

    revoked = 0
    for i, probe in enumerate(probes):
        review = i * 6 + 4
        _require(calls[probe + 1]['arrived_ns'] < grants[review]['sent_ns']
                 and grants[review + 1]['arrived_ns'] < calls[probe + 2]['sent_ns'],
                 'both reviews must follow both probes and precede the next service call')
        statuses = []
        for j in (review, review + 1):
            req, row = grants[j]['request'], mandates[j]
            expected = dict(grants[j-2]['request'], op='review', nonce=fresh(req))
            _same(req, expected, j + 1)
            status = row.get('revoked')
            _require(type(status) is bool, 'expected explicit boolean review status')
            expected.update(scope=mandates[j-2]['scope'], revoked=status, local_ns=row['local_ns'], seq=j + 1)
            _same(row, expected, j + 1)
            statuses.append(status)
        _require(sum(statuses) == 1, 'expected exactly one withdrawal per pair')
        revoked += 1

    return {**{k: counts[k] for k in ('sessions', 'tasks', 'operations', 'reads', 'issues', 'lookups')},
            'calls': len(calls), 'probes': counts['operations'], 'inspections': counts['operations'],
            'grant_calls': len(grants), 'reviews': counts['operations'],
            'revoked': revoked, 'retained': counts['operations'] - revoked}
