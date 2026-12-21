"""Audit grant issuance, lookup and a paired review between two real fixture reads."""
from . import mandate_journal
from .serial_journal import _UUID, _require, _same


def verify(calls, journal, grants, mandates, *, early_lanes=None):
    """Preserve both raw journals. Only coordinator times can order events across hosts."""
    _require(type(grants) is list and type(mandates) is list and grants
             and len(grants) == len(mandates) and len(grants) % 12 == 0,
             'incomplete grant and review journals')
    projected, originals = [], []
    host = peer = 0
    for seq, (call, row) in enumerate(zip(grants, mandates), 1):
        _require(type(call) is dict and call.keys() == {'request', 'reply', 'sent_ns', 'arrived_ns'}
                 and type(row) is dict and type(call['request']) is dict,
                 'invalid grant or review envelope')
        sent, arrived, local = call['sent_ns'], call['arrived_ns'], row.get('local_ns')
        _require(all(type(t) is int and t > 0 for t in (sent, arrived, local))
                 and host <= sent <= arrived and peer <= local, 'review clock error')
        host, peer = arrived, local
        _require(type(row.get('seq')) is int and row['seq'] == seq, 'wrong original sequence number')
        _same(call['reply'], row, seq)
        if (seq - 1) % 6 < 4:
            # Drop the review pair only for the existing issue/lookup verifier.
            original = dict(row, seq=len(originals) + 1)
            originals.append(original)
            projected.append(dict(call, reply=original))

    counts = mandate_journal.verify(calls, journal, projected, originals, early_lanes=early_lanes)
    _require(counts['out_of_scope'] == 0, 'not all operations initially authorized')
    seen = {row[k] for rows in (journal, originals) for row in rows
            for k in ('session', 'task', 'operation', 'nonce', 'ticket') if k in row}
    revoked = 0
    for i in range(0, len(mandates), 6):
        start = 22 * (i // 12) + 10 * ((i // 6) % 2)
        before = start + (5 if early_lanes is None else 7)
        _require(calls[before]['arrived_ns'] < grants[i + 4]['sent_ns']
                 and grants[i + 5]['arrived_ns'] < calls[before + 1]['sent_ns'],
                 'both reviews must fall between the scheduled reads')
        statuses = []
        for lane in (0, 1):
            j = i + 4 + lane
            request, row = grants[j]['request'], mandates[j]
            nonce = request.get('nonce')
            _require(type(nonce) is str and _UUID.fullmatch(nonce) and nonce not in seen,
                     'invalid or repeated review nonce')
            seen.add(nonce)
            lookup = grants[j - 2]['request']
            expected = dict(lookup, op='review', nonce=nonce)
            _same(request, expected, j + 1)
            status = row.get('revoked')
            _require(type(status) is bool, 'expected explicit boolean review status')
            expected.update(scope=mandates[j - 2]['scope'], revoked=status, local_ns=row['local_ns'], seq=j + 1)
            _same(row, expected, j + 1)
            statuses.append(status)
        _require(sum(statuses) == 1, 'expected exactly one withdrawal per pair')
        revoked += sum(statuses)

    return {**{k: counts[k] for k in ('calls', 'sessions', 'tasks', 'operations', 'reads', 'issues', 'lookups')},
            'grant_calls': len(grants), 'reviews': counts['operations'],
            'revoked': revoked, 'retained': counts['operations'] - revoked}
