"""Audit paired confirmation of previously recorded reviews after service inspection."""
from . import probe_journal
from .serial_journal import _UUID, _require, _same


def verify(calls, journal, grants, mandates, *, stages):
    """Check original envelopes before replaying a projection without confirmations."""
    _require(type(stages) in (tuple, list) and stages and type(grants) is list and type(mandates) is list
             and len(grants) == len(mandates) == 8 * len(stages), 'incomplete confirmation journals')
    confirmations = {j for j in range(len(grants)) if j % 8 >= 6}
    projected, originals = probe_journal._project(grants, mandates, confirmations)
    counts = probe_journal.verify(calls, journal, projected, originals, stages=stages)
    seen = {row[k] for rows in (journal, originals) for row in rows
            for k in ('session', 'task', 'operation', 'nonce', 'ticket') if k in row}

    # The probe verifier established both inspect calls for every pair in service order.
    inspections = [j for j, row in enumerate(journal) if row['op'] == 'inspect']
    _require(len(inspections) == len(confirmations), 'unmatched inspection count')
    for pair, last in enumerate(inspections[1::2]):
        first = 8 * pair + 6
        _require(calls[last]['arrived_ns'] < grants[first]['sent_ns']
                 and grants[first + 1]['arrived_ns'] < calls[last + 1]['sent_ns'],
                 'both confirmations must follow both inspections and precede the next service call')
        for j in (first, first + 1):
            req, row = grants[j]['request'], mandates[j]
            nonce = req.get('nonce')
            _require(type(nonce) is str and _UUID.fullmatch(nonce) and nonce not in seen,
                     'invalid or repeated confirmation nonce')
            seen.add(nonce)
            expected_request = dict(grants[j-2]['request'], op='confirm', nonce=nonce)
            expected_reply = dict(mandates[j-2], op='confirm', nonce=nonce, seq=j + 1, local_ns=row['local_ns'])
            _same(req, expected_request, j + 1)
            _same(row, expected_reply, j + 1)
    return dict(counts, grant_calls=len(grants), confirmations=len(confirmations))
