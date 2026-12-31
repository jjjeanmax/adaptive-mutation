"""Reconstruct raw 423 pause outputs without the estimator or phase labels."""

_EFFECT = {'O': 'session', 'J': 'session', 'H': 'ticket', 'C': 'items'}
_WIDE = 616_000_000


def _check(condition, why):
    if not condition:
        raise ValueError('423: ' + why)


def _operation(route):
    _, method, path = route
    _check(method in ('GET', 'POST') and type(path) is str, 'invalid route')
    if method == 'POST':
        return {'/session': 'O', '/handoff': 'H', '/relay': 'J'}.get(path, '.')
    return 'C' if path == '/items' or path.startswith('/items/') else '.'


def _observations(job, offset):
    """Keep distinct symbols for a failed open, success and all other calls."""
    full, lost, body = [], [], []
    for i, (call, proof, effect) in enumerate(zip(
            job['calls'], job['proofs'], job['effects'], strict=True)):
        op = _operation(call[1])
        code = call[5]
        delivered = proof[2]
        _check(type(delivered) is bool and type(code) is int, 'invalid evidence')
        expected = _EFFECT.get(op, '-') if code == 200 else '-'
        _check(type(effect) is str and effect == expected, 'effect disagrees with response')
        # A delivered, session-less open need not have code 401.
        body.append(op if effect != '-' else ('!' if delivered and op == 'O' else '.'))
        full.append(op if code == 200 else ('!' if op == 'O' and code == 401 else '.'))
        lost.append('.' if (offset + i + 13) % 32 < 4 else full[-1])
    return full, lost, body


def _hint(groups, gates, bound):
    """Rebuild the maximal suffix at this cut, including its first eligible edge."""
    if groups[-2:] == ['!', 'O']:
        return 8
    last = groups[-1]
    if last not in ('C', 'HJ'):
        return None
    first = len(groups) - 1
    while first > 0 and groups[first-1] == last:
        first -= 1
    length = len(groups) - first
    if first == 0 or length < 5:
        return None
    threshold = gates[first-1][0] + bound + 1000
    # Wake times increase. If the preceding suffix was already long enough
    # and crossed the threshold, the signal must already have been issued.
    if gates[-2][-1] < threshold or (length > 5 and gates[-3][-1] >= threshold):
        return None
    return 16 if last == 'C' else 32


def audit(row, d, active):
    """Return the number of validated pauses over all jobs on both lines."""
    _check(type(d) is int and d in (0, 1) and type(active) is bool, 'invalid mode')
    bound = (176_000_000, _WIDE)[d]
    count = 0
    for jobs in row['jobs']:
        offset = 0
        for job in jobs:
            sequences = _observations(job, offset)
            calls = job['calls']
            groups, gates = ([], [], []), []
            cursor = 0
            for pause, gate, extra in zip(job['pauses'], job['gate'], job['extra'], strict=True):
                rank, issued, masks = extra
                _check(type(rank) is int and type(pause[0]) is int and pause[0] == rank
                       and cursor <= rank <= len(calls), 'invalid pause boundary')
                enter, wake = gate[0], gate[-1]
                _check(all(type(t) is int for t in (enter, issued, wake))
                       and enter <= issued <= wake and (not gates or gates[-1][-1] <= enter),
                       'invalid pause time')
                for call in calls[cursor:rank]:
                    _check(call[2] <= call[4] <= enter and (not gates or gates[-1][-1] <= call[2]),
                           'call outside its group')
                if rank < len(calls):
                    _check(wake <= calls[rank][2], 'call during pause')
                gates.append(gate)
                for signature, sequence in zip(groups, sequences, strict=True):
                    signature.append(''.join(sequence[cursor:rank]))
                cursor = rank
                expected = ()
                if active:
                    common = _hint(groups[2], gates, _WIDE)
                    version = _hint(groups[2], gates, bound)
                    expected = tuple((_hint(stream, gates, bound), common, version)
                                     for stream in groups[:2])
                _check(type(masks) is tuple and all(type(v) is tuple for v in masks)
                       and all(m is None or type(m) is int for v in masks for m in v)
                       and masks == expected, 'pause output mismatch')
                count += 1
            offset += len(calls)
    return count
