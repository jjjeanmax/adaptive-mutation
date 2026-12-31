"""Reconstruct the short-history payloads after sealing, before reading labels.

Use slices of completed observations and the frozen table only. The online
cursor, emitter, model update methods and simulator roles are not consulted.
"""


def _require(ok, reason):
    if not ok:
        raise ValueError('425: ' + reason)


def _operation(route):
    site, method, path = route
    if method == 'POST':
        return {'/session': 'O', '/handoff': 'H', '/relay': 'J'}.get(path, 'X')
    _require(method == 'GET', 'unexpected method')
    if path in ('/', '/info'):
        return 'G' if site == 'registry' else 'D'
    if path == '/items' or path.startswith('/items/'):
        return 'C'
    return 'R' if path.startswith('/relay/') else 'X'


def _expected(table, line, rank, op, loss):
    # The operation dropout affects only gap and unaware. Within the last
    # four calls there can be at most one dropout (ordinal 9 modulo 16).
    i = len(line)

    def lookup(indices):
        prefix = tuple((line[j][0], None if loss and 19 <= j % 32 <= 22 else line[j][1])
                       for j in indices)
        return table.get((prefix, op), 63)

    local = range(i - min(rank, 3), i)
    reset = lookup(local)
    stream = lookup(range(max(0, i - 3), i))
    if i % 16 == 9:
        return reset, stream, None, None
    # An interrupted history is trustworthy again after exactly three
    # completed observations from the current job following the gap.
    gap = 63 if any(j % 16 == 9 for j in local) else reset
    visible = [j for j in range(i - min(rank, 4), i) if j % 16 != 9]
    return reset, stream, gap, lookup(visible[-3:])


def verify(row, short):
    """Return the number of unique active tickets verified in both channels."""
    _require(type(short.depth) is int and short.depth == 3, 'wrong table depth')
    seen = set()
    for jobs in row['jobs']:
        line = []
        for job in jobs:
            for rank, call in enumerate(job['calls']):
                ticket, route = call[:2]
                _require(ticket not in seen, 'reused ticket')
                seen.add(ticket)
                op = _operation(route)
                expected = tuple(_expected(short.table, line, rank, op, loss)
                                 for loss in (False, True))
                server = row['envelopes'][ticket]
                reader = row['readings'][ticket][0]
                for packet in (server, reader):
                    _require(type(packet) is tuple and len(packet) == 2, 'missing output')
                    outputs = packet[1]
                    _require(type(outputs) is tuple and outputs == expected
                             and all(type(group) is tuple for group in outputs)
                             and all(m is None or type(m) is int and 1 <= m <= 63
                                     for group in outputs for m in group),
                             'unexpected short-history masks')
                _require(server == reader, 'channels disagree')
                line.append((op, call[5]))
    _require(seen == row['envelopes'].keys() == row['readings'].keys(),
             'unmatched envelope')
    return len(seen)
