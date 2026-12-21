"""Cross-check the registered grants against the independent serial service journal."""
from . import serial_journal
from .serial_journal import _UUID, _require, _same


def verify(service_calls, service_journal, grant_calls, grant_journal, *, early_lanes=None):
    """Compare cross-channel order on the coordinator only. Each peer has its own clock."""
    counts = serial_journal.verify(service_calls, service_journal)
    if early_lanes is not None:
        _require(len(early_lanes) == 2*counts['sessions']
                 and all(type(j) is int and j in (0,1) for j in early_lanes),
                 'invalid early completion plan')
    _require(type(grant_calls) is list and type(grant_journal) is list and
             len(grant_calls) == len(grant_journal) == counts['sessions'] * 8,
             'incomplete grant calls or journal')
    seen = {row[k] for row in service_journal for k in ('session', 'task', 'nonce', 'operation') if k in row}
    guest = host = matched = 0

    def fresh(value):
        _require(type(value) is str and _UUID.fullmatch(value) and value not in seen,
                 'invalid or reused grant UUID')
        seen.add(value)

    def check(i, operation, grant=None, *, first=False):
        nonlocal guest, host
        call, row = grant_calls[i], grant_journal[i]
        _require(type(call) is dict and call.keys() == {'request', 'reply', 'sent_ns', 'arrived_ns'}
                 and type(call['request']) is dict and type(row) is dict, 'invalid grant envelope')
        sent, arrived, local = call['sent_ns'], call['arrived_ns'], row.get('local_ns')
        _require(all(type(t) is int and t > 0 for t in (sent, arrived, local))
                 and host <= sent <= arrived and guest <= local and (not first or host < sent),
                 'grant clock error')
        guest, host = local, arrived
        nonce = call['request'].get('nonce')
        fresh(nonce)
        expected = dict(session=operation['session'], task=operation['task'], version=operation['version'],
                        nonce=nonce, op='issue' if grant is None else 'lookup')
        if grant is None:
            ticket, scope = row.get('ticket'), row.get('scope')
            fresh(ticket)
            _require(scope in ('directory', 'file'), 'invalid mandate scope')
        else:
            ticket, scope = grant['ticket'], grant['scope']
            expected.update(operation=operation['operation'], ticket=ticket)
        _same(call['request'], expected, i + 1)
        expected.update(ticket=ticket, scope=scope, seq=i + 1, local_ns=local)
        _same(row, expected, i + 1)
        _same(call['reply'], expected, i + 1)
        return row

    for group in range(counts['sessions']):
        s, g = 22 * group, 8 * group
        sid = service_journal[s]['session']
        tasks = [service_journal[s + lane]['task'] for lane in (0, 1)]
        actions = ('begin', 'current', 'read', 'read', 'read') * 2 + ('close',)
        for j, action in enumerate(actions):
            for lane, task in enumerate(tasks):
                row = service_journal[s + 2 * j + lane]
                if early_lanes is not None and j in (3,4,8,9):
                    early = early_lanes[2*group + j//5]
                    task = tasks[early if j%5 == 3 else 1-early]
                _require((row['session'], row['task'], row['op']) == (sid, task, action),
                         'unexpected service pair order')
        _require(service_journal[s]['resource'] != service_journal[s + 10]['resource'],
                 'resource unchanged across versions')
        for step in (0, 1):
            start, issue = s + 10 * step, g + 4 * step
            ops = service_journal[start:start + 2]
            _require(ops[0]['resource'] == ops[1]['resource'], 'different resources within pair')
            # Peer timestamps are never used as coordinator deadlines.
            if start:
                host = service_calls[start - 1]['arrived_ns']
            grants = [check(issue + lane, op, first=lane == 0) for lane, op in enumerate(ops)]
            _require(host < service_calls[start]['sent_ns'], 'grant not before both operations')
            host = service_calls[start + 3]['arrived_ns']
            for lane, op in enumerate(ops):
                checked = check(issue + 2 + lane, op, grants[lane], first=lane == 0)
                matched += int(checked['scope'] == op['resource'])
            _require(host < service_calls[start + 4]['sent_ns'], 'lookup not before both reads')
    return dict(counts, grant_calls=len(grant_calls), issues=counts['operations'], lookups=counts['operations'],
                in_scope=matched, out_of_scope=counts['operations'] - matched)
