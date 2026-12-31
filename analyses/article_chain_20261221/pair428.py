"""Post-seal audit of two different counterfactual joins on the local fixture.

Each join is one-to-one on its own. Never take a union of their successes.
Only route, submission order and *previous* replies determine a match.
The configuration at submission is retrospective context, never a selector.
"""


def _require(ok, message):
    if not ok:
        raise ValueError('428 pairing: ' + message)


def _line(row, histories):
    """Check both job and service ledgers against the caller's verified calls."""
    _require(len(histories) == len(row['jobs']) == 2, 'expected two workers')
    plans = {}
    seen = set()
    for slot, gen, serial, at in row['planned']:
        _require(type(slot) is int and slot in (0, 1) and type(gen) is int and gen > 0
                 and type(serial) is int and serial > 0 and type(at) is int, 'plan format')
        _require((slot, gen) not in plans and serial not in seen, 'duplicate plan')
        plans[slot, gen] = (serial, at)
        seen.add(serial)

    outer = {}
    for slot, gen, rank, ticket in row['outer']:
        _require(type(slot) is int and type(gen) is int and type(rank) is int
                 and type(ticket) is str and ticket and ticket not in outer, 'outer binding')
        outer[ticket] = (slot, gen, rank)
    _require(outer.keys() == row['checked'].keys(), 'service ledger')

    calls = {}
    schedule = {}
    consumed = set()
    for slot, jobs in enumerate(row['jobs']):
        pointer = 0
        for gen, job in enumerate(jobs, 1):
            _require((slot, gen) in plans, 'job without plan')
            serial, at = plans[slot, gen]
            _require(at < job['opened'] and job['key'][1] == gen, 'late plan or wrong generation')
            schedule[slot, gen] = serial
            for rank, record in enumerate(job['calls']):
                ticket, route, sent, placed, returned, status, _ = record
                _require(outer.get(ticket) == (slot, gen, rank) and ticket not in consumed,
                         'unexpected or repeated call')
                consumed.add(ticket)
                _require(pointer < len(histories[slot]), 'extra call')
                call = histories[slot][pointer]
                pointer += 1
                checked_route, arrival, delivery, process = row['checked'][ticket]
                _require(call.route == route == checked_route and call.sent == sent
                         and call.placed == placed and call.status == status
                         and call.returned == returned and call.arrival == arrival
                         and call.ready == delivery[1] and call.process == process, 'ledger mismatch')
                _require(job['opened'] <= sent <= placed <= arrival <= call.ready
                         <= process <= returned <= job['closed'], 'service order')
                if slot == 1:
                    calls[gen, rank] = call
        _require(pointer == len(histories[slot]), 'missing call')
    _require(consumed == outer.keys() and schedule.keys() == plans.keys(), 'extra binding')
    previous = None
    for call in calls.values():
        _require(previous is None or previous.sent < call.sent and previous.returned <= call.sent,
                 'ambiguous submission order')
        previous = call
    return calls, schedule, consumed


def _configuration(row, sent):
    # Current status, future target and not-yet-completed changes are unavailable.
    versions = [row['initial']]
    for start, stop, target in row['changes']:
        if start > sent:
            break
        if stop >= sent:
            return None
        versions.append(target)
    return versions


def _added_reason(row, ref, event, twin):
    left, right = _configuration(row, event.sent), _configuration(ref, twin.sent)
    if left is None or right is None:
        return 'added_pending'
    if left != right:
        return 'added_different'
    return 'added_changed' if len(left) > 1 else 'added_initial'


def audit(rows, actual, control):
    """Return {sent_ns: (global_call_or_None, local_call_or_None, reason)}.

    Prefixes start at the beginning of the execution or of the planned job,
    respectively. Reasons for local rejection apply even if the global
    prefix happens to match a different job. Both stop times are exclusive.
    """
    row, ref = rows['T'], rows['A']
    line, jobs, seen = _line(row, actual)
    other, plans, tickets = _line(ref, control)
    _require(seen.isdisjoint(tickets), 'ticket reused between executions')
    for key in jobs.keys() & plans.keys():
        _require(jobs[key] == plans[key], 'different planned serial')
    _require(len(set(jobs.values()) & set(plans.values())) == len(jobs.keys() & plans.keys()),
             'serial crossed jobs')
    global_stream = iter(c for c in other.values() if c.sent < ref['stop'])
    global_ok = True
    pairs = {}
    for (gen, rank), event in line.items():
        if event.sent >= row['stop']:
            break
        if rank == 0:
            local_ok = True
        g = next(global_stream, None) if global_ok else None
        if g is not None and g.route != event.route:
            g = None
        candidate = other.get((gen, rank))
        local = None
        if (1, gen) not in plans:
            reason = 'no_job'
        elif candidate is None:
            reason = 'no_rank'
        elif candidate.sent >= ref['stop']:
            reason = 'after_stop'
        elif not local_ok:
            reason = 'prefix'
        elif candidate.route != event.route:
            reason = 'route'
        else:
            local = candidate
            if g is None:
                reason = _added_reason(row, ref, event, local)
            else:
                reason = 'both' if g is local else 'different_twin'
        pairs[event.sent] = (g, local, reason)
        # Compare completed replies only for matching the *next* position.
        global_ok = g is not None and g.status == event.status
        local_ok = local is not None and local.status == event.status
    return pairs
