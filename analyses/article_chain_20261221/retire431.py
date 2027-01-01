"""431. Replay actual shared-receiver withdrawals without using the scenario clock.

Only score stops after every before/after state and the complete event order
(including the tail after observation ended) have been checked. A retirement
is not a q0 decision. The code only measures the local clock, never a paired
control lead or the completion of a delegated task.
"""
from bisect import bisect_right
from collections import Counter, defaultdict

import audit422


BOUND = 250_000_000


def require(ok, label):
    if not ok:
        raise ValueError('431 retirement: '+label)


def snapshot(live):
    return tuple(sorted(live.values()))


def replay(row):
    """The idle condition is reconstructed separately from monitor masks."""
    checked = audit422.audit(row)
    events = []
    issues = defaultdict(list)
    stop = row['stop']
    stats = Counter(jobs=checked['jobs'], calls=checked['calls'], samples=checked['samples'],
                    retired=0, empty=0, replaced=0, after_stop=0, issued_after_stop=0)
    for jobs in row['jobs']:
        for job in jobs:
            key = job['key']
            events.append((job['begun'], 'begin', key, None))
            for rank, (ticket, _, sent, _, back, _, _) in enumerate(job['calls']):
                bound, index, _, begin, issued, masks, _, completed = row['monitor'][ticket]
                require(bound == key and type(index) is int and index == rank, 'wrong ticket')
                require(sent <= begin <= issued <= completed <= back, 'monitor clock')
                mask = masks[0][-1]
                require(type(mask) is int and 1 <= mask <= 63, 'invalid mask')
                events.append((issued, 'issue', key, (key, rank, mask)))
                issues[key].append((issued, mask))
                stats['issued_after_stop'] += int(issued >= stop)
    require(row['monitor'].keys() == row['done'].keys(), 'unmatched ticket')
    previous = None
    for _, lane, generation, at, flags in row['samples']:
        require(previous is None or previous < at, 'sample order')
        previous = at
        events.append((at, 'sample', (lane, generation), flags[0]))

    # These timestamps share the same lock. When we consume a withdrawal, no
    # other sample, registration or publication can occur before its end.
    live, current, retired = {}, {}, {}
    actions = iter(row['retired'])
    previous = None
    for at, kind, key, value in sorted(events, key=lambda e: e[0]):
        lane, generation = key
        require(type(at) is int and (previous is None or previous < at), 'overlap under lock')
        previous = at
        if kind == 'begin':
            stats['replaced'] += int(live.pop(lane, None) is not None)
            current[lane] = key
        elif kind == 'issue':
            require(current[lane] == key and key not in retired, 'stale publication')
            live[lane] = value
        elif value and key not in retired:
            require(current[lane] == key, 'stale retirement')
            record = next(actions, None)
            require(record is not None and record[:3] == (lane, generation, at),
                    'missing first idle retirement')
            _, _, _, before, after, end = record
            require(type(end) is int and end >= at, 'retirement clock')
            require(before == snapshot(live), 'incorrect state before removal')
            entry = live.pop(lane, None)
            require(after == snapshot(live), 'incorrect state after removal')
            retired[key] = (end, entry, dict(live))
            stats.update(retired=1, empty=int(entry is None), after_stop=int(end >= stop))
            previous = end
    require(next(actions, None) is None, 'duplicate or unexpected retirement')
    return stats, issues, retired


def audit(row, out):
    """Aggregate one active run. Caller supplies a fresh defaultdict(Counter)."""
    stats, issues, retired = replay(row)
    peer, = row['jobs'][0]
    jobs = row['jobs'][1]
    starts = [job['begun'] for job in jobs]
    truth, stop = row['truth'], row['stop']
    require(truth and truth[0][1] == 0 and
            all(a[0] < b[0] and a[1] != b[1] for a,b in zip(truth,truth[1:])),
            'timeline')
    out['retire/audit'].update(stats)
    matched = set()
    for i,(start, q, _) in enumerate(truth):
        if not i or q or start >= stop:
            continue
        j = bisect_right(starts,start)-1
        require(j >= 0 and j not in matched, 'unmatched stop')
        matched.add(j)
        job = jobs[j]
        key = job['key']
        require(job['begun'] <= start <= job['closed'] <= job['seal'], 'wrong generation')
        next_gen = starts[j+1] if j+1 < len(jobs) else stop
        interval = min(stop, truth[i+1][0] if i+1 < len(truth) else stop)
        due = min(start+BOUND, interval)
        first = min((c[2] for x in jobs[j:] for c in x['calls']
                     if start <= c[2] < interval), default=interval)
        previous = 1 << truth[i-1][1]
        prior = [mask for at,mask in issues[key] if at < start]
        late = [at for at,_ in issues[key] if at >= start]
        u, entry, live = retired.get(key,(None,None,None))
        acquired = u is not None and u < min(next_gen, interval)
        own = acquired and start <= u < min(first,due)
        removed = acquired and entry is not None
        exact = removed and entry[2] == previous
        out['retire/stops'].update(
            n=1, acquired=int(acquired), own=int(own), missing=int(u is None),
            after_stop=int(u is not None and u >= stop), early=int(u is not None and u < start),
            censored=int(interval < start+BOUND), removed=int(removed), removed_own=int(removed and own),
            previous_exact=int(bool(prior) and prior[-1]==previous), removed_exact=int(exact),
            removed_exact_own=int(exact and own), late_issued=len(late), late_jobs=int(bool(late)),
            late_in_window=sum(at < stop for at in late), no_request=int(first == interval))
        if not acquired:
            continue
        # Both masks refer to the current records of the respective lanes.
        # Distinguish the latest peer forecast from one for the very call in flight.
        other = live.get(peer['key'][0])
        held = other is not None and other[0] == peer['key']
        correct = held and other[2] == 1
        flight, process = set(), set()
        for rank, c in enumerate(peer['calls']):
            if c[2] < u < c[4]:
                flight.add(rank)
            if row['checked'][c[0]][3] <= u < row['done'][c[0]]:
                process.add(rank)
        for tag, active, ranks in (('active',peer['begun'] <= u < peer['closed'],None),
                                   ('flight',bool(flight),flight),
                                   ('processing',bool(process),process)):
            if not active:
                continue
            group = out['retire/'+tag]
            group.update(n=1, own=int(own), held=int(held), preserved=int(held),
                         peer_exact=int(correct), peer_excluded=int(held and not other[2]&1),
                         both_exact=int(correct and exact), both_exact_own=int(correct and exact and own))
            if ranks is not None:
                same = held and other[1] in ranks
                group.update(same_request=int(same), same_request_exact=int(same and correct))
            else:
                group.update(peer_future=int(any(u < c[2] < stop for c in peer['calls'])),
                             peer_soon=int(any(u < c[2] < due for c in peer['calls'])))
    require(all(k in matched or retired.get(job['key'], (stop,))[0] >= stop
                for k,job in enumerate(jobs)), 'unmatched withdrawal in window')
    require(retired.get(peer['key'], (stop,))[0] >= stop, 'peer ended during observation')
