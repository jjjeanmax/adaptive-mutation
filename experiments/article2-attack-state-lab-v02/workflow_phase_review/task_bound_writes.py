"""Passive two-write attribution. A directory discrepancy never establishes an attack.

In an explicitly closed exercise only, the assigned object defines ordinary use.
Two records share a registry and cannot outvote the owner's distinct header log.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_live_object import mechanism


SOURCES = ('dispatch', 'descriptor', 'header')
RULES = ('open', *SOURCES, 'majority', 'joint')


def unknown():
    return {r:list(PHASES) for r in RULES}


def view(key, frame, begin, tick):
    require(type(key) is list and len(key) == 5 and names(key), 'binding')
    jobs = frame['rows']
    require(type(jobs) is list and len(jobs) == 2, 'two tasks')
    tasks, cells, tickets, starts = [], [], [], {}
    for job in jobs:
        k, service, order = job['key'], job['service'], job['order']
        require(type(k) is list and len(k)==5 and names(k) and k[:2]==key[:2] and
                k[4]==key[4] and order['key']==k==service['key'], 'version')
        tasks.extend(k[2:4])
        group = order['cells']
        require(names(group) and len(group)==2 and order['assigned'] in group, 'grant')
        cells.extend(group)
        pair = service['tickets']
        require(names(pair) and len(pair)==2 and service['selected'] in pair, 'tickets')
        tickets.extend(pair)
        times = (order['signed'], order['seen'], service['started'], service['seen'])
        require(all(natural(t) for t in times) and begin <= times[0] <= times[1] <
                times[2] <= times[3] < tick, 'availability')
        for ticket in pair:
            starts[ticket] = service['seen'], group
    require(names(tasks+cells+tickets), 'alias')
    item, = [r for r in jobs if r['key']==key]
    return item, starts


def receipt(records, starts, tick):
    require(type(records) is list and len(records)==len(starts), 'incomplete stream')
    data = {}
    for r in records:
        ticket, cell = r['ticket'], r['cell']
        start, cells = starts[ticket]
        require(ticket not in data and cell in cells and
                natural(r['stamp']) and natural(r['seen']) and
                start <= r['stamp'] <= r['seen'] < tick, 'inapplicable record')
        data[ticket] = cell
    require(names(list(data.values())), 'receiver not unique')
    return data


def estimate(key, frame, begin, tick, ttl, *, exercise=False):
    """Return one set per rule. No close-world label is enabled by default."""
    results = unknown()
    try:
        require(all(natural(t) for t in (begin,tick,ttl)) and begin < tick < begin+ttl, 'tick')
        item, starts = view(key, frame, begin, tick)
        service = item['service']
        phase = mechanism(key[3],service['work'])
        require(phase in PHASES[1:], 'operation')
        results = {r:['q0',phase] for r in RULES}
        if exercise is not True:
            return results
        votes = {}
        for source in SOURCES:
            records = frame[source]
            if records is None:
                continue
            cell = receipt(records, starts, tick)[service['selected']]
            votes[source] = 'q0' if cell==item['order']['assigned'] else phase
            results[source] = [votes[source]]
        for candidate in ('q0',phase):
            if list(votes.values()).count(candidate) >= 2:
                results['majority'] = [candidate]
        if 'header' in votes and len(votes) >= 2 and len(set(votes.values()))==1:
            results['joint'] = [votes['header']]
        return results
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return unknown()
