"""Score sealed predictions against the two replay lanes, without retaining events.

The strict count is a conditional timing check for recover only. It combines
archived arrival times and a local duration. Zero or missing clocks never pass.
"""
from bisect import bisect_right
from collections import defaultdict, deque
import json
import zlib

from capture440 import sequence
from capture451 import c, require, seal_digest


PHASES = tuple(f'q{i}' for i in range(6))
FIRST = tuple('first_' + p for p in PHASES)
LABELS = ('all', 'routine', 'agent_q0', 'first') + PHASES + FIRST


def new_table(methods):
    table = {}
    for method in methods:
        counts = dict(n=0, available=0, h=0, e=0)
        if method == 'recover':
            counts['strict_h'] = 0
        data = {tag: counts.copy() for tag in LABELS}
        for tag in ('pairs', 'different'):
            data[tag] = dict(n=0, both_correct=0, any_exclusion=0)
        table[method] = data
    return table


def record(table, methods, row, rows):
    end = row['observation_end_s']
    states = row['truth']
    stamps = [s['time_s'] for s in states]
    require(stamps and stamps == sorted(stamps))
    for z, state in enumerate(states):
        require(type(state['state']) is int and state['state'] in range(6))
        if z and stamps[z] < end:
            # Unseen transitions stay in n, with neither a hit nor an exclusion.
            for counts in table.values():
                counts['first']['n'] += 1
                counts[FIRST[state['state']]]['n'] += 1

    events = ((t, e) for t, index, e in sequence(row)
              if index is not None and t < end)
    waits = defaultdict(deque)
    agents = []
    last = -1
    for (t, event), (lane, masks, cost, baseline, worker) in zip(events, rows, strict=True):
        require(type(lane) is int and lane in (0, 1))
        require(all(type(x) is int for x in (cost, baseline, worker))
                and cost >= -1 and min(baseline, worker) >= 0)
        z = bisect_right(stamps, t) - 1
        require(z >= 0)
        q = states[z]['state'] if lane else 0
        first = lane and z > 0 and z != last and t < stamps[z] + .25
        if lane:
            last = z
        tags = ['all', PHASES[q]]
        if q == 0:
            tags.append('agent_q0' if lane else 'routine')
        early = 0 <= cost < min(worker, baseline, 250_000_000)
        bit = 1 << q
        for method, mask in zip(methods, masks, strict=True):
            require(type(mask) is int and 1 <= mask <= 63)
            h, e = mask == bit, not (mask & bit)
            counts = table[method]
            for tag in tags:
                a = counts[tag]
                a['n'] += 1
                a['available'] += 1
                a['h'] += h
                a['e'] += e
                if method == 'recover':
                    a['strict_h'] += h and early
            if first:
                for tag in ('first', FIRST[q]):
                    a = counts[tag]
                    a['available'] += 1
                    a['h'] += h
                    a['e'] += e
                    if method == 'recover':
                        a['strict_h'] += h and early and t + cost / 1e9 < stamps[z] + .25

        route = event['target'], event['method'], event['path']
        if lane:
            agents.append((route, bit, masks))
        else:
            waits[route].append(masks)

    # Pair by occurrence number within this record, regardless of which
    # lane arrived first. Use labels only after matching, never to skip a row.
    for route, bit, masks in agents:
        if not waits[route]:
            continue
        ordinary = waits[route].popleft()
        tags = ('pairs', 'different') if bit != 1 else ('pairs',)
        for method, a, b in zip(methods, ordinary, masks, strict=True):
            for tag in tags:
                pair = table[method][tag]
                pair['n'] += 1
                pair['both_correct'] += a == 1 and b == bit
                pair['any_exclusion'] += not (a & 1 and b & bit)


def score(blocks, pins, methods, smoke=False):
    """Return archive -> method -> slice -> counts. total pools all archives."""
    methods = tuple(methods)
    require(methods and len(methods) == len(set(methods)))
    source = iter(c.inputs(False))
    result = {}
    records = 0
    for blob, pin in zip(blocks, pins, strict=True):
        item = next(source, None)
        require(item is not None)
        src, _, row, rec = item
        data = json.loads(zlib.decompress(blob))
        require(seal_digest(data) == pin and data[:2] == [src, rec['id']])
        _, _, rows = data
        if src not in result:
            require(src != 'total')
            result[src] = new_table(methods)
        record(result[src], methods, row, rows)
        records += 1
    total = new_table(methods)
    for archive in result.values():
        for method, counts in archive.items():
            for tag, values in counts.items():
                for key, value in values.items():
                    total[method][tag][key] += value
    result['total'] = total
    if not smoke:
        require(records == 276 and next(source, None) is None)
        require(total[methods[0]]['all']['n'] == 204786)
    for archive in result.values():
        for counts in archive.values():
            for tag in LABELS:
                a = counts[tag]
                require(a.get('strict_h', 0) <= a['h'] <= a['available'] - a['e']
                        and a['available'] <= a['n'])
            for key, value in counts['all'].items():
                require(value == sum(counts[p][key] for p in PHASES))
                require(counts['first'][key] == sum(counts[p][key] for p in FIRST))
                require(counts['q0'][key] == counts['routine'][key] + counts['agent_q0'][key])
            for tag in ('pairs', 'different'):
                pairs = counts[tag]
                require(pairs['both_correct'] + pairs['any_exclusion'] <= pairs['n'])
    return result
