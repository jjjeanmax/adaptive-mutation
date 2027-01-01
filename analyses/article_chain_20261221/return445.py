"""Passive two-line audit. Only archive-wide counts and source digests are retained."""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require

DELAYS = (0, 1, 10, 250)


def time_ns(t):
    return round(t*1_000_000_000)


def sources():
    """Inspect pinned code as text. Never execute an archived script."""
    out = {}
    for name, (file, pin, _) in c.PINS.items():
        with c.safe(c.ROOT/file).open('rb') as raw:
            require(sha256(raw.read()).hexdigest() == pin)
            raw.seek(0)
            with tarfile.open(fileobj=raw, mode='r|gz') as arc:
                for m in arc:
                    if m.isfile() and m.name.endswith('/source_snapshot/testbed.py'):
                        data = arc.extractfile(m).read()
                        lines = data.decode('utf-8-sig').splitlines()
                        def find(piece):
                            n, = [i for i, line in enumerate(lines, 1) if piece in line]
                            return n
                        marks = dict(http=find("w.emit('http'"), write=find('self.wfile.write'),
                                     client=find('w.clients.append'), snapshot=find('def snapshot()'),
                                     decoded=find('return status,decoded'), clock=find('return time.monotonic()'))
                        view = lines[marks['snapshot']-1:marks['client']-1]
                        require('w.clients' not in ''.join(view) and 'w.events' in ''.join(view))
                        require('with w.lock' in view[-1])
                        require(marks['http'] < find('self.send_response(status)') < marks['write'])
                        out[name] = dict(sha256=sha256(data).hexdigest(), **marks)
                        break
    require(len(out) == 3)
    return out


def link(row, rec):
    """Match *return slots*, not individual ambiguous calls. No future label inference."""
    events = c.ref.direct(row)
    links = c.ref.compatibility(events, row['clients'])
    stamps = [time_ns(e['time_s']) for e in row['clients']]
    http = [time_ns(e['received_s']) for e in events.values()]
    require(len(events) == len(stamps) and len(set(stamps+http)) == len(stamps)*2)
    require(stamps == sorted(stamps) and http == sorted(http))
    require(all(set(e) == c.ref.FIELDS['clients'] for e in row['clients']))
    require(all(set(e) == c.ref.FIELDS['http'] for e in events.values()))
    line = {a: [] for a in c.ref.ACTORS}
    slots = {}
    for reply in row['clients']:
        a = reply['actor']
        require(reply['status'] != 0)
        t = time_ns(reply['time_s'])
        line[a].append(t)
        slots[t] = a, len(line[a])-1, reply['status']
    limit = time_ns(row['observation_end_s'])
    known = {time_ns(z[7]): z[5] for z in rec['rows']}
    idx = {time_ns(e['received_s']): i for i, e in events.items()}
    alive = [t for t in http if t < limit]
    require({t: links[idx[t]][0] for t in alive if links[idx[t]][0] in line} == known)
    pairs = {}
    for t in http:
        i = idx[t]
        if links[i][0] != 'ambiguous':
            continue
        choices = tuple(line[a][bisect_left(line[a], t)] for a in c.ref.ACTORS)
        pairs.setdefault(choices, []).append(t)
    for (x, y), calls in pairs.items():
        require(len(calls) == 2 and calls[-1] < min(x, y))
        require(all(events[idx[t]]['status'] == slots[x][-1] == slots[y][-1] for t in calls))
        require((calls[0] < limit) == (calls[1] < limit))
    calls_for = {}
    for pair, calls in pairs.items():
        for u in pair:
            require(u not in calls_for)
            calls_for[u] = calls
    for t in http:
        a = links[idx[t]][0]
        if a in line:
            u = line[a][bisect_left(line[a], t)]
            require(u not in calls_for and slots[u][-1] == events[idx[t]]['status'])
            calls_for[u] = [t]
    require(set(stamps) == set(calls_for))
    return limit, line, stamps, slots, calls_for, alive, pairs


def check_row(row, rec):
    limit, line, stamps, slots, calls_for, alive, pairs = link(row, rec)
    counts = Counter(records=1, direct=len(alive), complete_log=len(stamps))
    delay = {str(d): Counter() for d in DELAYS}
    # The source record may be later than the horizon. Never use that record early.
    nxt = {}
    for a, times in line.items():
        next_known = None
        for u in reversed(times):
            nxt[u] = next_known
            if len(calls_for[u]) == 1 and calls_for[u][0] < limit:
                next_known = calls_for[u][0]
    for k, u in enumerate(stamps):
        calls = calls_for[u]
        if calls[0] >= limit:
            continue
        a, j, _ = slots[u]
        missing = len(calls) > 1
        counts['returns_after_cut'] += u >= limit
        counts['ambiguous'] += missing
        counts['ambiguous_after_cut'] += missing and u >= limit
        future = nxt[u]
        if missing:
            counts['ambiguous_with_next_known'] += future is not None
        other = stamps[k+1] if k+1 < len(stamps) and stamps[k+1] < limit else None
        sibling = line[a][j+1] if j+1 < len(line[a]) and line[a][j+1] < limit else None
        first = bisect_left(alive, u)
        direct = alive[first] if first < len(alive) else None
        counts['later_return'] += other is not None
        counts['later_same_line'] += sibling is not None
        counts['later_direct'] += direct is not None
        if missing:
            counts['ambiguous_later_return'] += other is not None
            counts['ambiguous_later_direct'] += direct is not None
        past = line[a][max(j-3, 0):j]
        damaged = [t for t in past if len(calls_for[t]) == 2]
        if not missing:
            counts['known_with_preceding'] += bool(past)
            counts['gap3'] += bool(damaged)
        for ms in DELAYS:
            d = ms*1_000_000
            z = delay[str(ms)]
            arrived = u+d
            z['out_of_record'] += arrived >= limit
            z['ambiguous_out_of_record'] += missing and arrived >= limit
            z['overtaken_http'] += direct is not None and arrived >= direct
            z['overtaken_http_ambiguous'] += missing and direct is not None and arrived >= direct
            z['jitter_return'] += other is not None and arrived >= other
            z['jitter_same_line'] += sibling is not None and arrived >= sibling
            z['jitter_return_ambiguous'] += missing and other is not None and arrived >= other
            if missing:
                z['late_next_known'] += future is not None and arrived >= future
            else:
                t = calls[0]
                incomplete = bool(past and past[-1]+d >= t)
                z['known_previous_late'] += incomplete
                z['gap3_incomplete'] += bool(damaged) and incomplete
                z['gap3_missing_slot_late'] += bool(damaged and damaged[-1]+d >= t)
    # Each ambiguous pair preserves both orientations. Compute exact per-pair
    # extremes before aggregating. No fixed choice is imposed across blocks.
    for (x, y), calls in pairs.items():
        if calls[0] >= limit:
            continue
        counts['pairs'] += 1
        prev = []
        for u in (x, y):
            a, j, _ = slots[u]
            t = line[a][j-1] if j else None
            prev.append(t)
            require(t is None or t < calls[0])
            counts['ambiguous_with_preceding'] += t is not None
        for ms in DELAYS:
            d = ms*1_000_000
            z = delay[str(ms)]
            costs = [sum(t is not None and t+d >= at for t, at in zip(prev, order))
                     for order in (calls, calls[::-1])]
            z['ambiguous_previous_late_min'] += min(costs)
            z['ambiguous_previous_late_max'] += max(costs)
            z['ambiguous_both_histories_ready'] += sum(
                all(t is None or t+d < at for t in prev) for at in calls)
            z['ambiguous_no_history_ready'] += sum(
                all(t is not None and t+d >= at for t in prev) for at in calls)
            z['pair_second_too_early'] += min(x, y)+d >= calls[-1]
            z['jitter_pair'] += min(x, y)+d >= max(x, y)
        # Also count edges with an ambiguous immediate predecessor. This
        # handles consecutive pairs without choosing an orientation.
        prior = [t if t is not None and len(calls_for[t]) == 2 else None for t in prev]
        counts['ambiguous_next_ambiguous'] += sum(t is not None for t in prior)
        for ms in DELAYS:
            costs = [sum(t is not None and t+ms*1_000_000 >= at for t, at in zip(prior, order))
                     for order in (calls, calls[::-1])]
            delay[str(ms)]['late_next_min'] += min(costs)
            delay[str(ms)]['late_next_max'] += max(costs)
    for u in stamps:
        if len(calls_for[u]) != 2 or calls_for[u][0] >= limit:
            continue
        a, j, _ = slots[u]
        subsequent = calls_for[line[a][j+1]]
        require(subsequent[0] < limit)
        if len(subsequent) == 1:
            for ms in DELAYS:
                z = delay[str(ms)]
                z['late_next_min'] += u+ms*1_000_000 >= subsequent[0]
                z['late_next_max'] += u+ms*1_000_000 >= subsequent[0]
    return counts, delay


def audit():
    src = sources()
    totals = defaultdict(Counter)
    results = defaultdict(lambda: {str(ms): Counter() for ms in DELAYS})
    for name, _, row, rec in c.inputs(False):
        counts, delays = check_row(row, rec)
        for tag in ('all', name):
            totals[tag].update(counts)
            for ms, z in delays.items():
                results[tag][ms].update(z)
    t = totals['all']
    require(t['direct'] == 204786 and t['ambiguous'] == 2*t['pairs'] == 2320)
    require(t['gap3'] == 6227 and t['records'] == 276)
    for tag, measures in results.items():
        for key in measures['0']:
            values = [measures[str(j)][key] for j in DELAYS]
            require(values == sorted(values, reverse=key == 'ambiguous_both_histories_ready'))
        for z in measures.values():
            require(z['pair_second_too_early'] == totals[tag]['pairs'])
            require(z['gap3_missing_slot_late'] <= z['gap3_incomplete'] <= z['known_previous_late'])
            require(z['late_next_known'] <= z['late_next_min'] <= z['late_next_max'])
            require(z['ambiguous_previous_late_min'] <= z['ambiguous_previous_late_max'])
    return dict(sources=src, counts=totals, delays=results)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--verify'], ['--calculate']))
    doc = audit()
    path = HERE/'return445.json'
    if sys.argv[1:] == ['--verify']:
        require(json.loads(path.read_bytes()) == doc)
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, indent=2)
            f.write('\n')
    print(doc['counts']['all'])
    print(doc['delays']['all'])
