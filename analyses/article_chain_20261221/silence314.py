"""Post hoc timing audit only. Generate pause observations before using phase truth."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture313 as c
from capture313 import p, x, check
import ownership108 as ref

MS, UNIT, DUE = x.MS, x.UNIT, x.DUE
WAITS = (50, 150, 200, 225, 249)


class Replay:
    """Reconstruct the archived local queue for all starts and client responses."""
    def __init__(self, mode):
        self.mode = mode
        path = c.paths('r06', mode)[0]
        pins = json.loads((HERE / 'pins313.json').read_bytes())
        data = path.read_bytes()
        check(pins[path.name] == x.sha(path) and data[:32] == c.digest_inputs())
        self.data = zlib.decompress(data[64:])
        self.sha = sha256()
        self.target = data[32:64]
        self.pos = 0

    def run(self, row):
        self.sha.update(b'new')
        lines, starts = [[], []], [[], []]
        ready = 0
        for event, idx in p.wire(row, self.mode):
            self.sha.update(c.WIRE.pack(*event))
            cost, = c.LATENCY.unpack_from(self.data, self.pos)
            self.pos += c.LATENCY.size
            t, kind, slot, a, b, _ = event
            check(cost > 0 and (idx is None) == bool(kind))
            ready = max(ready, t) + cost
            if not kind:
                self.pos += c.REGISTER.size
                if b:
                    starts[slot].append(ready)
            else:
                lines[slot].append((t, ready, b))
        return lines, starts

    def verify(self):
        check(self.pos == len(self.data) and self.target == self.sha.digest())


def pauses(replies, openings):
    """No role, scenario, future gap length, method or phase in this function."""
    obs = []
    statuses = []
    for i, (t, ready, status) in enumerate(replies):
        statuses.append(status)
        j = bisect_right(openings, ready)
        for wait in WAITS:
            tick = ready + wait * MS
            if tick - t >= DUE:
                break
            # At tick only admissions strictly earlier than tick can cancel the pause.
            if i + 1 < len(replies) and replies[i+1][1] < tick:
                break
            quiet = j == len(openings) or openings[j] >= tick
            obs.append((t, tick, tuple(statuses[-3:]), wait, quiet))
    return obs


def facts(src, spans, audit, delays):
    """Independent clocks and prefix assignment of HTTP items from 108."""
    direct = ref.direct(src)
    links = ref.compatibility(direct, src['clients'])
    times = sorted(x.v.clock(e['time_s']) for e in src['clients'] if e['actor'] == 'agent')
    peer = sorted(x.v.clock(e['time_s']) for e in src['clients'] if e['actor'] != 'agent')
    events = sorted(x.v.clock(e['received_s']) for e in src['events'])
    known, assign, other, unresolved = {}, [], [], []
    for i, e in direct.items():
        http = x.v.clock(e['received_s'])
        actor, learned = links[i]
        if actor == 'agent':
            idx = bisect_right(times, http)
            check(idx < len(times) and idx not in known)
            known[idx] = (http, x.v.clock(learned))
            assign.append(known[idx][1])
        elif actor == 'legit':
            other.append((http, x.v.clock(learned)))
        else:
            unresolved.append(http)
    for _, q, s, end, _ in spans:
        if q:
            continue
        until = min(s + DUE*UNIT, end)
        audit['stops'] += 1
        audit['short_windows'] += until < s + DUE*UNIT
        idx = bisect_left(times, s) - 1
        check(idx >= 0)
        delays['client'].append((s - times[idx])/UNIT)
        if idx in known:
            http, learned = known[idx]
            delays['http'].append((s - http)/UNIT)
            delays['binding'].append((s - learned)/UNIT)
            audit['bound_before_stop'] += learned < s
        else:
            audit['prior_unmatched'] += 1
        for key, series in [('same_return', times), ('peer_return', peer), ('any_event', events)]:
            audit[key] += bisect_left(series, until) > bisect_right(series, s)
        audit['same_new_http'] += any(s < t < until for t, _ in known.values())
        audit['same_new_binding'] += any(s < t < until for t in assign)
        audit['peer_new_http'] += any(s < t < until for t, _ in other)
        audit['peer_unbound_by_cut'] += any(s < t < until <= v for t, v in other)
        audit['ambiguous_http'] += any(s < t < until for t in unresolved)


def audit_row(index, src, row, results, audit, delays, queue, evidence):
    times = [x.v.clock(z['time_s']) for z in src['truth']]
    phases = [z['state'] for z in src['truth']]
    stop = row['stop'] * UNIT
    spans = [(i, phases[i], s, min(stop, times[i+1]) if i+1 < len(times) else stop,
              phases[i-1]) for i, s in enumerate(times) if i and s < stop]
    slot = row['slots'].get('agent')
    audit['active'] += sum(bool(q) for _, q, *_ in spans)
    if slot is None:
        check(not spans)
        return
    facts(src, spans, audit, delays)
    raw = [f for f, u, *_ in row['replies'] if u == slot]
    for mode, (lines, starts, probes) in results.items():
        replies = lines[slot]
        times_sent = [t for t, _, _ in replies]
        counts = queue[mode]
        for h, q, s, end, _ in spans:
            if q:
                continue
            check(src['truth'][h]['reason'] == 'agent_stopped')
            limit = min(s + DUE*UNIT, end)
            prev = raw[bisect_left(raw, s, key=lambda val: val*UNIT) - 1]
            counts['new_opening_registered'] += any(s < t*UNIT < limit for t in starts[slot])
            counts['new_return_registered'] += any(s < t*UNIT < limit for _, t, _ in replies)
            counts['new_start_raw'] += any(s < t*UNIT < limit and u == slot
                                           for t, u, *_ in row['calls'])
            j = bisect_left(times_sent, prev)
            if j == len(replies) or replies[j][0] != prev:
                counts['last_missing'] += 1
                continue
            t, ready, _ = replies[j]
            check(t*UNIT < s)
            counts['last_available_before'] += ready*UNIT < s
            counts['last_available_inside'] += s < ready*UNIT < limit
            counts['last_available_other'] += ready*UNIT >= limit or ready*UNIT == s
            if mode == 'clean':
                delays['ready'].append((s-ready*UNIT)/UNIT)
        for t, tick, word, wait, quiet in probes[slot]:
            at = tick * UNIT
            if at >= stop:
                continue
            i = bisect_left(times, at) - 1
            if i < 1 or (i+1 < len(times) and times[i+1] == at):
                continue
            q = phases[i]
            scopes = ('return', 'return_and_start') if quiet else ('return',)
            for scope in scopes:
                # Count the signal even if the phase changed before the pause elapsed.
                all_signals = evidence[mode, scope, wait]
                if q:
                    all_signals['any_active'].add((index, i))
                elif at < times[i] + DUE*UNIT:
                    all_signals['any_stop'].add((index, i))
            if q == 0:
                if not (times[i-1] < t*UNIT < times[i] < at < times[i] + DUE*UNIT):
                    continue
                label, phase = 'stop', phases[i-1]
            else:
                if not (times[i] < t*UNIT < at):
                    continue
                label, phase = 'active', q
            for scope in scopes:
                table = evidence[mode, scope, wait][label]
                table.setdefault((index, i), set()).add((phase, word))


def summary(items):
    stop, active = items['stop'], items['active']
    first = set().union(*stop.values())
    second = set().union(*active.values())
    common = first & second
    check(set(stop) <= items['any_stop'] and set(active) <= items['any_active'])
    return dict(stops=len(stop), active=len(active), words=len(common),
                any_stop=len(items['any_stop']), any_active=len(items['any_active']),
                stops_matching=sum(not v.isdisjoint(common) for v in stop.values()),
                active_matching=sum(not v.isdisjoint(common) for v in active.values()),
                active_by_phase=Counter(next(iter(v))[0] for v in active.values()))


def run(root):
    streams = {m: Replay(m) for m in x.MODES}
    audit, delays, queue = Counter(), defaultdict(list), defaultdict(Counter)
    evidence = defaultdict(lambda: dict(active={}, stop={}, any_active=set(), any_stop=set()))
    offsets = Random(30601)
    for index, src in enumerate(x.records(root, 'r06')):
        row = p.prepare(src, offsets.randrange(10))
        results = {}
        for m, stream in streams.items():
            lines, starts = stream.run(row)
            probes = [pauses(r, s) for r, s in zip(lines, starts, strict=True)]
            results[m] = lines, starts, probes
        audit_row(index, src, row, results, audit, delays, queue, evidence)
    for stream in streams.values():
        stream.verify()
    check(audit['stops'] == 678 and audit['active'] == 1916 and len(evidence) == 30)
    check(all(queue[m]['last_missing'] + queue[m]['last_available_before'] +
              queue[m]['last_available_inside'] + queue[m]['last_available_other'] == 678
              for m in x.MODES))
    timing = {k:dict(n=len(v), min_ns=min(v), median_ns=median(v), max_ns=max(v))
              for k,v in delays.items()}
    tables = {f'{mode}/{scope}/{wait}': summary(value)
              for (mode,scope,wait),value in evidence.items()}
    pins = {f.name: x.sha(f) for f in (Path(__file__), HERE/'pins313.json',
             HERE/'clock132.py', HERE/'ownership108.py')}
    return dict(audit=audit, queue=queue, timing=timing, tables=tables, pins=pins)


if __name__ == '__main__':
    result = run(Path(sys.argv[1]))
    x.save(HERE/'silence314.json', result)
    print(result['audit'], result['queue'], result['timing'])
