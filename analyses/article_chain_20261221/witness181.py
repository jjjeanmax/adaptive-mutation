"""Exhaustive visible classes at r08b intake, on frozen passive histories.

Only the current trusted key and timestamp select a witness. Counterfactual
queries never commit, and contain no actual request payload or outcome.
"""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from copy import copy
import json
from pathlib import Path
import sys

from capture180 import Prepared, a, c, check, digest, HERE
from capture179t import source
from phase_request_frontier import compile_key, decide
from phase_request_history import ALL, Query
from phase_request_lazy import Observer as Lazy
from phase_request_series import Intake


MODES = ('single', 'bursts')
METHODS = ('GET', 'POST')
LEVELS = ('full', 'none', 'method', 'service', 'bit')
STATE = ('objects', 'windows', 'counts', 'closed_groups', 'gap_counts', 'hidden',
         'paths', 'range_paths', 'recent', 'hosts')


def fresh(values):
    value = 0
    while value in values:
        value += 1
    return value


def classes(obs, name):
    """Enumerate all visible pairs, including those older than the window.

    A service with only hidden objects is still a known service. New objects
    have no distinct identity until seen, locally to their own service.
    """
    visible = obs.objects[name]
    counts = obs.counts.get(name, {})
    check(visible == set(counts) and all(n > 0 for n in counts.values()))
    by_host = defaultdict(set)
    for host, obj in visible:
        by_host[host].add(obj)
    hosts = set(by_host)
    hosts.update(obs.gap_counts.get(name, {}))
    hosts.update(obs.hidden.get(name, ()))
    for group in obs.closed_groups.get(name, ()):
        for row in group.items():
            hosts.add(row.service)
            if row.query.resource is not None:
                check((row.service, row.query.resource) in visible)
    # Reconstruct the one-bit observation independently of the table.
    recent = {(x.service,x.query.resource)
              for window in obs.windows[name] for x in window.last}
    check(recent <= visible)
    hosts.add(fresh(hosts))
    for host in sorted(hosts):
        known = by_host[host]
        yield host, [(obj, (host,obj) in recent) for obj in sorted(known | {fresh(known)})]


def normalize(union):
    return union if union.bit_count() == 1 else ALL


def shadow(obs, tick):
    """Disable every lookup on a separate Lazy instance, retaining closed state."""
    check(type(obs) is Lazy and obs.valid and obs.pending is None and tick > obs.last)
    check(not (obs.votes or obs.hints or obs.missing or obs.wire or obs.readings))
    probe = copy(obs)
    probe.ready, probe.index = {}, {}
    probe.votes, probe.hints, probe.missing, probe.readings = {}, {}, set(), {}
    probe.prepared = False
    probe.last = tick
    return probe


def witness(prepared, direct, tick, name, counts):
    check(prepared.last == direct.last and prepared.valid and direct.valid)
    check(prepared.pending is None and direct.pending is None)
    check(all(getattr(prepared,k).get(name) == getattr(direct,k).get(name) for k in STATE))
    counts['states'] += 1
    table = compile_key(prepared, name)
    if name not in direct.objects:
        check(table is None)
        counts['without_history'] += 1
        return
    if table is None:
        counts['table_skipped'] += 1
        return
    probe = shadow(direct, tick)
    hosts = list(classes(direct, name))
    counts['verified'] += 1

    def verify(level, expected, method=None, host=None, obj=None, bit=None):
        actual = decide(table, tick, method, host, obj, bit)
        check(type(actual) is int and 1 <= actual <= ALL)
        counts[level] += 1
        counts[level+'_singleton'] += int(expected.bit_count() == 1)
        if expected != actual:
            counts[level+'_mismatch'] += 1

    total = 0
    for method in METHODS:
        by_method = 0
        for host, objects in hosts:
            by_bit = [0,0]
            for obj, repeated in objects:
                call = Intake(Query('witness', name, obj, method), host)
                # Full visible last, not the output obtained by submitting a Hint.
                value = probe._estimate(call)[1]
                check(type(value) is int and 1 <= value <= ALL)
                counts['ambiguous_full'] += int(value != ALL and value.bit_count() > 1)
                verify('full', value, method, host, obj)
                by_bit[repeated] |= value
            for flag in (False, True):
                verify('bit', normalize(by_bit[flag]), method, host, bit=flag)
                counts['empty_bit'] += int(not by_bit[flag])
            by_service = by_bit[0] | by_bit[1]
            verify('service', normalize(by_service), method, host)
            by_method |= by_service
        verify('method', normalize(by_method), method)
        total |= by_method
    verify('none', normalize(total))
    check(not direct.votes and not prepared.votes and prepared.last == direct.last < tick)


def replay(i, rows, mode, limit=None):
    counts = Counter({k+'_mismatch': 0 for k in LEVELS})
    counts.update(table_skipped=0, without_history=0)
    prepared = Prepared(*c.setup())
    direct = Lazy(*c.setup())
    lost = c.r.losses(len(rows), mode, i)
    for j, (tick, items) in enumerate(c.r.batches(rows)):
        if limit is not None and j >= limit:
            break
        # The same clock group can contain two requests for the same key.
        # Enumerate that prior history once, before the actual sensor sees
        # anything else from this group, including any continuation links.
        names = {x.query.before for _,x,_ in items}
        for name in sorted(names):
            witness(prepared, direct, tick, name, counts)
        counts.update(ticks=1, requests=len(items))
        calls = []
        for _, x, _ in items:
            gap = next(lost)
            counts['missing'] += gap
            calls.append(source.sensor(direct.windows, x) if gap else x)
        calls = tuple(calls)
        actual = direct.begin(tick, calls, complete=True)
        check(actual == prepared.begin(tick, calls, complete=True))
        links = tuple(link for _,_,link in items)
        check(direct.finish(links) and prepared.finish(links))
    if limit is None:
        check(next(lost, None) is None and counts['requests'] == len(rows))
    return counts


def audit(root, limit=None):
    a.c.p.p.provenance(root)
    manifest = {f.name: digest(f) for f in (Path(__file__), c.model.LAB/'phase_request_frontier.py',
                                           c.model.LAB/'phase_request_lazy.py',
                                           c.model.LAB/'phase_request_omission_ready.py')}
    # No reference calls, participant labels, outcomes or phase annotations.
    jobs = defaultdict(list)
    with ProcessPoolExecutor(max_workers=4) as pool:
        for i,rec in enumerate(c.model.b.m.source(root)):
            rows = c.model.b.m.incoming(rec)
            for mode in MODES:
                jobs[mode].append(pool.submit(replay, i, rows, mode, limit))
        results = {}
        for mode, futures in jobs.items():
            counter = Counter()
            check(len(futures) == 12)
            for future in futures:
                counter.update(future.result())
            check(counter['states'] == counter['without_history'] + counter['verified']
                  + counter['table_skipped'])
            check(counter['none'] == counter['verified'] and counter['method'] == 2*counter['none'])
            check(counter['bit'] == 2*counter['service'])
            if limit is None:
                check((counter['requests'], counter['ticks']) == (6088, 5120))
            results[mode] = dict(counter)
    return dict(pins=manifest, limit_per_run=limit, results=results)


if __name__ == '__main__':
    check(len(sys.argv) in (2,3))
    cap = int(sys.argv[2]) if len(sys.argv)==3 else None
    check(cap is None or cap>0)
    report = audit(Path(sys.argv[1]), cap)
    print(json.dumps(report, sort_keys=True))
    check(not any(v[k+'_mismatch'] for v in report['results'].values() for k in LEVELS))
