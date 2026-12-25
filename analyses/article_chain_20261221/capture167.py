"""Collect paired passive hypotheses with precommitted losses, before scoring."""
from collections import defaultdict
from pathlib import Path
from time import perf_counter_ns
import sys

import recovery166 as r
from recovery166 import check, digest, read, save, model, HERE, ALL, MODES, SEAL
from phase_request_recovery import Missing
from phase_request_visible import Estimate, Receiver
from score160 import recover

NAMES = Estimate._fields
PERM = {'GET': 'GET', 'POST': 'POST'}


def pins():
    paths = (HERE / 'PLAN167.md', Path(__file__), HERE / 'recovery166.py',
             model.LAB / 'phase_request_visible.py', model.LAB / 'phase_request_recovery.py',
             HERE / 'measure138.py', HERE / 'model161.json', HERE / 'score160.py')
    return {f.name: digest(f) for f in paths}


def rename(group):
    # Bijections change all names and reverse the serialization order.
    return tuple((i, c._replace(service=2*c.service+7, query=c.query._replace(
        request='r' + c.query.request, before='k' + c.query.before,
        resource=3*c.query.resource+9, method=PERM[c.query.method])),
        link._replace(request='r' + link.request, after='k' + link.after))
        for i, c, link in reversed(group))


def replay(fitted, groups, lost, *, transform=False, clocks=None):
    observer = Receiver(*fitted)
    tape = []
    for t, g in groups:
        batch = rename(g) if transform else g
        calls = tuple(Missing(c.query.request, c.query.before) if i in lost else c
                      for i, c, _ in batch)
        links = tuple(link for _, _, link in batch)
        if clocks is not None:
            start = perf_counter_ns()
        values = observer.begin(t, calls, complete=True)
        if clocks is not None:
            boundary = perf_counter_ns()
        ok = observer.finish(links)
        if clocks is not None:
            clocks.append((len(g), boundary-start, perf_counter_ns()-boundary))
        check(ok and len(values) == len(g))
        tape.extend(values[::-1] if transform else values)
    return tape


def collect(fitted, raw, i, sealed, *, full=False, clocks=None):
    groups = r.batches(raw)
    known = recover(sealed, 2)[0]
    check(len(raw) == len(known))
    out = {}
    for mode in MODES:
        lost = {j for j, b in enumerate(r.losses(len(raw), mode, i)) if b}
        timer = None if clocks is None else clocks[mode]
        values = replay(fitted, groups, lost, clocks=timer)
        if full:
            check(values == replay(fitted, groups, lost, transform=True))
            check(tuple(v.bound for v in values) == r.stream(fitted, groups, lost))
        for j, (v, base) in enumerate(zip(values, known, strict=True)):
            check(0 < v.visible <= ALL and v.bound & base == base)
            check(v.visible & v.stable == v.visible and v.stable & v.bound == v.stable)
            check(v.stable in (v.bound, v.visible))
            check(v.visible == v.bound or v.visible.bit_count() == 1)
            if j in lost:
                check(v == Estimate())
            if not lost:
                check(v == Estimate(base, base, base))
        out[mode] = [len(lost), *model.stored(values)]
    return out


def capture(folder, root, outside, timed=False):
    check(digest(HERE / 'sealed161.json') == SEAL)
    frozen = read('sealed161')
    fitted = model.fitted()
    entries, extras = {}, defaultdict(list)
    clocks = defaultdict(list) if timed else None
    for part in ('r08b', 'test', 'r06'):
        source = model.b.m.source(root) if part == 'r08b' else model.partition(folder, part)
        for i, record in enumerate(source):
            if part == 'r08b':
                raw, unbound = model.b.m.incoming(record), 0
            else:
                # The earlier archive needs reconstructed actor links. Never
                # pass the assigned labels or raw actor names to the observer.
                raw, _, unbound = model.w.p.assigned(record)
            k = f'{part}/{i}'
            n, *sealed = frozen['entries'].pop(k)
            check(unbound == n)
            entries[k] = [n, collect(fitted, raw, i, sealed, full=part == 'r08b',
                                     clocks=clocks if part == 'r08b' else None)]
        print('captured', part, i+1, flush=True)
    for part, seq in model.controls(outside):
        i = len(extras[part])
        sealed = frozen['external'][part][i]
        extras[part].append(collect(fitted, model.external(seq), i, sealed, full=True))
    check(not frozen['entries'] and len(entries) == 264 and
          {k: len(v) for k, v in extras.items()} == {k: len(v) for k, v in frozen['external'].items()})
    return dict(pins=pins(), base=SEAL, names=NAMES, entries=entries, external=extras), clocks


if __name__ == '__main__':
    args = sys.argv[4:]
    result, clocks = capture(*map(Path, sys.argv[1:4]), timed=bool(args))
    save('sealed167', result, args)
    if clocks is not None:
        save('times167', dict(pins=pins(), seal=digest(HERE/'sealed167.json'), clocks=clocks), args)
