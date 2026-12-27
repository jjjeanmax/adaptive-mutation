"""Audit new q0 exclusions of the sealed preference rule in 230D.

Only retrospective evaluation. "Own" is the unique client line determined
by complete two-line response compatibility, never a phase input. An earlier
2xx relay is a handler proxy. No claim about actual task identity or intent.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import bounds224
import capture230d as h
import score221
from capture230d import HERE, a, check, MODES, NAMES, verify_or_write
from phase_request_pending_transfer import (PendingTransfers, FORWARD, GAP, SCALE,
                                            signature, update, extend)


LOCK = '16159843dcc860b315080e2020ff7f58b2ece55b89c9411dd2e2fb1a1adcddd0'
GRADE = '62516d57120c4484e51e0be9ab758eab62c5ebbe216f92f8f1647053b41de7e1'
OUT = HERE/'cause231.json'


def side(own, other):
    if own and other:
        return 'both'
    if own or other:
        return 'own' if own else 'other'
    return 'neither'


def prior_options(rec, wanted):
    """Last registration per compatible line. Keep ambiguous prior assignments.

    Once both queues are empty, any complete assignment of the prior block
    can precede this one. Only the two most recent indices have to survive.
    """
    frontier = {(None, None)}
    options = defaultdict(set)
    for indices, paths in bounds224.blocks(a.REF.direct(rec), rec['clients']):
        after = set()
        for path in paths:
            for pair in frontier:
                latest = list(pair)
                for i, lane in zip(indices, path, strict=True):
                    if i in wanted:
                        options[i].add((lane, *latest))
                    latest[lane] = i
                after.add(tuple(latest))
        frontier = after
    check(options.keys() == wanted)
    return options


def eligible(before, start, at, returned, success):
    # At the 230D scoring cut, the earlier result must be registered before
    # the current start and the corresponding line returned before registration.
    return success and before < start <= at and 0 < at-before <= GAP and returned < at


def actual(options, events, returns, owner, start, at, lost):
    """Return all compatible source categories, with and without missing telemetry."""
    observed = set()
    raw = set()
    for lane, left, right in options:
        check(lane == owner)
        matched = []
        visible = []
        for l, previous in enumerate((left, right)):
            ok = False
            if previous is not None:
                e = events[previous]
                before = round(e['received_s']*1e9)
                times = returns[l]
                # The serial client has exactly one return per registration.
                stamp = times[bisect_right(times, before)]
                success = (e['method'] == 'POST' and e['path'] == '/relay'
                           and 200 <= e['status'] < 300)
                ok = eligible(before, start, at, stamp, success)
            matched.append(ok)
            visible.append(ok and previous not in lost)
        raw.add(side(matched[owner], matched[1-owner]))
        observed.add(side(visible[owner], visible[1-owner]))
    def label(values):
        return next(iter(values)) if len(values) == 1 else 'ambiguous'
    return label(raw), label(observed)


def audit_choice(tracker, lane, at, start, method, service, kind, archived):
    """Inspect choices before begin. Check both combined predictions on all paths."""
    check(method == 'POST' and kind == FORWARD and at > tracker.tick)
    choices = set()
    preferred = set()
    causes = set()
    union = revised = old = new = 0
    for state in tracker.states:
        free = [j for j, line in enumerate(state) if not line.pending]
        check(free)
        histories = [state[j].history if at-state[j].stamp <= GAP else () for j in free]
        weight = SCALE
        if len(free) == 2:
            weight = tracker.weight(*(signature(hist, method, service, kind)
                                      for hist in histories))
        for k, (j, hist) in enumerate(zip(free, histories, strict=True)):
            choices.add(j)
            line = state[j]
            mask = extend(tracker.model.infer(hist, method, service, kind),
                          update(line.series, method, at))[0]
            use = mask == 49 and line.prior == 2 and line.stamp < start and 0 < at-line.stamp <= GAP
            refined = 16 if use else mask
            union |= mask
            revised |= refined
            if (weight >= SCALE if k == 0 else weight <= SCALE):
                preferred.add(j)
                old |= mask
                new |= refined
                if use:
                    causes.add(j)
    check(lane in choices and causes and old & 1 and not new & 1)
    check((union, revised, old, new) == (archived[0], archived[1], archived[3], archived[4]))
    def labels(lanes):
        return side(lane in lanes, 1-lane in lanes)
    return labels(choices), labels(preferred), labels(causes)


def audit_run(rec, i, mode, packed, refs, stream, spec):
    rows = h.decode(packed)
    check(not packed[3] and len(rows) == len(refs))
    bad = {pos for pos, (row, (_, q, *_)) in enumerate(zip(rows, refs, strict=True))
           if q == 0 and row[3] & 1 and not row[4] & 1}
    if not bad:
        return Counter()
    direct = [j for _, j, _, _ in stream if j is not None]
    options = prior_options(rec, {direct[k] for k in bad})
    returns = [[], []]
    for client in rec['clients']:
        l = a.REF.ACTORS.index(client['actor'])
        returns[l].append(round(client['time_s']*1e9))
    returns = [sorted(t) for t in returns]
    loss = a.ARCH.m.losses(len(rows), mode.removeprefix('both_'), i)
    lost = {k for k, miss in zip(direct, loss, strict=True) if miss}
    tracker = PendingTransfers(spec)
    counts = Counter(runs=1)
    pos = 0
    for at, j, item, status in stream:
        if j is None:
            check(tracker.returned(at, item, status))
            continue
        method, service, kind = item
        e = rec['events'][j]
        start = round(e['occurred_s']*1e9)
        kind = 0 if j in lost else kind
        if pos in bad:
            lane = refs[pos][0]
            check(lane in (0, 1))
            prior, visible = actual(options[j], rec['events'], returns, lane, start, at, lost)
            free, chosen, changed = audit_choice(tracker, lane, at, start,
                                                 method, service, kind, rows[pos])
            counts.update(new_errors=1, singleton_q4=int(rows[pos][4] == 16),
                          union_keeps_q0=int(bool(rows[pos][1] & 1)))
            for key, value in (('prior', prior), ('visible', visible), ('free', free),
                               ('chosen', chosen), ('changed', changed), ('line', lane),
                               ('joint', f'{visible}/{chosen}/{changed}')):
                counts[f'{key}/{value}'] += 1
        check(tracker.begin(at, start, method, service, kind) == tuple(rows[pos]))
        check(tracker.close(None if j in lost else status, j not in lost and e['path'] == '/relay'))
        pos += 1
    check(pos == len(rows) and not tracker.reason and tracker.peak == packed[4])
    check(counts['new_errors'] == len(bad))
    return counts


def audit(folder):
    check(a.c.digest(h.SEAL) == LOCK)
    check(a.c.digest(HERE/'score230d.json') == GRADE)
    source = json.loads(h.SEAL.read_bytes())
    summary = json.loads((HERE/'score230d.json').read_bytes())
    check(source['pins'] == h.pins() and summary['seal'] == LOCK)
    check(source['names'] == list(NAMES) and source['modes'] == list(MODES))
    spec = json.loads(h.MODEL.read_bytes())
    totals = defaultdict(Counter)
    parts = defaultdict(Counter)
    for part in a.PARTS:
        for i, rec in enumerate(a.source(folder, part)):
            refs = list(score221.reference(rec))
            stream = list(h.timed(rec))
            for mode in MODES:
                raw = source['records'].pop(f'{part}/{i}/{mode}')
                values = audit_run(rec, i, mode, raw, refs, stream, spec)
                totals[mode].update(values)
                parts[f'{part}/{mode}'].update(values)
    check(not source['records'])
    for k, row in parts.items():
        check(row['new_errors'] == summary['known_lane'][k+'/preferred_relay']['q0']['new_errors'])
    return dict(total=totals, parts=parts, source=LOCK, previous=GRADE, gap_ns=GAP,
                script=a.c.digest(Path(__file__)), delivery=None, corporate=None,
                prior='unique retrospective lane across complete serial assignments',
                joint_order=['visible_prior', 'preferred_lanes', 'changed_paths'])


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(OUT, result, len(sys.argv) == 3))
    print(json.dumps(result['total'], sort_keys=True))
