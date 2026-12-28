"""Passive interleaving diagnostic. See PLAN295D.md. No live traffic."""
from collections import Counter
from itertools import combinations, product
import json
from pathlib import Path
import sys

import capture294 as cap
from capture294 import CATALOG, Call, HERE, Result, Seen, check
from phase_request_handler_history import FORWARD, READ_REMOTE

OUT = HERE / 'scores295d.json'
WINDOW = 250_000_000
TYPES = (FORWARD, READ_REMOTE)
STEPS = (4_000_000, 25_000_000, 40_000_000, 62_500_000, 63_000_000)
PROTOCOL = cap.prior.protocol
BASE_SHA = '125b15229180f09379b6d30c1e673272eaf09acbf5e5bcfacd93551aadf99e80'
AMBIGUOUS = (1 << 0) | (1 << 3) | (1 << 4)
Q3 = 1 << 3


def matches(call, completed):
    """Only acknowledged, successful, unchanged-key records in the window."""
    if call.kind != CATALOG:
        return False
    own = sorted((start, end) for start, end, past in completed
                 if past.service == call.service and past.kind == CATALOG
                 and past.before == call.before)
    if len(own) < 2:
        return False
    # Do not impose an arbitrary order on tied registrations.
    if len(own) > 2 and own[-3][0] == own[-2][0]:
        return False
    low, high = own[-2][1], own[-1][0]
    middle = [(start, end, past.before) for start, end, past in completed
              if low < start <= end < high and past.service == call.service
              and past.kind in TYPES and past.before != call.before]
    return any(end < start and key == other
               for _, end, key in middle for start, _, other in middle)


def observe(stream):
    """Call and earlier receipts -> flag. Resume for the result only afterwards."""
    pending, completed, previous = {}, [], -1
    for event in stream:
        at, call, receipts = event[:3]
        check(at >= previous and (at != previous or not receipts))
        previous = at
        for ack in receipts:
            start, past, reply = pending.pop(ack.token)
            check(start <= ack.stamp < at and ack.after == reply.after)
            if reply.status == 200 and past.before == ack.after:
                completed.append((start, ack.stamp, past))
        completed = [item for item in completed if at - item[0] <= WINDOW]
        yield matches(call, completed)
        reply = next(stream)[0]
        check(reply.token == call.token and call.token not in pending)
        pending[call.token] = at, call, reply


def ordinary(order, kinds, step, reverse=False):
    """Two routine clients on one service. Logical time and opaque keys."""
    b = iter(kinds)
    receipts = ()
    for i, lane in enumerate(order):
        key = ('u', 'v')[(lane == 'A') ^ reverse]
        token = str(i)
        at = i * step
        kind = CATALOG if lane == 'A' else next(b)
        method = 'POST' if kind == FORWARD else 'GET'
        yield at, Call(token, key, method, 0, kind), receipts
        yield Result(token, key, 200, False), None
        receipts = (Seen(token, key, at + 1),)


def controls():
    total, by_order, by_types, by_step = Counter(), {}, {}, {}
    types = (CATALOG, *TYPES)
    for slots, kinds, step in product(combinations(range(5), 2), product(types, repeat=2), STEPS):
        order = ''.join('B' if i in slots else 'A' for i in range(5))
        flags = tuple(observe(ordinary(order, kinds, step)))
        check(flags == tuple(observe(ordinary(order, kinds, step, True))))
        # Swapped aliases verify equality-only use, not a second independent trial.
        n = int(flags[order.rindex('A')])
        for counter in (total, by_order.setdefault(order, Counter()),
                        by_types.setdefault(''.join(map(str, kinds)), Counter()),
                        by_step.setdefault(str(step), Counter())):
            counter.update(schedules=1, last_A_false=n, events=len(flags), false=sum(flags))
    return dict(total=total, by_order=by_order, by_types=by_types, by_step_ns=by_step)


def score(records, mode, base, metadata):
    tally = Counter()
    hist = {view: [0] * 6 for view in PROTOCOL.VIEWS}
    for i, (flags, meta) in enumerate(zip(records, metadata, strict=True)):
        refs, pairs, views = meta
        rows = cap.unpack(base[f'{i}/{mode}'])
        for j, (flag, row, ref) in enumerate(zip(flags, rows, refs, strict=True)):
            tally['events'] += 1
            if not flag:
                continue
            tally.update(hits=1, positive=int(ref[0] < ref[1]),
                         routine_actor=int(ref[2] == 'legit'), edge=int(ref[5]))
            for name, labels in views.items():
                phase = labels[j]
                hist[name][phase] += 1
                if row[0] == AMBIGUOUS:
                    tally[name + '_gain'] += int(phase == 3)
                    tally[name + '_new_exclusion'] += int(phase in (0, 4))
            tally['changed'] += int(row[0] == AMBIGUOUS)
        for phase, x, y, _ in pairs:
            if phase != 3:
                continue
            check(refs[x][3] == 0 and refs[y][3] == 3)
            old = (rows[x][0], rows[y][0])
            new = tuple(Q3 if flags[j] and rows[j][0] == AMBIGUOUS else rows[j][0]
                        for j in (x, y))
            tally.update(pairs=1, hit_q0=int(flags[x]), hit_q3=int(flags[y]),
                         both_correct_before=int(old == (1, Q3)),
                         both_correct_after=int(new == (1, Q3)))
    return dict(tally, phases=hist, flags_sha256=cap.a.pin(bytes(v for row in records for v in row)))


def study(root):
    check(cap.a.c.digest(cap.DEST) == BASE_SHA)
    base = json.loads(cap.DEST.read_bytes())
    check(base['arms'][0] == 'base')
    PROTOCOL.order.provenance(root)
    # Capture booleans for all runs and projections before scoring any of them.
    captured = {mode: [] for mode in cap.MODES}
    for i, rec in enumerate(cap.a.ARCH.m.source(root)):
        for mode, rows in captured.items():
            rows.append(tuple(observe(cap.remote(rec, i, mode))))
    metadata = []
    for rec in cap.a.ARCH.m.source(root):
        refs = PROTOCOL.reference(rec)
        tags = PROTOCOL.order.ordering(rec)
        views = {v: PROTOCOL.phases(refs, tags, v) for v in PROTOCOL.VIEWS}
        metadata.append((refs, PROTOCOL.groups(refs)[0], views))
    result = {mode: score(rows, mode, base['archive'], metadata)
              for mode, rows in captured.items()}
    return dict(archive=result, controls=controls(), baseline_sha256=BASE_SHA,
                window_ns=WINDOW, runs=len(metadata), revision=cap.a.c.digest(Path(__file__)))


if __name__ == '__main__':
    check(len(sys.argv) == 2 or (len(sys.argv) == 3 and sys.argv[2] == '--write'))
    report = study(Path(sys.argv[1]))
    print(cap.verify_or_write(OUT, report, len(sys.argv) == 3))
