"""Passive identifiability counts on the projected numerical 240C archive.

No handler, client, action, detector training or timing experiment. All
observations are committed before joining the existing numeric reference.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

import capture240 as cap
from guard240 import Session
from observe239 import GAP, job, model
from score138 import reference

HERE = Path(__file__).resolve().parent
DEST = HERE / 'cold241.json'
LOCK = 'f2ae2da87ef2fa110ea8ccd0b3a863fa6161115f9c47be78d79e52a462530289'
check = cap.check


def fields(q):
    return int(q['method'] == 'POST'), q['service'], q['kind']


def views(calls, q, receipts):
    """Use equality of keys only. Neither current group order nor opaque IDs enter."""
    own = fields(q)
    same = tuple(sorted(fields(x) for x in calls if x['before'] == q['before']))
    other = tuple(sorted(fields(x) for x in calls if x['before'] != q['before']))
    twin = own in other
    return dict(local=own, local_group=(own, same), simultaneous=(own, same, other),
                receipt_only=bool(receipts), local_receipt=(own, bool(receipts)),
                twin_receipt=(own, twin, bool(receipts)),
                current_receipt=(own, same, other, bool(receipts)))


def projected(rec, run, mode):
    """The two conditional sources establish the audit strata, never a feature."""
    s = Session(f's{run}', 0, model())
    rows, blob = [], bytearray()
    for block in cap.streams(rec, run, mode):
        for event in block['both']:
            if event['op'] != 'issue':
                check(not s.feed(event))
                continue
            calls = event['calls']
            at = event['at']
            answers = s.feed(event)
            # Only for the denominator. The identity of each attempt and
            # the number of the run are excluded from every view.
            cold_group = defaultdict(set)
            blob.extend(cap.encode(answers))
            for q, reply in zip(calls, answers, strict=True):
                check(reply['binding'] == 'source')
                owner = job(reply)
                prior = s.histories.get(owner)
                fresh = prior is None
                expired = not fresh and at - prior.last > GAP
                before = q['before']
                closed = s.closed_owner.get(before)
                seen = s.tracker.live.get(before)
                check((closed is not None) == (seen is not None))
                check(closed is None or closed == owner)
                confirmed = seen is not None and seen[3]
                if fresh:
                    check(closed is None)
                    category = 'new_attempt'
                    cold_group[owner].add(before)
                elif expired:
                    check(confirmed)
                    category = 'expired'
                elif closed is None:
                    category = 'new_key_known_attempt'
                elif not confirmed:
                    category = 'closed_without_receipt'
                else:
                    category = 'other'
                obs = views(calls, q, event['receipts']) if category != 'other' else None
                # Only equality within a run is used here, never the numerical owner.
                rows.append((category, owner, obs, reply['main']))
            for owner, keys in cold_group.items():
                check(len(keys) == 1)
                key, = keys
                check(all((answer['attempt'] == owner[2]) == (call['before'] == key)
                          for answer, call in zip(answers, calls, strict=True)))
    check(s.pending is None and not s.gap and not s.conflicts)
    return rows, bytes(blob)


def freeze(root):
    pin = (HERE / 'forecasts240c.json').read_bytes()
    check(sha256(pin).hexdigest() == LOCK)
    archive = json.loads(pin)
    data = defaultdict(list)
    streams = {m: sha256() for m in cap.MODES}
    for i, rec in enumerate(cap.f.m.source(root)):
        for mode in cap.MODES:
            rows, blob = projected(rec, i, mode)
            data[mode].append(rows)
            streams[mode].update(blob)
    for mode in cap.MODES:
        check(len(data[mode]) == 12 and sum(map(len, data[mode])) == 6088)
        check(streams[mode].hexdigest() == archive['seals'][mode+'/both']['rows'])
    return data


def distribution(labels):
    return [labels.count(q) for q in range(6)]


def bounds(samples):
    """Exact finite-sample limits. A multi-bit answer can always include all labels."""
    groups = defaultdict(list)
    for run, x, q in samples:
        check(type(q) is int and q in (0, 1))
        groups[x].append((run, q))
    ns = distribution([q for _, _, q in samples])
    need = [(4*n+4)//5 if n else None for n in ns]
    budget = [n//20 for n in ns]
    pure, conflicts = [0, 0], []
    all_right = unsupported = 0
    supported_correct = [0]*6
    for entries in groups.values():
        counts = Counter(q for _, q in entries)
        all_right += max(counts.values())
        if len({r for r, _ in entries}) == 1:
            unsupported += len(entries)
        for i, q in entries:
            if {other for run, other in entries if run != i} == {q}:
                supported_correct[q] += 1
        if len(counts) == 1:
            pure[next(iter(counts))] += len(entries)
        else:
            conflicts.append([counts[0], counts[1]])
    # An ambiguous mask preserves both labels. A singleton excludes every
    # contrary label in the cell. Keep a joint frontier under BOTH budgets.
    states = {(pure[0], pure[1], 0, 0)}
    for a, b in conflicts:
        nxt = set(states)
        for x, y, e0, e1 in states:
            if e1+b <= budget[1]:
                nxt.add((x+a, y, e0, e1+b))
            if e0+a <= budget[0]:
                nxt.add((x, y+b, e0+a, e1))
        states = nxt
    right = [max(p[q] for p in states) if q < 2 and ns[q] else None for q in range(6)]
    possible = all(ns[:2]) and any(x >= need[0] and y >= need[1] for x, y, _, _ in states)
    return dict(n=len(samples), phases=ns, required=need, classes=len(groups),
                mixed=sorted(conflicts), maximum=all_right, without_other_run=unsupported,
                supported_correct=supported_correct,
                maximum_joint_under_exclusions=max(x+y for x, y, _, _ in states),
                maximum_by_phase_under_exclusions=right,
                q0_q1_feasible=possible if all(ns[:2]) else None)


def aggregate(rows):
    if not rows:
        return None
    return {name: bounds([(i, obs[name], q) for i, obs, q in rows])
            for name in rows[0][1]}


def classify(columns, labels):
    bins = defaultdict(list)
    cold = defaultdict(list)
    masks = defaultdict(Counter)
    count = Counter()
    for i, (stream, target) in enumerate(zip(columns, labels, strict=True)):
        for (category, owner, obs, mask), ref in zip(stream, target, strict=True):
            q, prev, boundary, room, returned = ref
            count[category] += 1
            if category == 'other':
                continue
            bins[category].append((i, obs, q))
            masks[category].update(correct=int(mask == 1 << q), unknown=int(mask == 63),
                                   excluded=int(not mask & (1 << q)), boundary=int(boundary),
                                   changed_if_previous=int(q != prev),
                                   returned_at_issue=int(returned), positive_room=int(room))
            if category == 'new_attempt':
                cold[i, owner].append((obs, q, room, prev))
    # A conditional attempt may start with a whole unordered group.
    attempts = []
    sizes, room = Counter(), Counter()
    prior_labels = []
    for (i, _), group in cold.items():
        phases = {q for _, q, _, _ in group}
        check(len(phases) == 1)
        q, = phases
        previous = {p for _, _, _, p in group}
        check(len(previous) == 1)
        prior_labels.append(previous.pop())
        if q == 1:
            check(all(not ok and prev == 0 for _, _, ok, prev in group))
        sizes[len(group)] += 1
        if all(ok for _, _, ok, _ in group):
            room[q] += 1
        signature = {name: tuple(sorted(x[name] for x, _, _, _ in group))
                     for name in group[0][0]}
        attempts.append((i, signature, q))
    missing = ('new_attempt', 'new_key_known_attempt', 'closed_without_receipt')
    check(sum(count[k] for k in missing) == 160 and sum(count.values()) == 6088)
    return dict(counts=count, masks=masks, first_attempts=aggregate(attempts),
                first_group_sizes={str(k): v for k,v in sizes.items()},
                first_if_previous=distribution(prior_labels),
                attempts_with_positive_room=[room[q] for q in range(6)],
                first_positions=aggregate(bins['new_attempt']),
                no_closed_key=aggregate(bins['new_attempt']+bins['new_key_known_attempt']),
                no_confirmation=aggregate([row for k in missing for row in bins[k]]),
                expired=aggregate(bins['expired']),
                by_category={k:distribution([q for _, _, q in items]) for k,items in bins.items()})


def audit(root):
    observations = freeze(root)
    labels = [[(r[3], r[4], r[5], r[1] > r[0], r[9] == r[0]) for r in reference(rec)]
              for rec in cap.f.m.source(root)]
    return dict(source=LOCK, clock='replay', original_attempts=None, timely=None, corporate=None,
                modes={m: classify(observations[m], labels) for m in cap.MODES})


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    body = cap.pack(audit(Path(sys.argv[1])))
    if len(sys.argv) == 3:
        with DEST.open('xb') as stream:
            stream.write(body)
    check(DEST.read_bytes() == body)
    print(sha256(body).hexdigest())
