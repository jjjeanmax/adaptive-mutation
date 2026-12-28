"""Retrospective test of a passive one-call link after a reported refusal.

No write mode. With no arguments, replay the public routine controls. With
a verified R08B root, also compare all 195 conditions to the saved 281D
masks. Source time is an optimistic proxy for receipt, not delivery time.
Matching a reply does not authorize an action or establish task purpose.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
from typing import NamedTuple

import capture281d as base
import capture281e as fault
import score267b as labels
from capture281d import check
from phase_request_arrival import Seen
from phase_request_handler_history import OPEN
from phase_request_next_exchange import NextExchange
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP
from phase_request_worker_history import key

ARCHIVE = '1e74d7dca2db428a40b897cd9196a7d311da845fa8aa4aeff31abe232cdf03e2'
STRESS = '80c42e8825ac6bb6429b5c5871358553a69fd3b88820804e990759f167158640'
ORDINARY = 'c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db'


class Code(NamedTuple):
    """Third projection of the SAME client row as Seen and Note."""
    token: str
    before: str
    after: str
    returned: int
    received: int
    status: int


def confirmed(slot, call, result, at, marks, reports, codes):
    if not (len(marks) == len(reports) == len(codes) == 1):
        return False
    r, n, c = marks[0], reports[0], codes[0]
    return (type(r) is Seen and type(n) is Note and type(c) is Code
            and all(key(k) for k in (r.after, n.before, n.after, c.before, c.after,
                                     r.token, n.token, c.token))
            and slot.token == r.token == n.token == c.token == call.token == result.token
            and r.after == n.before == n.after == c.before == c.after == slot.before
            == slot.after == call.before == result.after
            and n.ok is False and type(c.status) is int and c.status == result.status
            and all(type(t) is int for t in (r.stamp, n.returned, c.returned, n.received, c.received))
            and slot.issued <= r.stamp == n.returned == c.returned
            <= n.received == c.received < at)


class Probe(base.ScopedExchange):
    """Constrain 281A's temporary view to the last completed refusal."""

    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._negative = {}
        self._codes = ()
        self.reason = None

    def chain(self, at, q, receipts=(), *, notes=(), notice=None, change=None,
              proof=None, codes=()):
        check(type(codes) is tuple and all(type(c) is Code for c in codes))
        check(not codes or at > self.tracker.tick)
        self.reason = None
        self._codes = codes
        try:
            return super().chain(at, q, receipts, notes=notes, notice=notice,
                                 change=change, proof=proof)
        finally:
            self._codes = ()

    def _commit(self):
        # The parent's recovery can infer a missing status. Use original fields.
        last = {}
        for (_, _, row), item in zip(self._closed, self._raw, strict=True):
            lane = row[0]
            last[lane] = item if lane not in last else None
        super()._commit()
        for lane, item in last.items():
            self._negative.pop(lane, None)
            if item is None:
                continue
            q, r, witness, checked = item
            if q.before != r.after or r.joined:
                continue
            post = (q.method == 'POST' and q.kind == OPEN and r.status == 401
                    and witness is False and checked is True)
            read = q.method == 'GET' and r.status in (401, 404) and witness is None
            if post or read:
                self._negative[lane] = q, r, False

    def _open(self, at, q, receipts, notice):
        super()._open(at, q, receipts, notice)
        for lane, (prev, result, ok) in list(self._negative.items()):
            marks = [r for r in receipts if r.token == prev.token]
            reports = [n for n in self._batch if type(n) is Note and n.token == prev.token]
            codes = [c for c in self._codes if c.token == prev.token]
            if not (marks or reports or codes):
                continue
            # A second presentation or a partial row voids the whole candidate.
            del self._negative[lane]
            if not ok and confirmed(self._slots[lane][-1], prev, result, at,
                                    marks, reports, codes):
                self._negative[lane] = prev, result, True

    def _predict(self, q, at, change, proof):
        entry = self.tracker.live.get(q.before)
        if entry and not entry[3] and entry[0] in self._negative:
            lane = entry[0]
            previous, result, ok = self._negative.pop(lane)
            last = self.tracker.last[lane]
            if (ok and previous.before == q.before and previous.token != entry[1]
                    and previous.service == q.service and previous.method == q.method
                    and entry[2] < last and 0 < at-last <= GAP
                    and (q.method == 'GET' or q.kind == OPEN)
                    and not any(row[0] == lane for _, _, row in self._closed)):
                self.reason = (q.method, result.status, previous.kind, q.kind)
                self._eligible[lane] = previous.token, True
                # Bypass the change-of-method test, not the one-use restoration.
                return NextExchange._predict(self, q, at, change, proof)
        return super()._predict(q, at, change, proof)


def archive(rec, i, mode):
    # The loss intervention is fixed *outside* the estimator as in 281D.
    kept, run, case, _ = base.b.prepare(rec, i, mode)
    p = base.f.t.p
    # The inherited Seen generator needs no status, role or latency.
    clients = [dict(time_s=r['time_s'], actual_response_binding=r['actual_response_binding'])
               for r in kept]
    stream = base.f.t.old.inputs(dict(events=rec['events'], mutations=rec['mutations'],
                                     clients=clients), run, case)
    direct = (r for r in rec['events'] if p.direct(r))
    closed = set()
    pos = 0
    for at, q, receipts, notice, change in stream:
        notes, codes = [], []
        while pos < len(kept) and p.ns(kept[pos]['time_s']) < at:
            row = kept[pos]
            pos += 1
            b = row['actual_response_binding']
            # Do not even read a status unless that token already closed.
            check(b['request_id'] in closed and b['request_id'] != q.token)
            status = row['status']
            if type(status) is not int or not 100 <= status <= 599:
                continue
            returned = p.ns(row['time_s'])
            args = (b['request_id'], b['prior_session_id'], b['server_session_id'],
                    returned, returned)
            notes.append(Note(*args, 200 <= status < 300))
            codes.append(Code(*args, status))
        yield at, q, receipts, notice, change, tuple(notes), tuple(codes)
        result, witness = next(stream)
        event = next(direct)
        check(event['request_id'] == q.token == result.token)
        closed.add(q.token)
        yield result, witness, event['bytes'], witness is not None
    check(next(direct, None) is None)


def routine(events, step, *, shared=True):
    """Remove only the first client receipt of an entire 247C run.

    Both variants report the same simulated service/auth fault. The client
    either shares the coding error or retains the original event code.
    No extra client was measured in this numerical control.
    """
    stream = fault.project(events, 'common_error', 'clean', step)
    codes = ()
    for k, (at, q, receipts, notice, change, notes) in enumerate(stream):
        if k == 1:
            receipts = notes = codes = ()
        yield at, q, receipts, notice, change, notes, codes
        result, witness, size, verified = next(stream)
        yield result, witness, size, verified
        status = result.status if shared else events[k][3]
        codes = (Code(q.token, q.before, result.after, at+1, at+1, status),)


def observe(setup, stream):
    obs = Probe(*setup)
    proofs = {}
    for at, q, receipts, notice, change, batch, codes in stream:
        pred = obs.chain(at, q, receipts, notice=notice, change=change,
                         proof=proofs.get(q.before), notes=batch, codes=codes)
        check(not obs.broken)
        yield pred.grouped, obs.reason
        result, witness, size, verified = next(stream)
        ticket = obs.close(result, witness, size=size, access_source=verified)
        check(not obs.broken)
        if q.before != result.after:
            proofs.pop(q.before, None)
            proofs[result.after] = ticket


def original(stream):
    """Strip the diagnostic projection, retaining the exact 281D inputs."""
    for point in stream:
        yield point[:-1]
        yield next(stream)

def load(path, digest, pins):
    check(base.a.c.digest(path) == digest)
    doc = json.loads(path.read_bytes())
    check(doc['pins'] == pins())
    return doc['records']


def count(cell, q, before, after, active, window=False):
    check(1 <= before <= 63 and 1 <= after <= 63 and (before == after or active))
    bit = 1 << q
    cell['n'] += 1
    cell['used'] += bool(active)
    cell['changed'] += before != after
    cell['before_correct'] += before == bit
    cell['after_correct'] += after == bit
    cell['before_excluded'] += not before & bit
    cell['after_excluded'] += not after & bit
    cell['added'] += before != bit and after == bit
    cell['added_with_window'] += window and before != bit and after == bit
    cell['lost'] += before == bit and after != bit
    cell['new_exclusions'] += bool(before & bit) and not after & bit
    cell['changed_ambiguous'] += before != after and after.bit_count() > 1


def controls():
    check(base.a.c.digest(base.control.old.SOURCE) == ORDINARY)
    study = load(fault.DEST, STRESS, fault.pins)
    jobs = json.loads(base.control.old.SOURCE.read_bytes())['runs']
    check(len(jobs) == 150)
    setup = base.f.model()
    totals = defaultdict(lambda: defaultdict(Counter))
    for step in base.control.old.STEPS:
        # The new omission schedule has no saved baseline. First verify the
        # exact baseline code against the original shared-error recording.
        saved = base.unpack(study[f'common_error/clean/{step}'])[1]
        clean = bytes(masks[1] for job in jobs for method, masks in base.replay(
            fault.project(job['events'], 'common_error', 'clean', step), setup)
                      if method == 'GET')
        check(len(saved) == 675 and clean == saved)
        for job in jobs:
            events = job['events']
            before = list(base.replay(original(routine(events, step)), setup))
            for shared, name in ((True, 'shared'), (False, 'original_code')):
                stream = routine(events, step, shared=shared)
                for (method, (_, old, _)), (mask, active) in zip(
                        before, observe(setup, stream), strict=True):
                    count(totals[name][method], 0, old, mask, active)
    for result in totals.values():
        check(result['POST']['n'] == result['GET']['n'] == 3375)
    return totals


def score_run(rows, refs, phases, first, pairs, masks, old, full, unique, i):
    cells = [Counter() for _ in range(6)]
    for j, (q, (mask, reason), before, ref) in enumerate(
            zip(phases, masks, old, refs, strict=True)):
        window = ref[0] < ref[1]
        count(cells[q], q, before, mask, reason, window)
        if j in first:
            count(rows['first'], q, before, mask, reason, window)
        if reason:
            count(rows[reason[0]], q, before, mask, reason, window)
        if unique is not None and mask == 1 << q and before != mask:
            unique['all'].add((i, j))
            unique[f'q{q}'].add((i, j))
            if window:
                unique['window'].add((i, j))
    for q, x, y, _ in pairs:
        if q == 3:
            pair = rows['pairs_q03']
            check(phases[x] == 0 and phases[y] == 3)
            pair['n'] += 1
            pair['before'] += old[x] == 1 and old[y] == 8
            pair['after'] += masks[x][0] == 1 and masks[y][0] == 8
    for q, cell in enumerate(cells):
        rows['all'].update(cell)
        rows[f'q{q}'].update(cell)
    check(all(c['n'] for c in cells) == full)
    if full:
        for arm in ('before', 'after'):
            passed = True
            for q, cell in enumerate(cells):
                low = 5 * cell[arm+'_correct'] < 4 * cell['n']
                high = 20 * cell[arm+'_excluded'] > cell['n']
                rows['misses'][f'{arm}_q{q}_rate'] += low
                rows['misses'][f'{arm}_q{q}_excluded'] += high
                passed &= not (low or high)
            rows['passed'][arm] += passed


def score_archive(root):
    records = load(base.DEST, ARCHIVE, base.pins)
    labels.order.provenance(root)
    setup = base.f.model()
    groups = {v: defaultdict(lambda: defaultdict(Counter)) for v in labels.VIEWS}
    unique = {v: defaultdict(set) for v in labels.VIEWS}
    for i, rec in enumerate(base.a.ARCH.m.source(root)):
        # Score only after all masks for this run have been emitted.
        forecasts = {mode: list(observe(setup, archive(rec, i, mode))) for mode in base.b.MODES}
        refs = labels.reference(rec)
        tags = labels.order.ordering(rec)
        pairs, first = labels.groups(refs)
        phases = {v: labels.phases(refs, tags, v) for v in labels.VIEWS}
        for mode, masks in forecasts.items():
            old = base.unpack(records.pop(f'{i}/{mode}'))[1]
            for view, states in phases.items():
                score_run(groups[view][mode], refs, states, first, pairs, masks, old,
                          i in base.f.trial.FULL, unique[view] if '/' in mode else None, i)
    check(not records)
    totals = {}
    for view, modes in groups.items():
        by_group = defaultdict(lambda: defaultdict(Counter))
        for mode, rows in modes.items():
            check(rows['all']['n'] == 6088 and rows['first']['n'] == 93
                  and rows['pairs_q03']['n'] == 3)
            for name in (mode.partition('/')[0], 'all_192') if '/' in mode else (mode,):
                group = by_group[name]
                for field, counts in rows.items():
                    group[field].update(counts)
                for arm in ('before', 'after'):
                    group['passed_all_four'][arm] += rows['passed'][arm] == 4
        check(by_group['all_192']['all']['n'] == 192*6088)
        totals[view] = dict(groups=by_group,
                            distinct_added={k: len(v) for k, v in unique[view].items()})
    return totals


def diagnostic(root=None):
    return dict(retrospective=True, ordinary=controls(),
                archive=score_archive(root) if root is not None else None,
                corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) in (1, 2))
    print(json.dumps(diagnostic(Path(sys.argv[1]) if len(sys.argv) == 2 else None),
                     sort_keys=True))
