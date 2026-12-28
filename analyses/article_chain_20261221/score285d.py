"""Retrospective controls only. Never assign timing to revised forecasts."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import score285c as s
import capture281e as legacy
from score285c import x, HERE, check, a, Call, Result, Decision, QueueEvent, Seen, Note
from phase_technical_retry import TechnicalRetry, Retry
from phase_request_source_alternatives import SourceAlternatives
from phase_request_two_lines import ALL

DEST = HERE/'scores285d.json'
SOURCE = 'c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db'
OLD = '80c42e8825ac6bb6429b5c5871358553a69fd3b88820804e990759f167158640'
ARMS = ('guard285c', 'keep', 'filter')


def tally(cell, masks, support, removed):
    for name, mask in zip(ARMS, masks, strict=True):
        t = cell.setdefault(name, Counter())
        t['n'] += 1
        t['correct'] += int(mask == 1)
        t['excluded'] += int(not mask & 1)
        t['uncertain'] += int(mask != 1 and mask & 1)
        t['different'] += int(mask != masks[0])
        t['lost_alternative'] += int(mask & masks[0] != masks[0])
        t['lost_correct'] += int(masks[0] == 1 and mask != 1)
        t['new_exclusion'] += int(bool(masks[0] & 1) and not mask & 1)
    cell['keep']['matched'] += int(support)
    cell['filter']['filtered'] += int(removed > 0)


def replay(job, setup, fault=None):
    base = x.AdmissionCause(*setup)
    keep, filtered = TechnicalRetry(*setup), TechnicalRetry(*setup, ablation=True)
    models = base, keep, filtered
    receipts = notes = ()
    wrong = 0
    forecasts = []
    for k, row in enumerate(job['rows']):
        q = Call(*row['q'])
        opening = q.method == 'POST'
        at, closed = row['at'], row['closed']
        claims = ()
        if not opening:
            e = row['evidence']
            claims = (QueueEvent(Call(*e[0]), *e[1:]),)
        votes = [m.forecast(at, q, receipts, notes=notes, claims=claims) for m in models]
        masks = tuple(v[1] for v in votes)
        check(votes[0][0] == votes[1][0] and keep.prior_mask == masks[0])
        check(masks[1] == (masks[0] | int(keep.support)))
        for model in (keep, filtered):
            for original, new in zip(base._states, model._states, strict=True):
                check(original.tracker.past == new.tracker.past)
                check(original.tracker.live == new.tracker.live)
        if not fault:
            check(masks[0] == row['masks'][-1])
        elif k and fault != 'flip':
            check(masks == (ALL,)*3 and not keep.support and not filtered.removed)
        kind = 'first' if not k else 'repeat' if opening else 'read'
        forecasts.append((kind, masks, keep.support, filtered.removed))
        r = Result(*row['result'])
        bit = r.status == 200 if opening else None
        batch = ()
        if opening:
            e = row['evidence']
            d = Decision(Call(*e[0]), *e[1:])
            batch = (d,)
            if not k:
                if fault == 'missing':
                    batch = ()
                elif fault == 'duplicate':
                    batch = (d, d)
                elif fault == 'foreign':
                    batch = (d._replace(call=q._replace(token='other')),)
                elif fault == 'late':
                    batch = (d._replace(received=closed),)
            if fault == 'flip' and not bit:
                batch = (d._replace(allowed=not d.allowed),)
            if job['client']:
                receipts = (Seen(q.token, r.after, closed),)
                notes = (Note(q.token, q.before, r.after, closed, closed, bit),)
        for model in models:
            model.close(r, bit, access_source=opening, decisions=batch, closed=closed)
            check(not model.broken and model.cause == base.cause)
        if fault == 'flip' and opening and not bit:
            check({row['cause'], keep.cause} == {'busy', 'policy'})
            wrong += 1
        elif not fault:
            check(keep.cause == row['cause'])
        elif not k and fault != 'flip':
            check(keep.unknown and keep.cause is None)
    return forecasts, wrong


def numerical(setup):
    data = s.load(x.OBS, s.OBS)
    check(x.pins() == data['pins'])
    rows = data['rows']
    modes = ('clean', 'duplicate', 'missing', 'foreign', 'late', 'flip')
    forecasts = {mode: [replay(job, setup, None if mode == 'clean' else mode)
                        for job in rows] for mode in modes}
    truth = s.load(x.OUT, s.OUT)
    check(truth['observations'] == s.OBS)
    s.compare(rows, truth['ledger'])
    results = {}
    for mode, traces in forecasts.items():
        stats = defaultdict(dict)
        for (events, _), (_, n, client, order, _) in zip(traces, truth['ledger'], strict=True):
            for kind, masks, support, removed in events:
                for key in ('all', kind, f'{kind}_client_{int(client)}', f'{kind}_size_{n}',
                            f'{kind}_order_{order or "empty"}',
                            f'{kind}_client_{int(client)}_order_{order or "empty"}'):
                    tally(stats[key], masks, support, removed)
        check(stats['all']['keep']['n'] == 1312)
        results[mode] = dict(groups=stats, false_cause=sum(w for _, w in traces))
    return results


def readiness(setup):
    """247C has a separate readiness indication, not a SQLite callback.

    Feed only the closed previous job's non-readiness after a 409.
    The gap is between planned starts. Close at start+1 logical tick.
    """
    source = legacy.control.old.SOURCE
    check(a.c.digest(source) == SOURCE and a.c.digest(legacy.DEST) == OLD)
    study = json.loads(legacy.DEST.read_bytes())['records']
    runs = json.loads(source.read_bytes())['runs']
    stats = defaultdict(dict)
    for step in legacy.control.old.STEPS:
        verified = legacy.base.unpack(study[f'verified_success/clean/{step}'])[1]
        reads = []
        for job in runs:
            stream = legacy.project(job['events'], 'verified_success', 'clean', step)
            marks = iter(job['readiness'])
            model = SourceAlternatives(*setup)
            prev = None
            for at, q, receipts, notice, change, notes in stream:
                pair = model.estimate(at, q, receipts, notes=notes)
                check(pair.direct == pair.waiting)
                before = pair.possible
                valid = prev is not None and prev.matches(q, at)
                for key in ('all', q.method, f'{q.method}_{step}'):
                    for name, mask in (('hidden', before), ('prior_unready', before | int(valid))):
                        t = stats[key].setdefault(name, Counter())
                        t['n'] += 1
                        t['correct'] += int(mask == 1)
                        t['excluded'] += int(not mask & 1)
                        t['uncertain'] += int(mask != 1 and mask & 1)
                        t['changed'] += int(mask != before)
                        t['matched'] += int(valid and name == 'prior_unready')
                if q.method == 'GET':
                    reads.append(before)
                r, bit, size, verified_bit = next(stream)
                model.close(r, bit, access_source=verified_bit)
                check(not model.broken)
                released = next(marks)
                prev = None
                if released is False and r.status == 409 and q.before == r.after:
                    prev = Retry(q, at, at+1)
            check(next(marks, 'end') == 'end')
        check(bytes(reads) == verified)
    check(stats['all']['hidden']['n'] == 6750)
    return stats


def report():
    setup = x.f.model()
    return dict(pins={p.name:a.c.digest(p) for p in (HERE/'PLAN285D.md', Path(__file__),
                a.LAB/'phase_technical_retry.py', HERE/'score285c.py')},
                numerical=numerical(setup), readiness=readiness(setup),
                retrospective=True, delivery=None, corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(x.c.verify_or_write(DEST, report(), sys.argv[1:] == ['--write']))
