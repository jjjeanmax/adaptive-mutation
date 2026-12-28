"""Passive 285R. Inputs are pinned. Output contains counts only."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import capture281f as older
import diagnostic284 as ref
from capture281f import HERE, base, check, control
from phase_reopen_scope import Masks, ReopenScope
from phase_request_arrival import Call, Result, Seen
from phase_request_outcome_history import Note

DEST = HERE / 'audit285r.json'
PLAN = '4ab76deb3767e0b14d60234fc5235421ef3584846dd45c43254062ed322c73b1'
SEALED = '971ef5392212fa2fbabda0362d3247ccc9b4bb6bb7f7c68e34e405d89194e0dc'
CAUSES = {'reason': (409, None, False), 'absent': (None, None, False),
          'generic': (None, False, False), 'shared': (401, False, True),
          'no_code': (None, False, True)}
LOSS = ('intact', 'first', 'reads', 'silent')
STEPS = (25, 100, 150, 250, 251)


def project(events, step, cause, loss):
    """Implement the routine projection from the raw rows, without task labels."""
    key, notes, receipts = 'waiting', (), ()
    for i, row in enumerate(events, 1):
        method, site, kind = row[:3]
        q = Call('item'+str(i), key, method, site, kind)
        at = i*step*1_000_000
        yield at, q, receipts, None, None, notes
        status = row[3]
        bit, checked = None, False
        if status == 409:
            check(method == 'POST')
            status, bit, checked = CAUSES[cause]
        elif method == 'POST':
            check(status == 200)
            bit, checked, key = True, True, 'v'+str(i)
        else:
            check(method == 'GET' and status == 200)
        yield Result(q.token, key, status, False), bit, None, checked
        receipts, notes = (), ()
        if not (loss == 'silent' or (loss == 'first' and i == 1)
                or (loss == 'reads' and method == 'GET')):
            receipts = (Seen(q.token, key, at+1),)
            notes = (Note(q.token, q.before, key, at+1, at+1, status == 200),)


def replay(src, setup):
    observer = ReopenScope(*setup)
    rows = []
    for at, q, receipts, notice, change, notes in src:
        masks = observer.estimate(at, q, receipts, notes=notes, notice=notice, change=change)
        check(all(0 < m <= 63 for m in masks))
        check(all(x | y == y for x, y in zip(masks, masks[1:])))
        check(masks.possible in (masks.uncertain, masks.uncertain | 1))
        rows.append((q.method, masks))
        result, bit, size, verified = next(src)
        observer.close(result, bit, size=size, access_source=verified)
        check(not observer.broken)
    return tuple(rows)


def prior(entry, values):
    data, n, digest = entry
    raw = zlib.decompress(b64decode(data, validate=True))
    check(sha256(raw).hexdigest() == digest and len(raw) == n*3 and len(values) == n)
    check(bytes(x.direct for x in values) == raw[::3])
    check(bytes(x.original for x in values) == raw[2::3])


def count(cell, masks, phase):
    truth = 1 << phase
    for name, value in zip(Masks._fields, masks, strict=True):
        x = cell[name]
        x['n'] += 1
        x['correct'] += value == truth
        x['wrong'] += value.bit_count() == 1 and value != truth
        x['ambiguous'] += value.bit_count() > 1
        x['excluded'] += not value & truth
        x['width_sum'] += value.bit_count()
        x['changed'] += value != masks.original
        x['lost'] += masks.original == truth and value != truth
        x['new_exclusions'] += bool(masks.original & truth) and not value & truth


def counters():
    return defaultdict(lambda: defaultdict(Counter))


def routine(setup, saved):
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    check(len(jobs) == 150)
    tables, details = counters(), counters()
    for cause in CAUSES:
        for loss in LOSS:
            for step in STEPS:
                reads = []
                for job in jobs:
                    events = job['events']
                    data = replay(project(events, step, cause, loss), setup)
                    check(len(data) == len(events))
                    n = 0
                    for row, (method, masks) in zip(events, data, strict=True):
                        check(method == row[0])
                        if method == 'GET':
                            reads.append(masks)
                        k = f'{cause}/{loss}/{method}'
                        count(tables[k], masks, 0)
                        count(details[f'{k}/step{step}'], masks, 0)
                        count(details[f'{k}/wait{job["failures"]}'], masks, 0)
                        cycle = n + int(method == 'POST')
                        count(details[f'{k}/cycle{cycle}'], masks, 0)
                        if method == 'POST' and row[3] == 200:
                            n += 1
                check(len(reads) == 675)
                if cause in ('shared', 'reason') and loss in ('intact', 'silent'):
                    tag = 'common_error' if cause == 'shared' else 'verified_success'
                    mode = 'clean' if loss == 'intact' else 'silent'
                    prior(saved['stress'][f'{tag}/{mode}/{step}'], reads)
    check(len(tables) == 40 and all(c['original']['n'] == 3375 for c in tables.values()))
    for method, hits, misses in [('POST', 282, 780), ('GET', 885, 1896)]:
        d = tables['shared/first/'+method]['direct']
        check((d['correct'], d['excluded']) == (hits, misses))
    return dict(total=tables, by_factor=details)


def archive(root, setup, saved):
    ref.labels.order.provenance(root)
    tables = counters()
    for i, rec in enumerate(base.a.ARCH.m.source(root)):
        rows = replay(base.archive(rec, i, 'clean'), setup)
        prior(saved['records'][f'{i}/clean'], [x for _, x in rows])
        refs = ref.labels.reference(rec)
        tags = ref.labels.order.ordering(rec)
        for view in ref.labels.VIEWS:
            labels = ref.labels.phases(refs, tags, view)
            for (method, masks), phase in zip(rows, labels, strict=True):
                for part in ('all', method, f'q{phase}'):
                    count(tables[f'{view}/{part}'], masks, phase)
    check(i == 11 and all(tables[v+'/all']['original']['n'] == 6088 for v in ref.labels.VIEWS))
    return tables


def audit(root=None, *, include_routine=True):
    paths = [HERE/'PLAN285R.md', control.old.SOURCE, older.DEST, Path(__file__),
             base.a.LAB/'phase_reopen_scope.py', Path(ref.__file__)]
    pins = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in paths}
    check(pins['PLAN285R.md'] == PLAN and pins[control.old.SOURCE.name] == ref.ORDINARY)
    check(pins[older.DEST.name] == SEALED)
    saved = json.loads(older.DEST.read_bytes())
    check(saved['pins'] == older.pins())
    setup = base.f.model()
    out = dict(pins=pins, delivery=None, corporate=None)
    if include_routine:
        out['routine'] = routine(setup, saved)
    if root is not None:
        out['archive'] = archive(root, setup, saved)
    return out


if __name__ == '__main__':
    check(len(sys.argv) <= 2)
    result = audit(Path(sys.argv[1]) if len(sys.argv) == 2 else None)
    if DEST.exists():
        saved = json.loads(DEST.read_bytes())
        check(all(saved[k] == v for k, v in result.items()))
        print('Verified', ', '.join(result))
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
