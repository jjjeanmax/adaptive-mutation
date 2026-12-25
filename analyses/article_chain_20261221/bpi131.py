"""Descriptive BPI 2020 document classes. Aggregate output only, no attack labels."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import json
import sys
from typing import NamedTuple

from prepare129 import USE, KINDS, PINS, read, granted, check, record
from phase_obligation_projection import Projection, ProjectedObligations
from score129 import basis

DONE = 'Payment Handled'
KINDS_BY_FILE = (('InternationalDeclarations', KINDS[0], 'claim'),
                 ('PrepaidTravelCost', KINDS[1], 'advance'))
MODES = ('clean', 'lost', 'reported')
RULES = ('latest', 'before', 'closed')


class Guess(NamedTuple):
    latest: str | None
    before: Projection
    closed: Projection
    chain: str | None


class Reference(NamedTuple):
    scope: str
    event: tuple
    kind: str
    approval: str | None
    request: tuple | None


def infer(scope, events, mode):
    """Two forward-only association problems in the permit view.

    Reference-only IDs are not supplied. Request classes are never revised
    when a later handling record appears.
    """
    check(mode in MODES, 'mode')
    approvals = ProjectedObligations(scope)
    pending = ProjectedObligations(scope)
    previous = most_recent_request_class = None
    links = {}
    dropped = False
    for at, batch in groupby(events, lambda e: e.at):
        rows = list(batch)
        grants = tuple(sorted((e.ref, (group,)) for e in rows
                              for _, prefix, group in KINDS_BY_FILE if granted(e, prefix)))
        requests = tuple(e.ref for e in rows if e.activity == USE)
        handled = tuple(e.ref for e in rows if e.activity == DONE)
        if not (grants or requests or handled):
            continue
        gap = bool(grants) and not dropped and mode != 'clean'
        dropped |= gap
        visible = grants[1:] if gap else grants
        # Both hypothetical answers use only seconds strictly before at.
        a = approvals.before(scope, at)
        b = pending.before(scope, at)
        ra = approvals.settle(scope, at, visible, requests,
                              complete=not (gap and mode == 'reported'))
        new = tuple((ref, ra.classes) for ref in requests)
        rb = pending.settle(scope, at, new, handled, complete=True)
        for e in rows:
            if e.activity == USE:
                links[e.ref] = ra.basis
                yield e, Guess(previous, a, ra, ra.basis)
            elif e.activity == DONE:
                yield e, Guess(most_recent_request_class, b, rb, links.get(rb.basis))
        if requests:
            # Latest request, then the latest approval strictly before that request.
            # Do not backfill the approval if it appeared in the same second.
            most_recent_request_class = previous if len(requests) == 1 else None
        if visible:
            previous = visible[0][1][0] if len(visible) == 1 else None


def predict(folder):
    result = {}
    for meta, events in read(folder, 'PermitLog'):
        scope = meta['id']
        maps = {}
        for mode in MODES:
            maps[mode] = {e.ref: (e, guess) for e, guess in infer(scope, events, mode)}
            check(len(maps[mode]) == sum(e.activity in (USE, DONE) for e in events),
                  'duplicate observation within permit')
        for ref, (e, _) in maps['clean'].items():
            check(ref not in result, 'duplicate observed ID')
            result[ref] = scope, e, {k: m[ref][1] for k, m in maps.items()}
    return result


def truth(folder):
    labels = {}
    for filename, prefix, group in KINDS_BY_FILE:
        for meta, events in read(folder, filename):
            q = [e for e in events if e.activity == USE]
            check(len(q) <= 1, 'nonunique document request')
            request = q[0] if q else None
            approval = basis(events, prefix, request.at)[0] if request else None
            for event in events:
                if event.activity in (USE, DONE):
                    check(event.ref not in labels, 'nonunique reference')
                    labels[event.ref] = Reference(meta.get('Permit id'), event, group,
                                                  approval, request)
    return labels


def choices(guess):
    return (guess.latest, guess.before.unanimous, guess.closed.unanimous)


def outcome(answer, target):
    return 'unknown' if answer is None else 'correct' if answer == target else 'wrong'


def report(folder):
    # Both files are public and previously inspected. There is no blindness claim.
    guesses = predict(folder)
    labels = truth(folder)
    groups = defaultdict(Counter)
    details = defaultdict(Counter)
    linkage = defaultdict(Counter)
    paired = Counter()
    seen_pairs = set()
    sizes = Counter(s for s, e, _ in guesses.values() if e.activity == USE)
    for ref, (scope, event, predictions) in guesses.items():
        source = labels[ref]
        check((scope, event) == (source.scope, source.event), 'projection mismatch')
        step = 'request' if event.activity == USE else 'handled'
        row = details[step]
        row['n'] += 1
        check(event.source == 'SYSTEM', 'non-system event')
        for mode, g in predictions.items():
            for method, answer in zip(RULES, choices(g), strict=True):
                key = step + '/' + mode + '/' + method
                result = outcome(answer, source.kind)
                groups[key][result] += 1
                groups[key]['n'] += 1
                if mode == 'clean':
                    for group in (source.kind, 'single' if sizes[scope] == 1 else 'other'):
                        groups[key + '/' + group][result] += 1
                        groups[key + '/' + group]['n'] += 1
        g = predictions['clean']
        row['closed_' + g.closed.reason] += 1
        if g.closed.unanimous:
            row['unanimous'] += 1
            if g.chain is None:
                row['unanimous_without_unique_approval'] += 1
            if g.closed.basis is None:
                row['unanimous_without_unique_predecessor'] += 1
        row['before_different'] += g.before.unanimous != g.closed.unanimous
        row['changed_from_latest_' + outcome(g.latest, source.kind)
            + '_to_' + outcome(g.closed.unanimous, source.kind)] += 1
        if source.approval is None:
            row['approval_not_verifiable'] += 1
        else:
            linkage[step + '/approval'][outcome(g.chain, source.approval)] += 1
        if step == 'request':
            continue
        req = source.request
        if not req:
            row['no_reference_request'] += 1
            continue
        check(req.ref in guesses and (scope, req) == guesses[req.ref][:2],
              'missing request in permit')
        check(req.ref not in seen_pairs, 'request paired twice')
        seen_pairs.add(req.ref)
        if req.at >= event.at:
            row['request_tied' if req.at == event.at else 'request_later'] += 1
            continue
        row['request_strictly_earlier'] += 1
        linkage[step + '/request'][outcome(g.closed.basis, req.ref)] += 1
        prior = guesses[req.ref][2]['clean']
        for k, a, b in zip(RULES, choices(prior), choices(g), strict=True):
            paired[k + '/' + outcome(a, source.kind) + '/' + outcome(b, source.kind)] += 1
        if prior.closed.unanimous == g.closed.unanimous == source.kind:
            paired['both_correct_and_linked' if g.closed.basis == req.ref
                   else 'both_correct_without_link'] += 1
    details['request']['without_handling'] = details['request']['n'] - len(seen_pairs)
    for ref, target in labels.items():
        if ref not in guesses:
            step = 'request' if target.event.activity == USE else 'handled'
            details[step]['outside_permit_view'] += 1
    check((details['request']['n'], details['handled']['n']) == (7541, 7544), 'size')
    return dict(descriptive_only=True, incident_labels=False, delivery_times=False,
                sources=PINS, counts=groups, detail=details, linkage=linkage, paired=paired)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result = report(Path(sys.argv[1]))
    record('bpi131_result.json', result, len(sys.argv) == 3)
    print(json.dumps(result['detail'], ensure_ascii=True, indent=2))
