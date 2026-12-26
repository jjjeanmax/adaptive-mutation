"""Freeze aggregate digests from PermitLog only. No document view is read."""
from collections import Counter
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys

from prepare129 import LAB, HERE, PINS, USE, KINDS, check, granted, read, record
from phase_obligation_projection import ProjectedObligations
from phase_document_votes import DocumentVotes, Event


MODES = ('parent', 'history', 'silent', 'reported')
VOTE = ' APPROVED by BUDGET OWNER'
SUBMIT = ' SUBMITTED by EMPLOYEE'
PLAN = ('Every Request Payment, joint type and positive document vote. Compare '
        'closed 131 type plus parent vote against feasible histories. Also count '
        'all advance/claim pairs and all opposite-vote pairs within each permit. '
        'Prefer fewer joint errors and more joint correct answers than parent. '
        'Drop all child votes silently or with a reported gap. No security labels.')


def event(e):
    for kind, prefix in zip(('claim', 'advance'), KINDS, strict=True):
        if not e.activity.startswith(prefix + ' '):
            continue
        suffix = e.activity[len(prefix):]
        action = {SUBMIT: 'submit', VOTE: 'vote',
                  ' REJECTED by EMPLOYEE': 'return'}.get(suffix)
        if granted(e, prefix):
            action = 'finish'
        elif not action and suffix.startswith(' REJECTED by '):
            action = 'reject'
        if action:
            return Event(e.ref, kind, action)
    if e.activity == USE:
        return Event(e.ref, '', 'use')
    return None


def predict(scope, events):
    old = ProjectedObligations(scope)
    methods = [DocumentVotes(scope) for _ in range(3)]
    parent = None
    for at, group in groupby(events, lambda e: e.at):
        rows = list(group)
        batch = tuple(v for e in rows if (v := event(e)) is not None)
        grants = tuple((e.ref, (e.kind,)) for e in batch if e.action == 'finish')
        uses = tuple(e.ref for e in batch if e.action == 'use')
        prior = old.settle(scope, at, grants, uses, complete=True)
        missing = tuple(e for e in batch if e.action != 'vote')
        clean, silent, reported = methods
        variants = (clean.settle(scope, at, batch, complete=True),
                    silent.settle(scope, at, missing, complete=True),
                    reported.settle(scope, at, missing, complete=missing == batch))
        for e in rows:
            if e.activity == USE:
                # The permit bit is a comparator, never an estimator input.
                base = tuple((kind, parent) for kind in prior.classes)
                yield e, (base, *variants), clean.reason
        actions = {e.activity for e in rows}
        if 'Permit' + SUBMIT in actions:
            parent = False
        if 'Permit' + VOTE in actions:
            parent = True if parent is not None and 'Permit' + SUBMIT not in actions else None


def freeze(folder):
    files = [Path(__file__), HERE/'prepare129.py'] + [
        LAB / ('phase_' + f + '.py') for f in
        ('document_votes', 'obligation_projection', 'obligation_link', 'invocation')]
    pins = {f.name: sha256(f.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for f in files}
    scopes, forecasts, errors = set(), {}, Counter()
    digest = sha256()
    for meta, events in read(folder, 'PermitLog'):
        scope = meta['id']
        check(scope not in scopes, 'duplicate permit')
        scopes.add(scope)
        for e, answers, reason in predict(scope, events):
            check(e.ref and e.ref not in forecasts and e.source == 'SYSTEM', 'bad request')
            forecasts[e.ref] = scope, e, answers
            digest.update(json.dumps(forecasts[e.ref], separators=(',', ':')).encode()+b'\n')
            if reason:
                errors[reason] += 1
    check((len(scopes), len(forecasts)) == (7065, 7541), 'population changed')
    return dict(pins=pins, source=PINS['PermitLog'], plan=PLAN, methods=list(MODES),
                predictions=digest.hexdigest(), requests=len(forecasts),
                stopped=dict(errors)), forecasts


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    snapshot, _ = freeze(Path(sys.argv[1]))
    record('frozen_votes191.json', snapshot, bool(sys.argv[2:]))
    print(snapshot)
