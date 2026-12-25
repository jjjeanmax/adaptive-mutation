"""Descriptive BPI 2020 approval replay. No trace IDs, payment data or phase labels in output."""
import argparse
from collections import Counter
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET


HERE = Path(__file__).resolve().parent
PINS = {
    'DomesticDeclarations': ('0bc3312acf0b9ee5ae6f4ebe9df204005ef11665d62f2d21dd04995161d7532b',
                             10500, 56437, 'Declaration'),
    'RequestForPayment': ('028e2d645153190200b2ea998747efa02cf1beb6f83db62598963cf391f114b1',
                          6886, 36796, 'Request For Payment'),
}
MODES = ('clean', 'delay60', 'lost_grant', 'lost_suffix', 'reported_gap')
RULES = ('latest', 'revision')
CATEGORIES = ('matches', 'stale', 'unconfirmed', 'unknown')


class Event(NamedTuple):
    at: int
    kind: str
    ref: str


def check(ok):
    if not ok:
        raise ValueError('inconsistent BPI data or replay')


def fields(element):
    values = {a.get('key'): a.get('value') for a in element if a.get('key')}
    check(len(values) == sum(bool(a.get('key')) for a in element))
    return values


def documents(folder, name):
    """Hash the downloaded gzip before parsing. Each trace is one document."""
    pin, n_cases, n_events, prefix = PINS[name]
    data = (folder / (name + '.gz')).read_bytes()
    check(sha256(data).hexdigest() == pin)
    seen, event_ids = set(), set()
    for trace in ET.fromstring(gzip.decompress(data)).findall('{*}trace'):
        key = fields(trace)['concept:name']
        check(key and key not in seen)
        seen.add(key)
        rows = []
        for element in trace.findall('{*}event'):
            row = fields(element)
            ref = row['id']
            check(ref and ref not in event_ids)
            event_ids.add(ref)
            t = datetime.fromisoformat(row['time:timestamp'])
            check(t.tzinfo is not None and not t.microsecond)
            activity, actor = row['concept:name'], row['org:resource']
            if activity == 'Request Payment':
                check(actor == 'SYSTEM')
                kind = 'use'
            elif activity == prefix + ' SUBMITTED by EMPLOYEE':
                check(actor == 'STAFF MEMBER')
                kind = 'submit'
            elif activity.startswith(prefix + ' FINAL_APPROVED by '):
                check(actor == 'STAFF MEMBER')
                kind = 'grant'
            elif activity.startswith(prefix + ' REJECTED by '):
                kind = 'reject'
            else:
                continue
            rows.append(Event(int(t.timestamp()), kind, ref))
        yield rows
    check((len(seen), len(event_ids)) == (n_cases, n_events))


def latest(events):
    if not events:
        return None
    t = max(e.at for e in events)
    top = [e.ref for e in events if e.at == t]
    return top[0] if len(top) == 1 else None


def predict(prefix, *, complete=True):
    """Only records already available at the snapshot. No target, role or document metadata."""
    grants = [e for e in prefix if e.kind == 'grant']
    simple = latest(grants)
    submissions = [e for e in prefix if e.kind == 'submit']
    if not complete or not latest(submissions):
        return simple, None
    revision = max(e.at for e in submissions)
    # A same-second conflict is not resolved using the XML order.
    current = [e.ref for e in grants if e.at > revision]
    if len(current) != 1 or any(e.at >= revision and e.kind == 'reject' for e in prefix):
        return simple, None
    return simple, current[0]


def audit_reference(prefix):
    """Full recorded prefix, independently checking the interval of each candidate grant."""
    valid = []
    for grant in prefix:
        if grant.kind != 'grant':
            continue
        submissions = [s for s in prefix if s.kind == 'submit' and s.at < grant.at]
        if not submissions:
            continue
        start = max(s.at for s in submissions)
        if sum(s.at == start for s in submissions) != 1:
            continue
        if any(s.kind == 'submit' and s.at >= grant.at for s in prefix):
            continue
        if any(s.kind == 'reject' and s.at >= start for s in prefix):
            continue
        valid.append(grant.ref)
    return valid[0] if len(valid) == 1 else None


def replay(rows):
    uses = [e for e in rows if e.kind == 'use']
    check(len(uses) <= 1)
    if not uses:
        return None
    at = uses[0].at
    original = [e for e in rows if e.at < at]
    grants = [e for e in original if e.kind == 'grant']
    target = audit_reference(original)
    tied = any(e.kind == 'grant' and e.at == at for e in rows)
    # Stress masks are created by the auditor. They never reach either decision rule.
    last = max((e.at for e in grants), default=None)
    before_last = [e.at for e in grants if e.at < last]
    cutoff = max(before_last) if before_last else None
    # Matched loss controls only on cases with grants in two distinct seconds.
    # All other cases remain in the population with exactly their clean observations.
    suffix = original if cutoff is None else [e for e in original if e.at <= cutoff]
    inputs = {
        'clean': original,
        'delay60': [e for e in original if e.kind != 'grant' or e.at + 60 < at],
        'lost_grant': original if cutoff is None else [
            e for e in original if e.kind != 'grant' or e.at != last],
        'lost_suffix': suffix,
        'reported_gap': suffix,
    }
    outcomes = {}
    for mode, prefix in inputs.items():
        guesses = predict(prefix, complete=mode != 'reported_gap' or cutoff is None)
        for rule, guess in zip(RULES, guesses, strict=True):
            if guess is None:
                result = 'unknown'
            elif target is None:
                result = 'unconfirmed'
            else:
                result = 'matches' if target == guess else 'stale'
            outcomes[mode, rule] = result
    flags = dict(requests=1, resubmitted=int(sum(e.kind == 'submit' for e in original) > 1),
                 multiple_grants=int(len(grants) > 1), loss_cases=int(cutoff is not None),
                 supported=int(target is not None),
                 tied_only=int(not grants and tied), no_grant_by_request=int(not grants and not tied),
                 other_ambiguous=int(bool(grants) and target is None))
    return flags, outcomes


def aggregate(documents):
    totals = Counter()
    table = {mode: {rule: dict.fromkeys(CATEGORIES, 0) for rule in RULES} for mode in MODES}
    for rows in documents:
        totals['documents'] += 1
        scored = replay(rows)
        if scored is None:
            totals['without_request'] += 1
            continue
        flags, outcomes = scored
        totals.update(flags)
        for (mode, rule), status in outcomes.items():
            table[mode][rule][status] += 1
    n = totals['requests']
    check(totals['documents'] == n + totals['without_request'])
    check(n == sum(totals[k] for k in ('supported', 'tied_only', 'no_grant_by_request', 'other_ambiguous')))
    check(all(sum(row.values()) == n for rules in table.values() for row in rules.values()))
    return dict(counts=dict(totals), comparisons=table)


def run(folder):
    results = {name: aggregate(documents(folder, name)) for name in PINS}
    total = Counter()
    for r in results.values():
        total.update(r['counts'])
    combined = {mode: {rule: {c: sum(r['comparisons'][mode][rule][c] for r in results.values())
                              for c in CATEGORIES} for rule in RULES} for mode in MODES}
    return dict(source_sha256={k: v[0] for k, v in PINS.items()}, logs=results,
                pooled=dict(counts=dict(total), comparisons=combined))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true', help='create or replace the aggregate snapshot')
    args = parser.parse_args()
    output = HERE / 'bpi159.json'
    result = run(args.folder)
    if args.write:
        output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    else:
        check(result == json.loads(output.read_text(encoding='utf-8')))
    print('BPI 159 OK', result['pooled']['counts'])
