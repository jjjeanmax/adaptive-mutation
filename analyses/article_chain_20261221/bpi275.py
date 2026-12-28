"""Exploratory BPI 2020 revision boundaries, measured in event time only.

The auditor selects the first retained second strictly inside each new revision.
No event at that second is visible to the rules. A carry is a pre-revision grant
still selected in this prefix, not an observed payment, incident or phase label.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from bpi159 import HERE, PINS, check, documents, latest


OUT = HERE / 'bpi275.json'
KEYS = (
    'documents', 'revised_documents', 'resubmissions', 'tied_boundary',
    'next_submit_without_probe', 'end_without_probe', 'probes', 'tied_probe',
    'first_grant_only', 'first_reject_only', 'first_use_only',
    'grants_in_both_adjacent_revisions', 'documents_with_grant_pair',
    'carry_latest', 'carry_reset_submit',
    'carry_missing_submit', 'carry_missing_submit_reset_reject',
)


def carry(prefix, *, reset_submit=True, reset_reject=False):
    """Choose a unique latest grant. A reset at its second also invalidates it."""
    grants = [e for e in prefix if e.kind == 'grant']
    if latest(grants) is None:
        return False
    t = max(e.at for e in grants)
    if reset_submit:
        submitted = [e for e in prefix if e.kind == 'submit']
        if latest(submitted) is None or any(e.at >= t for e in submitted):
            return False
    return not reset_reject or not any(e.at >= t and e.kind == 'reject' for e in prefix)


def replay(events):
    counts = Counter(documents=1)
    starts = sorted(e.at for e in events if e.kind == 'submit')
    if len(starts) < 2:
        return counts
    counts.update(revised_documents=1, resubmissions=len(starts) - 1)
    times = Counter(e.at for e in events)
    for i, t in enumerate(starts[1:], 1):
        if times[t] != 1:
            counts['tied_boundary'] += 1
            continue
        stop = starts[i + 1] if i + 1 < len(starts) else None
        inside = [e for e in events if t < e.at and (stop is None or e.at < stop)]
        if not inside:
            key = 'end_without_probe' if stop is None else 'next_submit_without_probe'
            counts[key] += 1
            continue
        at = min(e.at for e in inside)
        prefix = [e for e in events if e.at < at]
        # Mask this one marker only. No indicator of loss reaches the rule.
        missing = [e for e in prefix if e.at != t]
        counts['probes'] += 1
        counts['carry_latest'] += carry(prefix, reset_submit=False)
        counts['carry_reset_submit'] += carry(prefix)
        counts['carry_missing_submit'] += carry(missing)
        counts['carry_missing_submit_reset_reject'] += carry(missing, reset_reject=True)
        # Descriptive checks below use future rows only for stratification.
        first = [e.kind for e in inside if e.at == at]
        counts['tied_probe' if len(first) > 1 else 'first_' + first[0] + '_only'] += 1
        previous = any(e.kind == 'grant' and starts[i - 1] < e.at < t for e in prefix)
        current = any(e.kind == 'grant' for e in inside)
        counts['grants_in_both_adjacent_revisions'] += previous and current
    counts['documents_with_grant_pair'] = int(counts['grants_in_both_adjacent_revisions'] > 0)
    return counts


def aggregate(traces):
    counts = Counter(dict.fromkeys(KEYS, 0))
    for trace in traces:
        counts.update(replay(trace))
    check(counts['resubmissions'] == sum(counts[k] for k in (
        'probes', 'tied_boundary', 'next_submit_without_probe', 'end_without_probe')))
    check(counts['probes'] == sum(counts[k] for k in (
        'tied_probe', 'first_grant_only', 'first_reject_only', 'first_use_only')))
    return dict(counts)


def run(folder):
    logs = {name: aggregate(documents(folder, name)) for name in PINS}
    return dict(source_sha256={k: v[0] for k, v in PINS.items()}, logs=logs,
                pooled={k: sum(row[k] for row in logs.values()) for k in KEYS},
                clock='event_seconds', delivery=None, phase_labels=None)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = run(args.folder)
    if args.write:
        OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    else:
        check(result == json.loads(OUT.read_text(encoding='utf-8')))
    print('BPI 275 OK', result['pooled'])
