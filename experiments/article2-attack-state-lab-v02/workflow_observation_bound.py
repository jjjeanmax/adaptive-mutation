"""Descriptive TEST bound for deterministic classifiers of the declared current FD vector.

Use only after sealing predictions. No fitted rule or recommended threshold is exported.
Missing input abstains. Every other outcome can be represented by the subset of vectors
that trigger an alert. Each vector costs the set of whole absent-task sessions in which
it occurs; selecting several costs their union.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path


def bound(rows, names, code, absent_sessions):
    absence = set(absent_sessions)
    if not absence:
        raise ValueError('verified absent sessions required')
    budget = len(absence) // 20
    negatives = defaultdict(set)
    hits = defaultdict(int)
    positives = 0
    for row in rows:
        y = row['Y'][code]
        positives += y == 1
        if not row['source_eligible']:
            continue
        vector = tuple((row['availability'][name], row['X'][name]) for name in names)
        sid = row['component_id'] + '/' + row['identity']['parent_server_session_id']
        if sid in absence:
            negatives[vector].add(sid)
        hits[vector] += y == 1
    # Dynamic programming over exact sets of falsely marked sessions.
    # If two choices have the same false sessions, the larger number of hits dominates.
    best = {frozenset(): 0}
    for vector, reward in hits.items():
        cost = negatives[vector]
        if reward == 0 or len(cost) > budget:
            continue
        for used, old in list(best.items()):
            combined = used.union(cost)
            if len(combined) <= budget:
                best[combined] = max(old + reward, best.get(combined, 0))
    return dict(known_positive_ticks=positives, eligible_distinct_vectors=len(hits),
                absent_sessions=len(absence), max_false_sessions=budget,
                maximum_detectable_positive_ticks=max(best.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', choices=('v1','v2'))
    parser.add_argument('study', type=Path)
    args = parser.parse_args()
    if args.profile == 'v1':
        from workflow_fd_v1.admission import load_partition
    else:
        from workflow_fd_v2.admission import load_partition
    data = load_partition(args.study, 'TEST', with_truth=True).record()
    result = {c: bound(data['rows'], data['feature_names'], c,
                       data['provenance']['absent_sessions_by_code'][c]) for c in data['codes']}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
