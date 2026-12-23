"""Frozen replay. Only training labels are used to select the population."""
import argparse
from collections import Counter, defaultdict
from itertools import groupby
import json

import cloud_check as aws
from cloud_check import HERE, ROLES, require
from prefix import stream
from role_limit import read


SNAPSHOT = HERE / 'past_role_counts.json'
RULES = ('constant', 'op', 'history', 'op_clean', 'history_clean')
BOTH = 2


def predict(counts, clean=False):
    a, b = counts
    if a == b or (clean and min(a, b) > 0):
        return BOTH
    return int(a < b)


def answers(counts):
    return [predict(key) for key in counts] + [predict(key, True) for key in counts[1:]]


def support(groups):
    """Post hoc diagnostic. Never use follow-up labels for table lookup or fitting."""
    earlier = {key for key, rows in groups.items() if rows[0][0]}
    mixed = {key for key, rows in groups.items() if len({r[2] for r in rows}) == 2}
    scores = {rule: [[0]*3 for _ in ROLES] for rule in RULES}
    gaps = []
    for key in mixed:
        for _, pred, y, t in groups[key]:
            for rule, p in zip(RULES, pred):
                scores[rule][y][BOTH if p == BOTH else int(p != y)] += 1
            gaps.append(min(abs(t-u) for _, _, role, u in groups[key] if role != y))
    return dict(test_groups=len(groups), previously_mixed=len(earlier),
                mixed_in_test=len(mixed), mixed_both_periods=len(earlier & mixed),
                min_gap_seconds=min(gaps, default=None), mixed_test_scores=scores)


def freeze(records):
    tables = [defaultdict(lambda: [0, 0]) for _ in range(3)]
    def day(item):
        return item[0] // 86400
    days = 0
    cut = None
    patterns = Counter()
    diagnostics = defaultdict(list)
    for current, daily in groupby(records, day):
        days += 1
        for stamp, keys, role in daily:
            if role not in ROLES:
                continue
            if cut is None:
                for key, table in zip(keys, tables):
                    table[key][ROLES.index(role)] += 1
            else:
                counts = [table.get(key, (0, 0)) for key, table in zip(keys, tables)]
                choices = answers(counts)
                overlap = int(all(counts[1]))
                status = [int(sum(pair) == 0) for pair in counts[1:]]
                patterns[(overlap, *status, *choices, ROLES.index(role))] += 1
                diagnostics[keys[1]].append((overlap, choices, ROLES.index(role), stamp))
        if cut is None and min(tables[0][()]) >= 20:
            cut = days
    require(cut is not None and patterns, 'insufficient follow-up')
    return dict(train_days_with_records=cut, test_days_with_records=days-cut,
                train=list(tables[0][()]),
                overlap_groups=sum(all(pair) for pair in tables[1].values()),
                after_scoring=support(diagnostics),
                patterns=[[*key, n] for key, n in sorted(patterns.items())])


def evaluate(saved):
    out = {}
    require(min(saved['train']) >= 20, 'cut too early')
    for shared in [False, True]:
        tests = [[0, 0], [0, 0]]
        totals = [0, 0]
        scores = {rule: [[0]*3 for _ in ROLES] for rule in RULES}
        transitions = {rule: [[[0]*3 for _ in range(3)] for _ in ROLES]
                       for rule in ['majority', 'clean']}
        for row in saved['patterns']:
            mixed, newop, newhistory, *pred, role, n = row
            require(all(type(x) is int and x in [0, 1] for x in (mixed, newop, newhistory, role))
                    and type(n) is int and n > 0 and len(pred) == 5
                    and all(type(x) is int and 0 <= x <= 2 for x in pred), 'pattern')
            require(newop <= newhistory and not (newop and mixed)
                    and (not newop or pred[1] == pred[3] == BOTH)
                    and (not newhistory or pred[2] == pred[4] == BOTH)
                    and (not mixed or pred[3] == BOTH)
                    and pred[0] == predict(saved['train']), 'invalid decision')
            if shared and not mixed:
                continue
            totals[role] += n
            tests[role][0] += newop*n
            tests[role][1] += newhistory*n
            bins = [BOTH if p == BOTH else int(p != role) for p in pred]
            for rule, index in zip(RULES, bins):
                scores[rule][role][index] += n
            for key, index in [('majority', 1), ('clean', 3)]:
                transitions[key][role][bins[index]][bins[index+1]] += n
        if not shared:
            require([a+b for a, b in zip(totals, saved['train'])]
                    == [aws.COUNTS[r] for r in ROLES], 'denominator')
        out['shared_in_past' if shared else 'all'] = dict(
            totals=totals, unseen=tests, scores=scores, transitions=transitions)
    return out


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--online', action='store_true')
    raw = json.loads(SNAPSHOT.read_text(encoding='utf-8'))
    if cli.parse_args().online:
        require(raw == freeze(stream(read(aws.URL, aws.SIZE, aws.SHA256))), 'replay changed')
    print(json.dumps(evaluate(raw)))
    print(json.dumps(raw['after_scoring']))
