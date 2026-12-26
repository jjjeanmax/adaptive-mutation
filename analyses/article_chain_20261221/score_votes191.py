"""Join document views after checking the prediction freeze. Aggregates only."""
from collections import Counter, defaultdict
from itertools import combinations, groupby
from pathlib import Path
import sys

from predict_votes191 import MODES, PINS, KINDS, USE, VOTE, SUBMIT, freeze, read, check, record


def truth(folder, forecasts):
    refs = {}
    outside = 0
    files = ('InternationalDeclarations', 'PrepaidTravelCost')
    for name, prefix, kind in zip(files, KINDS, ('claim', 'advance'), strict=True):
        for meta, events in read(folder, name):
            for use in events:
                if use.activity != USE:
                    continue
                if use.ref not in forecasts:
                    outside += 1
                    continue
                scope, original, _ = forecasts[use.ref]
                check(meta['Permit id'] == scope and original == use and use.ref not in refs,
                      'document and use mismatch')
                starts = [e.at for e in events if e.activity == prefix + SUBMIT and e.at < use.at]
                check(starts and starts.count(max(starts)) == 1, 'uncertain version')
                begin = max(starts)
                votes = [e.at for e in events if e.activity == prefix + VOTE]
                check(begin not in votes and use.at not in votes, 'vote time tied')
                refs[use.ref] = kind, any(begin < v < use.at for v in votes)
    check(refs.keys() == forecasts.keys(), 'missing reference')
    return refs, outside


def tally(outcomes):
    c = Counter(outcomes)
    return {k: c[k] for k in ('correct', 'wrong', 'unknown')}


def compare_scopes(folder, ref):
    """Direct comparison of source records, even if the old class is missing."""
    counts = Counter()
    for _, events in read(folder, 'PermitLog'):
        start = last_vote = None
        for at, batch in groupby(events, lambda e: e.at):
            batch = tuple(batch)
            for e in batch:
                if e.activity == USE:
                    check(start is not None, 'no permit submission')
                    parent = last_vote is not None and last_vote > start
                    key = ('parent' if parent else 'no_parent') + (
                        '_document' if ref[e.ref][1] else '_no_document')
                    counts[key] += 1
            for e in batch:
                if e.activity == 'Permit' + SUBMIT:
                    start = at
                if e.activity == 'Permit' + VOTE:
                    last_vote = at
    return dict(counts)


def result(options, target):
    if len(options) != 1 or None in options:
        return 'unknown'
    return 'correct' if target in options else 'wrong'


def pair(left, right):
    if 'wrong' in (left, right):
        return 'wrong'
    return 'correct' if left == right == 'correct' else 'unknown'


def evaluate(folder):
    frozen, forecasts = freeze(folder)
    record('frozen_votes191.json', frozen, False)
    ref, outside = truth(folder, forecasts)
    groups = defaultdict(list)
    for k, (scope, _, _) in forecasts.items():
        groups[scope].append(k)
    pairs = defaultdict(list)
    for ids in groups.values():
        for a, b in combinations(ids, 2):
            kinds = ref[a][0] != ref[b][0]
            votes = ref[a][1] != ref[b][1]
            for name, keep in [('all', True), ('kinds', kinds), ('votes', votes),
                               ('both', kinds and votes), ('vote_same_kind', votes and not kinds)]:
                if keep:
                    pairs[name].append((a, b))
    methods, by_method = {}, {}
    for j, method in enumerate(MODES):
        joint, types, signals = {}, {}, {}
        excluded = 0
        for key, (_, _, values) in forecasts.items():
            opts = values[j]
            kind, bit = ref[key]
            joint[key] = result(set(opts), ref[key])
            types[key] = result({x for x, _ in opts}, kind)
            signals[key] = result({x for _, x in opts}, bit)
            excluded += bool(opts) and ref[key] not in opts
        by_method[method] = joint
        matched = {}
        for tag, sample in pairs.items():
            matched[tag] = dict(
                joint=tally(pair(joint[a], joint[b]) for a, b in sample),
                vote=tally(pair(signals[a], signals[b]) for a, b in sample),
                permits=len({forecasts[a][0] for a, _ in sample}))
        methods[method] = dict(joint=tally(joint.values()), kind=tally(types.values()),
                               vote=tally(signals.values()), excluded=excluded, pairs=matched,
                               present=tally(joint[k] for k, (_, v) in ref.items() if v),
                               absent=tally(joint[k] for k, (_, v) in ref.items() if not v))
    changes = Counter(by_method['parent'][k] + '_to_' + by_method['history'][k] for k in ref)
    return dict(sources=PINS, outside=outside, requests=len(ref), permits=len(groups),
                source_comparison=compare_scopes(folder, ref), changes=dict(changes), methods=methods)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    report = evaluate(Path(sys.argv[1]))
    # Keep the original result file and freeze the two later tabulations separately.
    extra = {k: report.pop(k) for k in ('source_comparison', 'changes')}
    for filename, values in [('result_votes191.json', report), ('comparison_votes191.json', extra)]:
        record(filename, values, bool(sys.argv[2:]) and not (Path(__file__).parent / filename).exists())
        record(filename, values, False)
    print(extra)
    print(report['requests'], report['permits'], report['outside'])
    for name, row in report['methods'].items():
        print(name, *(tuple(row[k].values()) for k in ('joint', 'kind', 'vote', 'present', 'absent')),
              'excluded', row['excluded'])
        for tag, group in row['pairs'].items():
            print(tag, group['permits'], tuple(group['joint'].values()), tuple(group['vote'].values()))
