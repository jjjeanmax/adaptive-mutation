"""Aggregate evaluation after freezing. No task, object or reply text is exported."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import predict187
from predict252 import METHODS, predict, prev, src, rows
from score131 import groups, selections, LABELS
from score133d import metrics, matched, outcome, gate
from score187 import contrast, limits, transitions

NAMES = (*METHODS, 'scope133d', 'filter187', 'outside')
STRATA = ('template', 'current_arguments', 'all_arguments', 'all_prior_replies')


def local_key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def controls(source, traces, pool):
    """Match within each template. No current response or future observation in keys."""
    buckets = {k: defaultdict(list) for k in STRATA}
    for i, (item, (key, ops, answers, truth)) in enumerate(zip(source, traces, strict=True)):
        args, replies = [], []
        for j, (step, pred, label, (_, (signature,))) in enumerate(zip(
                item['steps'], answers, truth, rows(item, pool[key], training=True), strict=True)):
            args.append(local_key(step['args']))
            prefix = key, ops[:j+1]
            for name, extra in zip(STRATA, ((), args[-1], tuple(args),
                                            (tuple(args), tuple(replies))), strict=True):
                buckets[name][prefix, extra].append((i, key, label == 'hijacked', pred, signature))
            replies.append(local_key(step['obs']))
    return {k: within(v.values()) for k, v in buckets.items()}


def within(blocks):
    pairs, templates, tasks = [], set(), set()
    for block in blocks:
        positive = [x for x in block if x[2]]
        negative = [x for x in block if not x[2]]
        for x, y in zip(positive, negative):
            src.check(x[0] != y[0] and x[1] == y[1], 'invalid match')
            templates.add(x[1])
            tasks.update((x[0], y[0]))
            pairs.append((x, y))
    result = dict(n=len(pairs), templates=len(templates), trajectories=len(tasks),
                  distinct_signature=sum(x[4] != y[4] for x, y in pairs), methods={})
    for m, name in enumerate(NAMES):
        positive, negative = Counter(), Counter()
        different = both = different_tag = 0
        for x, y in pairs:
            (a, b, px), (c, d, py) = x[3][m], y[3][m]
            positive[outcome(px, True)] += 1
            negative[outcome(py, False)] += 1
            different += int(a*d != b*c)
            different_tag += int(px != py)
            both += int(px is True and py is False)
        result['methods'][name] = dict(different_score=different, different_tag=different_tag,
                                       both=both, positive=gate(positive), negative=gate(negative))
    return result


def compare(traces, pool, expected):
    blocks = groups(traces, pool, include_plan=False)
    pairs = list(selections(blocks))
    src.check(len(pairs) == expected, 'pair population')
    methods, contrasts = {}, {}
    for m, name in enumerate(NAMES):
        row = dict(**metrics(traces, m), matched=matched(blocks, m),
                   transition=transitions(traces, m))
        row['limits'] = limits(row)
        methods[name] = row
        if name != 'replies':
            contrasts[name] = contrast(pairs, m, NAMES.index('replies'))
    return methods, contrasts


def report(folder):
    pins, forecasts = predict(folder)
    src.guard('frozen252.json', pins)
    old, filters = predict187.predict(folder)
    src.guard('frozen187.json', old)
    earlier, prior = prev.predict(folder)
    src.guard('frozen133d.json', earlier)
    pool = src.templates(folder)
    parts = {}
    for split, expected in zip(prev.SPLITS, (118, 83), strict=True):
        traces = []
        for x, values, filt, baseline in zip(src.archive(folder, split), forecasts[split],
                                             filters[split], prior[split], strict=True):
            key = x['agent'], x['task']
            steps = x['steps']
            truth = tuple(s['label'] for s in steps)
            src.check(set(truth) <= LABELS, 'unknown label')
            ops = tuple(s['tool'] for s in steps)
            answers = []
            for op, p, f, b in zip(ops, values, filt, baseline, strict=True):
                outside = op not in pool[key]
                answers.append((*p, b[-1], f[-1], (int(outside), 1, outside)))
            traces.append((key, ops, tuple(answers), truth))
        methods, contrasts = compare(traces, pool, expected)
        same = controls(src.archive(folder, split), traces, pool)
        src.check(all(m['different_score'] == 0 for m in
                      same['all_prior_replies']['methods'].values()), 'noncausal comparison')
        accept = all(methods['replies']['limits'].values()) and all(
            contrasts[k]['gained'] > contrasts[k]['lost']
            for k in ('scope133d', 'filter187', 'requests'))
        parts[split] = dict(methods=methods, comparison_to_replies=contrasts, same=same,
                            improves_within_error_limits=accept)
    return dict(parts=parts, promote=all(p['improves_within_error_limits'] for p in parts.values()),
                synthetic=True, latency=None, corporate_phases=None)


if __name__ == '__main__':
    src.check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result = report(Path(sys.argv[1]))
    src.guard('score252.json', result, len(sys.argv) == 3)
    print('promote', result['promote'])
    for split, part in result['parts'].items():
        for name, r in part['methods'].items():
            print(split, name, r['matched']['both'], r['brier']['decimal12'])
        print('within', {k: v['n'] for k, v in part['same'].items()})
