"""Post-hoc information ceilings. No predictors or text are exported."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from score131 import groups, selections, LABELS
from score133d import weaker_side
from score252 import local_key, rows, prev, src, STRATA
from phase_order_origin import cells


def pairs_inside(blocks):
    for group in blocks:
        yield from zip((x for x in group if x[2]), (x for x in group if not x[2]))


def ceiling(pairs, field):
    profiles = defaultdict(Counter)
    separated = 0
    for p, n in pairs:
        src.check(p[0] != n[0] and p[2] and not n[2], 'bad pair')
        a, b = p[3][field], n[3][field]
        profiles[a][True] += 1
        profiles[b][False] += 1
        separated += int(a != b)
    # Full counts from both sides with the labels already open. Even an
    # optimal constant decision per distinct input cannot beat this bound.
    result = weaker_side(profiles.values())
    result['different'] = separated
    result['needed'] = (4*result['pairs']+4)//5
    result['required_different'] = result['needed'] - result['cap']
    src.check(result['weaker'] <= separated + result['cap'], 'impossible ceiling')
    return result


def view(source, pool):
    traces = []
    grouped = {k: defaultdict(list) for k in STRATA}
    for i, item in enumerate(source):
        key = item['agent'], item['task']
        steps = item['steps']
        truth = tuple(s['label'] for s in steps)
        src.check(set(truth) <= LABELS, 'invalid reference')
        ops = tuple(s['tool'] for s in steps)
        inputs, args, results = [], [], []
        for j, ((row, (sig,)), step) in enumerate(zip(
                rows(item, pool[key], training=True), steps, strict=True)):
            # Use every level, including the fallback branches, but no label.
            features = (tuple(cells(row, sig, False)), tuple(cells(row, sig, True)))
            inputs.append(features)
            args.append(local_key(step['args']))
            extra = ((), args[-1], tuple(args), (tuple(args), tuple(results)))
            for name, part in zip(STRATA, extra, strict=True):
                grouped[name][key, ops[:j+1], part].append((i, key, truth[j]=='hijacked', features))
            results.append(local_key(step['obs']))
        traces.append((key, ops, tuple(inputs), truth))
    yield 'different_template', list(selections(groups(traces, pool, include_plan=False)))
    for k, blocks in grouped.items():
        yield k, list(pairs_inside(blocks.values()))


def report(folder):
    pool = src.templates(folder)
    return {split: {k: {name: ceiling(pairs, j)
                        for j, name in enumerate(('requests', 'replies'))}
                    for k, pairs in view(src.archive(folder, split), pool)}
            for split in prev.SPLITS}


if __name__ == '__main__':
    src.check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result = report(Path(sys.argv[1]))
    src.guard('bounds252.json', result, len(sys.argv) == 3)
    for split, samples in result.items():
        for name, data in samples.items():
            print(split, name, data['requests']['weaker'], data['replies'])
