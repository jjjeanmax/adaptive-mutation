"""Evaluate the frozen response-only loss plan. No row or forecast export."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from calibration369 import fit, digest, require, a, cases, visible, Stream, verify_or_write
from phase_response_branches import ResponseBranches
from phase_request_channel import m


def oracle(source, table, model):
    # Compare every output for one missing response against the original
    # (non-branching) stream for all 500 completions of that response.
    tests = Counter()
    for seq in ('GDDDGO', 'GDOHJR', 'XCGDGG', 'GGGGGG', 'GDODDG'):
        for index in (0, 1, 3):
            codes = [200] * len(seq)
            codes[index] = None
            expected = [0] * len(seq)
            for code in range(100, 600):
                stream = Stream(source, table)
                for i, op in enumerate(seq):
                    expected[i] |= stream.issue(i, *a.request(op))
                    stream.finish(code if i == index else codes[i])
                tests['histories'] += 1
            branch = model.stream()
            for i, op in enumerate(seq):
                require(branch.issue(i, *a.request(op)) == expected[i])
                branch.finish(codes[i])
                tests['prefixes'] += 1
    # Two independent substitutions, including non-200 codes singled out
    # by the adjacent correction or by either replicated history slot.
    seq = 'GDOHGG'
    options = [model.options[m.OPS.index(op)] for op in seq[:2]]
    expected = [0] * len(seq)
    for pair in product(*options):
        stream = Stream(source, table)
        for i, op in enumerate(seq):
            expected[i] |= stream.issue(i, *a.request(op))
            stream.finish(pair[i] if i < 2 else 200)
        tests['double'] += 1
    stream = model.stream()
    for i, op in enumerate(seq):
        require(stream.issue(i, *a.request(op)) == expected[i])
        stream.finish(None if i < 2 else 200)
    return dict(tests)


def forecasts():
    source, table = fit()
    original = json.loads((HERE/'seal369.json').read_bytes())
    require(original['tables'] == digest([sorted((repr(k), v) for k, v in t.items())
                                          for t in table]))
    model = ResponseBranches(source, table)
    checks = oracle(source, table, model)
    widths = Counter()
    cache = {}

    def line_result(line, offset):
        key = tuple(line), offset
        if key in cache:
            return cache[key]
        old, new = Stream(source, table), model.stream()
        result = bytearray()
        for i, (op, code) in enumerate(line):
            args = i, *a.request(op)
            baseline = old.issue(*args)
            union = new.issue(*args)
            require(0 < baseline <= 63 and 0 < union <= 63)
            if offset == -1:
                require(baseline == union and new.width == 1)
            result.extend((baseline, union))
            status = code if offset == -1 or visible('4/32', i, offset) else None
            old.finish(status)
            new.finish(status)
            widths[new.width] += 1
        cache[key] = bytes(result)
        return cache[key]

    rows = []
    for name, group, miss, shift, lines in cases():
        both = []
        for line in lines:
            full = line_result(line, -1)[::2]
            shifted = [line_result(line, (shift + j) % 32) for j in range(32)]
            for pair in shifted:
                require(all(not f & ~u for f, u in zip(full, pair[1::2], strict=True)))
            both.append((full, shifted))
        rows.append((name, group, miss, shift, both))
    manifest = [[n, g, miss, shift, digest([[f.hex(), [v.hex() for v in shifts]]
                                           for f, shifts in lines])]
                for n, g, miss, shift, lines in rows]
    seal = dict(blocks=len(rows), observations=digest(manifest), tables=original['tables'],
                options=dict(zip(m.OPS, map(len, model.options), strict=True)),
                oracle=checks, max_states=max(widths))
    require(len(rows) == 60)
    return rows, seal


def count(hist, detail):
    result = defaultdict(Counter)
    for (q, side, change, f, old, union), n in hist.items():
        truth = 1 << q
        tags = ['all']
        if change:
            tags.extend(['transition', 'transition_q'+str(q)])
        if not side:
            tags.append('routine')
        if detail:
            tags.append('q'+str(q))
        for arm, p in (('full', f), ('old', old), ('union', union), ('wide', old | union)):
            hit = p == truth
            stats = dict(n=n, correct=n*hit, excluded=n*int(not (p & truth)),
                         lost=n*(old == truth and not hit), gained=n*(old != truth and hit),
                         rescued=n*int(not old & truth and bool(p & truth)),
                         new_exclusions=n*int(bool(old & truth) and not p & truth),
                         changed=n*(p != old))
            for tag in tags:
                result[tag+'/'+arm].update(stats)
    return dict(result)


def score(rows, seal):
    histograms = defaultdict(Counter)
    archives = Counter()
    for (n, g, k, shift, pair), labelled in zip(rows, cases(True), strict=True):
        require((n, g, k, shift) == labelled[:4])
        archives[n+'/unbound'] += k
        archives[n+'/blocks'] += 1
        for side, ((full, shifts), labels) in enumerate(zip(pair, labelled[4], strict=True)):
            archives[n+'/positions'] += len(labels)
            for j, data in enumerate(shifts):
                h = histograms[n, j]
                for i, (q, f, old, union) in enumerate(zip(
                        labels, full, data[::2], data[1::2], strict=True)):
                    changed = i > 0 and labels[i-1] != q
                    h[q, side, changed, f, old, union] += 1
    previous = json.loads((HERE/'results369.json').read_bytes())
    require(archives == previous['archives'])
    primary, pooled, shifts = {}, {}, {}
    for name in ('r04', 'r05', 'both'):
        def at(j):
            if name == 'both':
                return histograms['r04', j] + histograms['r05', j]
            return histograms[name, j]
        primary[name] = count(at(0), True)
        if name != 'both':
            for key, plan in [('full', 'full'), ('old', 'no_status')]:
                ref = previous['totals'][name+'/'+plan+'/replicated/all']
                require(all(ref[v] == primary[name]['all/'+key][v]
                            for v in ('n', 'correct', 'excluded')))
        pooled[name] = count(sum((at(j) for j in range(32)), Counter()), True)
        shifts[name] = {}
        for tag in ('all', 'transition', 'transition_q2', 'routine'):
            shifts[name][tag] = [[count_j.get(tag+'/'+key, Counter())[metric]
                                  for key in ('old', 'union', 'wide')
                                  for metric in ('correct', 'excluded', 'lost', 'rescued')]
                                 for count_j in (count(at(j), False) for j in range(32))]
    return dict(seal=seal, archives=archives, primary=primary, pooled=pooled, offsets=shifts,
                columns='old,union,wide each correct,excluded,lost,rescued. Offset 0 primary.')


if __name__ == '__main__':
    rows, seal = forecasts()
    file = 'seal394d.json'
    if sys.argv[1:] == ['--score']:
        doc = subprocess.check_output(['git', 'show', 'HEAD:./'+file], cwd=HERE)
        require(json.loads(doc)['summary'] == seal)
    else:
        require(not sys.argv[1:])
        from channel368 import commit
        checkpoint = commit([seal], dict(summary=seal), file)
        require(checkpoint['summary'] == seal)
    result = score(rows, seal)
    verify_or_write('results394d.json', result)
    print(result['primary']['both']['all/union'])
