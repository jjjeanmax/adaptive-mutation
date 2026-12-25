"""Join the sealed hypotheses with conditional references; never rewrite a decision."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture167 as cap
from capture167 import check, digest, read, save, model, HERE, MODES, NAMES, recover
from score160 import row, quality, changes, timing, chronology, reference, matching, external

PIN = '6b14d40916c44e266dedeb1ced4b509538cec2174a26031feb71da7e7a7fd1d0'
TIMES = 'ce7de170d43224be798e5188a6be95c9b2e6e16ec32fd9d708b67605dcc3b130'


def elapsed():
    check(digest(HERE / 'times167.json') == TIMES)
    data = read('times167')
    check(data['pins'] == cap.pins() and data['seal'] == PIN)
    result = {}
    for mode in MODES:
        groups = data['clocks'][mode]
        check(len(groups) == 5120 and sum(g[0] for g in groups) == 6088)
        for k, stage in enumerate(('begin', 'finish'), 1):
            values = sorted(g[k] for g in groups)
            n = len(values)
            check(all(type(v) is int and v > 0 for v in values))
            result[mode+'/'+stage] = dict(n=n, middle=values[n//2-1:n//2+1],
                                           p95=values[(95*n-1)//100], peak=values[-1])
    return result


def compare(scores, pairs, mode, name):
    key = mode + '/' + name
    control = mode + '/bound'
    before, after = scores['r08b/' + control], scores['r08b/' + key]
    delta = [after[f'q{q}']['excluded'] - before[f'q{q}']['excluded'] for q in range(6)]
    total = after['all']['right'] - before['all']['right']
    q3 = after['q3']['right'] - before['q3']['right']
    both = pairs[key]['all']['right'] - pairs[control]['all']['right']
    return dict(right=total, q3=q3, pairs=both, exclusions=delta,
                passed=min(total, q3, both) > 0 and max(delta) <= 0)


def updates(c, value, truth, bound, full, other):
    expected = 1 << truth
    row(c, value, truth)
    c['changed'] += int(value != bound)
    c['new_exclusions'] += int(not value & expected and bool(bound & expected))
    c['new_vs_full'] += int(not value & expected and bool(full & expected))
    c['avoided_vs_visible'] += int(bool(value & expected) and not other & expected)
    c['lost_vs_visible'] += int(value != expected and other == expected)
    c['false_quiet'] += int(truth != 0 and value == 1)


def score(folder, root):
    check(digest(HERE / 'sealed167.json') == PIN)
    data = read('sealed167')
    check(data['pins'] == cap.pins() and data['base'] == cap.SEAL and tuple(data['names']) == NAMES)
    chronology.provenance(root)
    tally = defaultdict(lambda: defaultdict(Counter))
    pairs = defaultdict(lambda: defaultdict(Counter))
    trans = defaultdict(lambda: defaultdict(Counter))
    delays = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    per_run, missing, unbound = {}, Counter(), Counter()
    for part in ('r08b', 'test', 'r06'):
        records = model.b.m.source(root) if part == 'r08b' else model.partition(folder, part)
        for i, record in enumerate(records):
            k = f'{part}/{i}'
            n, entries = data['entries'].pop(k)
            unbound[part] += n
            if part == 'r08b':
                refs = reference(record)
                intervals = list(timing.segments(record, refs, Counter()))
                matched = list(matching(refs, False))
                labels = {part: [r[3] for r in refs],
                          'order': [r[4] if tag=='before' else r[3] for tag, r in
                                    zip(chronology.ordering(record), refs, strict=True)]}
            else:
                _, truth, gaps = model.b.conditional(record)
                check(n == gaps)
                labels = {part: truth}
            clean = recover(entries['clean'][1:], 3)[0]
            for mode in MODES:
                count, *trace = entries[mode]
                check(count == sum(cap.r.losses(len(clean), mode, i)))
                missing[f'{part}/{mode}'] += count
                output = dict(zip(NAMES, recover(trace, len(NAMES)), strict=True))
                for name, masks in output.items():
                    tag = mode + '/' + name
                    for source, truth in labels.items():
                        cells = tally[source + '/' + tag]
                        summary = Counter()
                        for j, (value, q) in enumerate(zip(masks, truth, strict=True)):
                            for label in ('all', f'q{q}'):
                                updates(cells[label], value, q, output['bound'][j],
                                        clean[j], output['visible'][j])
                            if source == 'r08b':
                                row(summary, value, q)
                        if source != 'r08b':
                            continue
                        changes(intervals, refs, masks, trans[tag], delays[tag])
                        for q, left, right in matched:
                            check(truth[left] == 0 and truth[right] == q)
                            ok = masks[left] == 1 and masks[right] == 1 << q
                            for label in ('all', f'q{q}'):
                                cell = pairs[tag][label]
                                cell['n'] += 1
                                cell['right'] += int(ok)
                                cell['excluded'] += int(not masks[left] & 1 or not masks[right] & (1 << q))
                            summary['pairs'] += int(ok)
                        per_run[f'{i}/{tag}'] = summary
    check(not data['entries'] and unbound == {'r08b': 0, 'test': 314, 'r06': 1950})
    older = read('score161')
    for origin in ('r08b', 'order', 'test', 'r06'):
        for name in NAMES:
            for label, c in tally[origin + '/clean/' + name].items():
                prev = older['results'][origin + '/repeat'][label]
                check(all(c[field] == prev[field] for field in ('total','right','excluded','unknown')))
    prior = read('recovery166')['totals']
    for mode in MODES:
        for label, c in tally['r08b/' + mode + '/bound'].items():
            prev = prior[mode + '/union/' + label]
            check((c['total'], c['right'], c['excluded']) == (prev['n'], prev['right'], prev['excluded']))
        check(pairs[mode + '/bound']['all']['right'] == prior[mode + '/union/pairs']['right'])
        for name in NAMES:
            tag = mode + '/' + name
            check(trans[tag]['all']['changes'] == 108 and pairs[tag]['all']['n'] == 328)
    outside = {mode: external({part: [v[mode][1:] for v in seq]
                              for part, seq in data['external'].items()}, NAMES) for mode in MODES}
    for part, views in outside['clean'].items():
        check(all(v == older['external'][part]['repeat'] for v in views.values()))
    return dict(seal=PIN, time_digest=TIMES, time_ns=elapsed(), scores=tally, pairs=pairs,
                transitions=trans, per_run=per_run, unbound=unbound, missing=missing, external=outside,
                comparison={mode+'/'+name:compare(tally,pairs,mode,name)
                            for mode in MODES[1:] for name in NAMES[1:]},
                without_deadline={name:quality(cells) for name,cells in tally.items()})


if __name__ == '__main__':
    save('score167', score(*map(Path,sys.argv[1:3])), sys.argv[3:])
