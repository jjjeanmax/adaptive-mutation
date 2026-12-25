"""Join committed request predictions to the two historical controls."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys

import capture149 as trial
import intervals149
import score138 as ref
from capture149 import p, read, save, HERE, check, digest

PIN = '28dbf06c9b7bcb5da72686d71a40addec905b09f85179af541a5ac3a98c54f84'


def counts(labels, predictions):
    c = Counter(dict(n=0, right=0, excluded=0, ambiguous=0, wrong_single=0, unbound=0,
                     all_six=0, corrupted=0, accepted_corruption=0))
    for phase, (mask, bound, bad) in zip(labels, predictions, strict=True):
        check(type(phase) is int and 0 <= phase <= 5 and 1 <= mask <= 63)
        c['n'] += 1
        c['right'] += int(mask == 1 << phase)
        c['excluded'] += int(not mask & (1 << phase))
        c['wrong_single'] += int(mask.bit_count() == 1 and mask != 1 << phase)
        c['ambiguous'] += int(mask.bit_count() > 1)
        c['all_six'] += int(mask == 63)
        c['unbound'] += int(not bound)
        c['corrupted'] += int(bad)
        c['accepted_corruption'] += int(bound and bad)
    check(c['n'] == c['right'] + c['wrong_single'] + c['ambiguous'])
    return c


def changes(labels, before, after):
    c = Counter(dict(gain=0, loss=0, recovered=0, new_exclusion=0, changed=0))
    for q, (a, _, _), (b, _, _) in zip(labels, before, after, strict=True):
        bit = 1 << q
        c['gain'] += int(a != bit == b)
        c['loss'] += int(a == bit != b)
        c['recovered'] += int(not a & bit and bool(b & bit))
        c['new_exclusion'] += int(bool(a & bit) and not b & bit)
        c['changed'] += int(a != b)
    return c


def holder(run, rows, refs, predictions):
    """Client binding is used for consistency only, not as evidence of independence.

    Use a shared offset of 1 ns. No historical receipt at the consumer was
    recorded. An end tied with intake cannot certify positive duration.
    """
    ns = lambda s: round(s * 1e9) + 1
    end = ns(run['observation_end_s'])
    registry, answers, intervals = [], [], []
    lanes, actors = {}, {}
    for row, record, (mask, bound, _) in zip(rows, refs, predictions, strict=True):
        at, lane, request = row[:3]
        actor = record[2]
        check(lanes.setdefault(lane, actor) == actor and actors.setdefault(actor, lane) == lane)
        common = dict(session='common', request=request, version=1, at=at)
        finish = round(record[-1] / ref.UNIT) + 1
        registry.append(dict(common, task=str(actors[actor]), finish=finish if finish > at else None))
        answers.append(dict(common, task=str(lane), mask=mask, bound=bound, arrival=None))
    for actor, lane in actors.items():
        edges = [(1, 0)] if actor == 'legit' else [(ns(e['time_s']), e['state']) for e in run['truth']
                                                  if ns(e['time_s']) < end]
        for (start, phase), stop in zip(edges, [t for t, _ in edges[1:]] + [end], strict=True):
            intervals.append(dict(session='common', task=str(lane), version=1,
                                  start=start, end=stop, phase=phase))
    return intervals149.score(answers, registry, intervals)


def pair_counts(refs, values):
    c = Counter(n=0, right=0, excluded=0)
    for q, a, b in ref.matching(refs, False):
        x, y = values[a][0], values[b][0]
        c['n'] += 1
        c['right'] += int(x == 1 and y == 1 << q)
        c['excluded'] += int(not x & 1 or not y & (1 << q))
    return c


def score(root, folder):
    check(digest(HERE / 'sealed149.json') == PIN)
    lock = read('sealed149')
    check(trial.pins() == lock['pins'])
    batches = list(trial.runs(root, folder))
    for category, name, mode, rows, result in batches:
        key = '/'.join((category, name, mode))
        check(lock['cases'].pop(key) == sha256(p.pack([rows, result])).hexdigest())
    check(not lock['cases'] and trial.pins() == lock['pins'])
    raw = list(p.m.source(root))
    stats, deltas, pairs = (defaultdict(Counter) for _ in range(3))
    strict, public = {}, defaultdict(Counter)
    for category, name, mode, rows, result in batches:
        real = category == trial.ARCHIVE
        if real:
            run = raw[int(name)]
            refs = ref.reference(run)
            labels = [r[3] for r in refs]
            check(len(refs) == len(rows))
            if mode == 'clean':
                strict[name] = holder(run, rows, refs, result['split'])
        else:
            labels = [0] * len(rows)
        root_key = category + '/' + mode
        for variant, values in result.items():
            group = root_key + '/' + variant
            counted = counts(labels, values)
            stats[group].update(counted)
            if real:
                stats[group + '/run' + name].update(counted)
                pairs[group].update(pair_counts(refs, values))
                for q in range(6):
                    part = [v for k, v in zip(labels, values) if k == q]
                    stats[group + '/q' + str(q)].update(counts([q]*len(part), part))
            else:
                package = name.split('/')[0]
                stats[group + '/' + package].update(counted)
                for lane in {r[1] for r in rows}:
                    subsection = [x for x, row in zip(values, rows) if row[1] == lane]
                    individual = counts([0]*len(subsection), subsection)
                    public[variant].update(tasks=1, with_exclusion=int(individual['excluded'] > 0),
                                           with_wrong_single=int(individual['wrong_single'] > 0))
            if variant != 'mixed':
                baseline = result['mixed' if variant == 'split' else 'split']
                deltas[group].update(changes(labels, baseline, values))
    criteria = {}
    for source in (trial.ARCHIVE, trial.PUBLIC):
        base, split = (stats[source + '/clean/' + v] for v in ('mixed', 'split'))
        criteria[source] = split['excluded'] < base['excluded'] and split['right'] >= base['right']
    check(all(not s['all_met'] for s in strict.values()))
    return dict(pinned=PIN, groups=stats, pairs=pairs, changes=deltas, public_tasks=public,
                criteria=criteria, supported=all(criteria.values()), holder=strict)


if __name__ == '__main__':
    save('score149', score(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
