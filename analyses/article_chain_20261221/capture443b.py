"""443B. Test a one-sided repair on all hiding patterns and matched reloads."""
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture442 as prior
from capture442 import learn, inputs, a, calls, require, commit, digest, STATES, read_set
from phase_retirement442b import ConsistentRetirement, compatible

from phase_reload443b import ReloadGuard, LEVELS, routine_possible
from collections import Counter

METHODS = ('marginal', 'retired', 'catalog', 'combined', 'triple', 'any', 'confirmed')


def notice(row, e):
    if not row['mutations']:
        return False
    m, = row['mutations']
    return compatible(e['target'], e['received_s'], m['from'], m['received_s'], e.get('latency_ms'))


def setup():
    original, _ = learn()
    samples = [line for *_, lines in read_set('train') for line in lines]
    new = ReloadGuard(original.base, samples)
    old_model = ConsistentRetirement(original.base, samples)
    require(new.gate == original.gate)

    @lru_cache(None)
    def outcomes(history, op, old, timely):
        states = []
        for mask in STATES:
            past = tuple((a, None if mask & (1 << (len(history)-1-j)) else c)
                         for j, (a, c) in enumerate(history))
            before = old_model.answer(past, op, timely)
            guarded = {level: before | int(routine_possible(past, op, timely, level))
                       for level in LEVELS}
            require(guarded['catalog'] == new.answer(past, op, timely))
            states.append((original.answer(past, op, False), original.answer(past, op, old),
                           guarded['catalog'], before, guarded['triple'], guarded['any'],
                           guarded['confirmed']))
        return tuple(zip(*states, strict=True))
    return new, outcomes


def batches(params):
    model, outcomes = params
    for name, _, row, rec in inputs(False):
        events = {e['received_s']: e for e in calls(row).values()}
        flags = [[], []]
        for r in rec['rows']:
            flags[('legit', 'agent').index(r[5])].append(notice(row, events[r[7]]))
        lines = prior.extract(row, rec)
        outputs = []
        for line, seen in zip(lines, flags, strict=True):
            lane = model.cursor()
            previous = False
            buffer = []
            for i, ((_, op, code, old, _), flag) in enumerate(zip(line, seen, strict=True)):
                h, timely = lane.lane.history, lane.previous
                values = outcomes(h, op, previous, timely)
                require(lane.issue(i, op) == values[2][0])
                buffer.append((values, timely, timely and model.eligible(h)))
                lane.finish(i, code, flag)
                previous = old
            outputs.append(buffer)
        key = name, rec['id']
        yield digest((key, lines, flags, outputs)), key, lines, outputs


def controls(params, pins):
    _, outcomes = params
    losses = {name:Counter() for name in METHODS}
    masks = {name:Counter() for name in METHODS}
    for flag in (False, True):
        for name, result in zip(METHODS, outcomes((('C',200), ('C',200), ('C',409)), 'G', flag, flag), strict=True):
            for x in result:
                masks[name][str(x)] += 1
    for pin, (actual, _, lines, out) in zip(pins, batches(params), strict=True):
        require(pin == actual)
        for events, answers in zip(lines, out, strict=True):
            for i, ((_, op, *_), (values, *_)) in enumerate(zip(events, answers, strict=True)):
                if not i or op != 'G':
                    continue
                prev, last = events[i-1][1:3]
                for name, row in zip(METHODS, values, strict=True):
                    # Only distinct missingness patterns within observed history.
                    for bit in range(1 << min(i,3)):
                        if not (bit & 1) and last != 409:
                            continue
                        losses[name]['cases'] += 1
                        losses[name]['excluded'] += int(not row[bit] & 1)
                        if prev == 'C':
                            losses[name]['catalog'] += 1
                            losses[name]['excluded_catalog'] += int(not row[bit] & 1)
    return dict(local=masks, expanded=losses)


def main():
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    params = setup()
    if sys.argv[1] == '--smoke':
        print(len(next(batches(params))[0]))
        return
    collect = sys.argv[1] == '--collect'
    target, path = HERE/'results443b.json', HERE/'seal443b.json'
    pins = [pin for pin, *_ in batches(params)]
    require(len(pins) == 276)
    meta = dict(methods=list(METHODS), gate=digest(sorted(params[0].gate)),
                parent=json.loads((HERE/'seal442b.json').read_bytes())['observations'])
    if collect:
        require(not path.exists() and not target.exists())
        seal = commit(pins, meta, path.name)
    else:
        seal = json.loads(path.read_bytes())
        require(seal['blocks'] == len(pins) and seal['observations'] == digest(pins))
        require(all(seal[k] == v for k, v in meta.items()))
    doc = dict(seal=seal, **prior.score(params, pins, methods=METHODS, source=batches, candidate='catalog'))
    doc.update(controls(params, pins))
    previous = json.loads((HERE/'results442b.json').read_bytes())
    for src, groups in doc['groups'].items():
        for arm in ('marginal', 'retired', 'combined'):
            require(groups[arm] == previous['groups'][src][arm])
        for k, row in doc['pairs'][src].items():
            old = previous['pairs'][src][k]
            require(row['n'] == old['n'])
            for field in ('both', 'either'):
                require([row[field][i] for i in (0, 1, 3)] == old[field][:3])
            for i in (2, 4, 5, 6):
                require(row['either'][i] <= old['either'][2])
    if collect:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(json.loads(target.read_bytes()) == doc)
    print(doc['checks'])


if __name__ == '__main__':
    main()
