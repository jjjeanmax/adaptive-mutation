"""442B. Diagnostic replay of timing and visible completion vetoes."""
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture442 as prior
from capture442 import learn, inputs, a, calls, require, commit, digest, STATES, read_set
from phase_retirement442b import ConsistentRetirement, compatible

METHODS = ('marginal', 'retired', 'combined', 'timing', 'visible')


def notice(row, e):
    if not row['mutations']:
        return False
    m, = row['mutations']
    return compatible(e['target'], e['received_s'], m['from'], m['received_s'], e.get('latency_ms'))


def setup():
    original, _ = learn()
    new = ConsistentRetirement(original.base, (line for *_, lines in read_set('train') for line in lines))
    require(new.gate == original.gate)

    @lru_cache(None)
    def outcomes(history, op, old, timely):
        states = []
        for mask in STATES:
            past = tuple((a, None if mask & (1 << (len(history)-1-j)) else c)
                         for j, (a, c) in enumerate(history))
            states.append((original.answer(past, op, False), original.answer(past, op, old),
                           new.answer(past, op, timely), original.answer(past, op, timely),
                           new.answer(past, op, old)))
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


def main():
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--smoke']))
    params = setup()
    if sys.argv[1] == '--smoke':
        print(len(next(batches(params))[0]))
        return
    collect = sys.argv[1] == '--collect'
    target, path = HERE/'results442b.json', HERE/'seal442b.json'
    pins = [pin for pin, *_ in batches(params)]
    require(len(pins) == 276)
    meta = dict(methods=list(METHODS), gate=digest(sorted(params[0].gate)),
                parent=json.loads((HERE/'seal442.json').read_bytes())['observations'])
    if collect:
        require(not path.exists() and not target.exists())
        seal = commit(pins, meta, path.name)
    else:
        seal = json.loads(path.read_bytes())
        require(seal['blocks'] == len(pins) and seal['observations'] == digest(pins))
        require(all(seal[k] == v for k, v in meta.items()))
    doc = dict(seal=seal, **prior.score(params, pins, methods=METHODS, source=batches, candidate='combined'))
    previous = json.loads((HERE/'results442.json').read_bytes())
    for src, groups in doc['groups'].items():
        for arm in ('marginal', 'retired'):
            require(groups[arm] == previous['groups'][src][arm])
        for k, row in doc['pairs'][src].items():
            old = previous['pairs'][src][k]
            require(row['n'] == old['n'])
            for field in ('both', 'either'):
                require(row[field][:2] == [old[field][i] for i in (0, 2)])
    if collect:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(json.loads(target.read_bytes()) == doc)
    print(doc['checks'])


if __name__ == '__main__':
    main()
