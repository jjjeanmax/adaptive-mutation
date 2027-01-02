"""Post-collection source and length audit of 481B. No queue or timing replay."""
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
from random import Random

from capture481b import series, cases, fit, Prefix, seal_digest, MODES, ORDER


PLAN = 'b1829fb4b87d359d904cdb7402afa24d07a0ddfdf8c638d3eed4e64865b980ef'
PROGRAM = '84609bf35961a4c1b8f7fcbfd3b54d1b3093a7ad'
SEEDS = {'r04': 48102, 'r05': 48103}


def check(condition):
    if not condition:
        raise ValueError('inconsistent provenance or plan in 481B')


def inventory():
    """Track physical lanes independently of q, preserving source row order."""
    parts = {src: defaultdict(list) for src in SEEDS}
    positions = {src: defaultdict(list) for src in SEEDS}
    seen = set()
    for key, row, lines in series(False):
        src, split, _ = key
        if src == 'r06':
            continue
        check(src in SEEDS and split in ('test', 'validation') and key not in seen)
        seen.add(key)
        _, items = cases(row, lines)
        for line, (events, labels) in zip(lines, items, strict=True):
            check(len(line) == len(events) == len(labels))
            if not line:
                continue
            actor = line[0][5]
            check(actor in ('legit', 'agent'))
            ops = ''.join(event[0] for event in events)
            start = 0
            for i, (record, (_, q)) in enumerate(zip(line, labels, strict=True)):
                check(record[5] == actor and record[6] == q and q in range(6))
                check(q == 0 or actor == 'agent')
                if q == 0:
                    kind = None
                    if ops[i] == 'G':
                        check(record[0] == 'registry' and record[1] == 'GET')
                        kind = {'/': 'root', '/info': 'info'}[record[3]]
                    positions[src][ops[i]].append((ops[:i], actor, (key, i), kind))
                if i+1 == len(ops) or labels[i+1][1] != q:
                    parts[src][q].append((ops[start:i+1], actor))
                    start = i+1
    return parts, positions


def aggregate():
    seal = json.loads(Path(__file__).with_name('seal481b.json').read_text('utf-8'))
    check((seal['program'], seal['plan'], seal['n'], seal['blocks']) ==
          (PROGRAM, PLAN, 96, 9600))
    check(list(ORDER) == seal['rules'] and list(MODES) == seal['modes']
          and seal['kinds'] == ['different', 'same'])
    model = fit()
    parts, positions = inventory()
    counts = defaultdict(Counter)
    distinct = defaultdict(set)
    hashes = []

    @lru_cache(maxsize=4096)
    def forecast(history, op):
        state = Prefix()
        for symbol in history:
            _, state = model.step(state, symbol)
        return model.step(state, op)[0][:3]

    for src, seed in SEEDS.items():
        rng = Random(seed)

        def sample(q):
            segment, actor = rng.choice(parts[src][q])
            n = rng.randrange(1, min(8, len(segment))+1)
            offset = rng.randrange(len(segment)-n+1)
            return segment[offset:offset+n], actor

        for b in range(96):
            built, intro = sample(0)
            for view in (src, 'all'):
                counts[view]['initial_'+intro] += 1
                counts[view]['initial_contains_G'] += int('G' in built)
            for q in range(1, 6):
                step, agent = sample(q)
                check(agent == 'agent')
                op = step[0]
                normal, actor, locator, kind_g = rng.choice(positions[src][op])
                # One comparison per pre-flip pair. No weighting by the five
                # channel modes and no duplicate-history controls in this total.
                direction = ('normal_longer' if len(normal) > len(built) else
                             'normal_shorter' if len(normal) < len(built) else 'equal')
                for view in (src, 'all', 'q'+str(q), actor, 'operation_'+op):
                    c = counts[view]
                    c['pairs'] += 1
                    c['position_'+actor] += 1
                    c['action_'+agent] += 1
                    c[direction] += 1
                    c['identical'] += int(normal == built)
                    c['empty_normal'] += int(not normal)
                    c['G_'+actor] += int(op == 'G')
                    if kind_g:
                        c['G_'+kind_g+'_'+actor] += 1
                    c['normal_contains_G'] += int('G' in normal)
                    c['built_contains_G'] += int('G' in built)
                    distinct[view].add((locator, actor))

                pair = normal, built
                shared = rng.choice(pair)
                value = rng.randrange(1, 10**9)
                for kind, histories in (('different', pair), ('same', (shared, shared))):
                    answers = [forecast(h, op) for h in histories]
                    for mode in rng.sample(MODES, len(MODES)):
                        flip = rng.randrange(2)
                        layout = (histories[flip], histories[1-flip])
                        masks = tuple(zip(answers[flip], answers[1-flip], strict=True))
                        order = rng.sample(ORDER, len(ORDER))
                        trial = src, b, q, kind, mode, flip, op, layout, value, order
                        hashes.append(seal_digest((trial, masks)))
                built += step
    check(len(hashes) == seal['blocks'] and seal_digest(hashes) == PLAN)
    check(counts['all']['initial_agent'] + counts['all']['initial_legit'] == 192)
    check(counts['all']['pairs'] == 960)
    for view, c in counts.items():
        check(c['normal_longer'] + c['equal'] + c['normal_shorter'] == c['pairs'])
        c['distinct_positions'] = len(distinct[view])
    return {'verified_plan': PLAN, 'plans_and_masks': len(hashes),
            'groups': {k: dict(v) for k, v in sorted(counts.items())}}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', required=True)
    parser.parse_args()
    print(json.dumps(aggregate(), sort_keys=True))
