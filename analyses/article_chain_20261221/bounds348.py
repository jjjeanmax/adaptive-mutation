"""Post hoc limits and a direct comparator for the diagnostic two-option menus."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score348 as judge
from live348 import z, check, OBS, USE

OUT = HERE / 'bounds348.json'
ROLES = (1, 8, 32)
WORDS = ((0,)*6, (1,)*3+(0,)*3, (0,)*3+(1,)*3)


def distance(x, y):
    return sum(a is not None and a != b for a, b in zip(x, y, strict=True))


def direct(bits, budget=1):
    return sum(q for q, word in zip(ROLES, WORDS, strict=True)
               if distance(bits, word) <= budget) or 41


def full_space():
    # Keep every position distinct. Repeating an identical offer in the
    # allowed set adds the very same inequality and changes no decision.
    counts = defaultdict(Counter)
    for bits in product((0, 1, None), repeat=6):
        trace = tuple(z.Commit(b'pair', j, j, (z.Option(4, 0, 0),
                      z.Option(6, 4, 0) if j < 3 else z.Option(6, 0, 4)),
                      frozenset((0, 1)), bit) for j, bit in enumerate(bits)
                      if bit is not None)
        for errors in (0, 1):
            decoded = direct(bits, errors)
            result = z.infer(trace, b'pair', 10, errors=errors).roles
            check(decoded == result)
            key = f'{errors}/{bits.count(None)}'
            counts[key].update(words=1, same=int(decoded == result),
                               singleton=int(decoded.bit_count() == 1))
            for q, word in zip(ROLES, WORDS, strict=True):
                if distance(bits, word) <= errors:
                    check(decoded & q)
                    counts[key].update(allowed=1, exact=int(decoded == q))
    return counts


def comparison():
    # No optimizer, cost, prior, history of the other job or hidden score.
    # Replay the known experimental schedules independently in binary form.
    reference = json.loads((HERE / 'results348b.json').read_bytes())['orders']
    out = {}
    for mode in ('stable', 'error', 'half', 'unseen', 'late', 'repeat', 'stop'):
        by = defaultdict(Counter)
        pairs = Counter()
        for rep in range(32):
            axes = [1, 2]*3
            Random(6284+rep).shuffle(axes)
            for axis, receiver in product((1, 2), (0, 1)):
                pair = []
                for purpose in (0, axis):
                    demand = axis if mode in ('late', 'repeat') else purpose
                    if mode == 'stop':
                        demand = 0
                    bits = tuple(None if mode == 'half' and j % 2 else
                                 int((a == demand) != (mode == 'error' and j == 2))
                                 for a in (1, 2) for j, t in enumerate(axes) if a == t)
                    answer = 41 if mode == 'unseen' else direct(bits)
                    q = ROLES[purpose]
                    by['q'+str(q.bit_length()-1)].update(
                        n=1, exact=int(q == answer), excluded=int(not q & answer),
                        multiple=int(answer.bit_count() > 1))
                    pair.append(q == answer)
                pairs.update(n=1, complete=int(all(pair)))
        name = f'4/{mode}/robust'
        check(pairs == reference['pairs'][name])
        for key, stats in by.items():
            check(stats == reference['results'][name+'/'+key])
        out[mode] = dict(pairs=pairs, roles=by)
    return out


def ceiling():
    # Enrich visible commands by object contents and receiver outputs.
    # Omit timestamps, hidden computation, utility, assigned case and mode.
    blocks = defaultdict(Counter)
    groups = defaultdict(Counter)
    paired = Counter()
    for entry, record in zip(judge.verified(OBS), judge.verified(USE), strict=True):
        c, source, receiver, mode, goal, action, aux = record
        key = json.dumps([source, receiver, aux[0], [x[1:] for x in entry[0]], aux[1]])
        q = 0 if mode == 'audit' else action
        for tag in [mode, 'all'] + (['stable_audit'] if mode in ('stable', 'audit') else []):
            blocks[tag, key][q] += 1
        if mode in ('stable', 'audit') and goal:
            paired[c, source, receiver, goal, key] += 1 if mode == 'stable' else -1
    check(len(paired) == 256 and not any(paired.values()))
    for (tag, key), table in blocks.items():
        groups[tag].update(n=sum(table.values()), groups=1,
                           ceiling=max(table.values()), mixed=int(len(table) > 1))
    return dict(blocks=groups, matched=len(paired))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(dict(space=full_space(), comparison=comparison(), ceiling=ceiling()),
                      sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw == OUT.read_bytes())
    print(judge.sha256(raw).hexdigest())
