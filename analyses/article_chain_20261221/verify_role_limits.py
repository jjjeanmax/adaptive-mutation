"""Exact finite-design limits, conditioned on observable *types* only. No fitted model."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import sys

from verify_follow_outcomes import audit, require, INDEX, ROOT, ROLES


def verify_order(index, sample):
    """Check that the first uses of both lanes arrived before each second-page cut."""
    def rows(name):
        data = (ROOT / name).read_bytes()
        require(sha256(data).hexdigest()==index[name], 'changed '+name)
        return map(json.loads, data.splitlines())

    def identity(r):
        return r['session'], r['task'], r['version']

    local = iter(rows('consumer.jsonl'))
    available = {}
    for call in rows('calls.jsonl'):
        if call['peer'] != 'consumer':
            continue
        r = call['reply']
        require(next(local)==r, 'receiver-side use differs from coordinator response')
        if r['part']==1:
            require(identity(r) not in available, 'duplicate task version')
            available[identity(r)] = (call['arrived_ns'], 3 if r['matches'] else 5, r['operation'])
    require(next(local, None) is None and len(available)==1024, 'incomplete input')
    cuts = {}
    for r in rows('predictions.jsonl'):
        if r['part']==2:
            require(identity(r) not in cuts and r['operation']==available[identity(r)][2], 'wrong operation')
            cuts[identity(r)] = r['estimate']['tick_ns']
    require(set(cuts)==set(available), 'missing decision')
    for job,(path,_) in zip(rows('truth.jsonl'), sample, strict=True):
        prefix = []
        for v in (1, 2):
            keys = [(job['session'], t, v) for t in job['tasks']]
            prefix.extend(available[k] for k in keys)
            require(tuple(r[1] for r in prefix)==path[:2*v], 'wrong type prefix')
            require(max(r[0] for r in prefix)<min(cuts[k] for k in keys), 'unavailable type')


def reachable(pairs):
    """Achievable (correct ordinary, correct other) totals in one mechanism.

    Each block has equal counts of two labels. Choosing a wrong third singleton
    or excluding a possible label without a correct singleton is weakly dominated
    by keeping the pair. Blocks remain indivisible for a deterministic rule.
    """
    attainable = {(0, 0)}
    for size in pairs:
        attainable |= {(a + size, b) for a, b in attainable} | {(a, b + size) for a, b in attainable}
    return attainable


def limits(sample, observation):
    blocks = defaultdict(Counter)
    for path, roles in sample:
        for i, phase in enumerate(roles):
            lane, version = i % 2, i // 2 + 1
            if observation == 'own':
                history = path[lane:i+1:2]
            elif observation == 'both_so_far':
                # By the second-page decision both tasks have delivered page one.
                history = path[:2*version]
            else:
                history = path
            blocks[lane, version, history][phase] += 1
    sizes = {3: [], 5: []}
    totals = Counter()
    for c in blocks.values():
        incident = [k for k in (3, 5) if c[k]]
        require(len(incident) == 1 and c[0] == c[incident[0]] > 0, 'not a balanced pair')
        sizes[incident[0]].append(c[0])
        totals.update(c)
    quota = [(4*totals[q]+4)//5 for q in ROLES]
    budget = [totals[q]//20 for q in ROLES]
    safe = set()
    least, combinations = sum(totals.values()), 0
    left, right = reachable(sizes[3]), reachable(sizes[5])
    for routine3, three in left:
        for routine5, five in right:
            good = routine3+routine5, three, five
            excluded = three+five, routine3, routine5
            combinations += 1
            if all(e <= b for e,b in zip(excluded, budget)):
                safe.add(good)
            # Optimistic oracle corrects an individual row at no time cost.
            # Repairing an exclusion also supplies a missing correct singleton.
            extra = sum(max(0, t-g, e-b) for t,g,e,b in zip(quota,good,excluded,budget))
            least = min(least, extra)
    worst_best = max(min(Fraction(g[i], totals[q]) for i,q in enumerate(ROLES)) for g in safe)
    return dict(blocks=len(blocks), per_label_block_sizes=sorted(set(sizes[3]+sizes[5])),
                correct_needed=quota, exclusion_budget=budget, possible_totals_examined=combinations,
                max_correct_under_budget=max(map(sum,safe)),
                optimal_splits=sorted([list(g) for g in safe if sum(g)==max(map(sum,safe))]),
                best_minimum_fraction=[worst_best.numerator, worst_best.denominator],
                extra_rows_with_perfect_correction=least)


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest()==INDEX, 'wrong index')
    index = json.loads(raw)
    sample = audit(index)
    verify_order(index, sample)
    result = {k:limits(sample,k) for k in ('own','both_so_far','all_including_future')}
    require(result['all_including_future']['max_correct_under_budget'] ==
            8*((512//20)//8 + 2*((256//20)//8)), 'check closed-form budget')
    require(result['own']['max_correct_under_budget'] <= result['both_so_far']['max_correct_under_budget']
            <= result['all_including_future']['max_correct_under_budget'], 'nested observations')
    return dict(index_sha256=INDEX, order=['q0','q3','q5'], n=[512,256,256], results=result)


if __name__ == '__main__':
    data = report()
    if sys.argv[1:] == ['--verify']:
        expected = json.loads(Path(__file__).with_name('role_limits.json').read_text(encoding='utf-8'))
        require(data==expected, 'bounds changed')
        print('Reproduced three finite-design limits from the sealed logs.')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
