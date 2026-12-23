"""Sample size for the next paired comparison (article 3). Computed model, not data.

Unit: one self-contained block in which both policies meet the same freshly
drawn scenario. Outcome of a block for a policy is binary (favourable or not).
b = P(only the first policy is favourable), w = P(only the second one is).

Test: exact one-sided McNemar (binomial test on discordant blocks), level 0.025.
The numbers are valid only if blocks are independent draws; repeated cells of a
deterministic stand are not independent and must not be counted as blocks.

Scope of the table. It applies only to a FUTURE collection in which the blocks
are independent draws from a declared random population of scenarios. In the
four existing series every full point of the plan occurs once and the action and
the outcome follow from the allocation (crosscheck/structure.py), so statistics
"by blocks" of those series carry no sampling meaning and the table must not be
applied to them.

Rules without the phase at the same price (functions mismatch_coin and
random_equal_price) are a model on the recorded layout of the series, not an
executed policy. Their assumptions are listed in ASSUMPTIONS below and written
to power.json.

Usage:  python -B power.py [--write]
"""
import argparse
from fractions import Fraction
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALPHA = 0.025
SCENARIOS = ((0.30, 0.05), (0.20, 0.05), (0.15, 0.05), (0.10, 0.05), (0.10, 0.02),
             (0.05, 0.01), (0.05, 0.00), (0.03, 0.00), (0.02, 0.00))
SIZES = (36, 60, 72, 100, 160, 240, 320, 480, 640, 960)

# Layout of one policy, read from the records (recount.json, series.<name>.order_mismatch, any policy):
# tasks whose instruction differs from the open cell, by type of task, and those of them whose client
# keeps one coordinate from memory; changes applied by the policy 'phase'. tests/test_power.py compares
# these constants with recount.json.
LAYOUT = {
    'contrast26': dict(extra_mismatch=80, routine_mismatch=20, extra_kept=60, routine_kept=20, changes=80),
    'reservation': dict(extra_mismatch=40, routine_mismatch=10, extra_kept=30, routine_kept=10, changes=40),
}
ASSUMPTIONS = (
    'the rule changes the configuration only on a task whose instruction differs from the open cell '
    'while the receipt copy agrees with the cell (the condition conflict is not a mismatch)',
    'the coordinate is chosen without reading which coordinate the client keeps; a change touches the '
    'kept coordinate with probability 1/2 where the client keeps one',
    'equal price means equal EXPECTED number of changes: at a mismatch the rule acts with probability '
    'changes / mismatches (0.8 in both series), which stands for leaving out the channel mechanism; '
    'acting at every mismatch gives 100 and 50 changes instead of 80 and 40',
    'the outcome is assigned by the relation found in the records: the task is not completed if and '
    'only if the change touched the kept coordinate (4 slots for 3 fragments, one hit costs 2 slots)',
    'the rule was never run on the stand; the numbers are expectations, and the count of a single run varies',
)


def log_pmf(n, k, p):
    if p <= 0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1:
        return 0.0 if k == n else -math.inf
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def upper_tail(n, k, p):
    """P(X >= k) for X ~ Bin(n, p)."""
    if k <= 0:
        return 1.0
    return min(1.0, math.fsum(math.exp(log_pmf(n, i, p)) for i in range(k, n + 1)))


def critical(d, alpha=ALPHA):
    """Smallest k with P(Bin(d, 1/2) >= k) <= alpha, or None if no k rejects."""
    total = 2 ** d
    tail = 0
    answer = None
    for k in range(d, -1, -1):
        tail += math.comb(d, k)
        if tail > alpha * total:
            break
        answer = k
    return answer


def power(n, b, w, alpha=ALPHA):
    """Exact power of the one-sided exact McNemar test with n independent blocks."""
    if not (0 <= b and 0 <= w and b + w <= 1):
        raise ValueError('b and w must be probabilities with b + w <= 1')
    if b + w == 0:
        return 0.0
    share = b / (b + w)
    total = 0.0
    for d in range(1, n + 1):
        k = critical(d, alpha)
        if k is None:
            continue
        weight = math.exp(log_pmf(n, d, b + w))
        if weight:
            total += weight * upper_tail(d, k, share)
    return total


def power_fraction(n, b, w, alpha=Fraction(1, 40)):
    """Same quantity with exact fractions (slow; used to check the float code)."""
    b, w = Fraction(b), Fraction(w)
    same = 1 - b - w
    total = Fraction(0)
    for d in range(1, n + 1):
        k = critical(d, alpha)
        if k is None:
            continue
        for wins in range(k, d + 1):
            total += (math.comb(n, d) * math.comb(d, wins) * b ** wins * w ** (d - wins) * same ** (n - d))
    return total


def smallest_n(b, w, target, alpha=ALPHA, cap=5000, hold=12):
    """Smallest n such that power stays >= target for the next `hold` sizes too.

    Power of an exact test is not monotone in n, hence the stability window.
    """
    run = 0
    for n in range(1, cap + 1):
        run = run + 1 if power(n, b, w, alpha) >= target else 0
        if run == hold + 1:
            return n - hold
    return None


def zero_discordance_bound(n, confidence=0.95):
    """Upper bound for P(discordant block) after 0 discordant blocks out of n independent ones."""
    return 1 - (1 - confidence) ** (1 / n)


def blocks_for_bound(delta, confidence=0.95):
    """Independent blocks needed so that zero discordant blocks bound the rate below delta."""
    return math.ceil(math.log(1 - confidence) / math.log(1 - delta))


def random_equal_price(blocks, blocks_with_kept_coordinate, change_probability):
    """Expectation for 'change one random coordinate with probability p' (model).

    Each task (extra and routine alike) is changed independently with
    probability p; the coordinate is chosen at random, so a change touches the
    kept coordinate with probability 1/2 when one exists. One change costs the
    same as in the compared policies, so equal price means equal expected
    number of changes: p = changes / tasks.
    """
    hit = change_probability / 2
    k = blocks_with_kept_coordinate
    return dict(expected_changes=2 * blocks * change_probability,
                expected_extra_not_reached=k * hit,
                expected_routine_lost=k * hit,
                expected_favourable_blocks=k * hit * (1 - hit),
                blocks=blocks)


def mismatch_coin(extra_mismatch, routine_mismatch, extra_kept, routine_kept, act_probability):
    """Expectation for 'act only on an order mismatch, choose the coordinate by a coin' (model).

    extra_mismatch / routine_mismatch: tasks where the visible order differs
    from the reserved object; *_kept: those among them whose client keeps one
    coordinate from memory. In the contrast26 layout the routine twin of a
    mismatching extra task shows a matching order, so it is never changed.
    """
    return dict(expected_changes=(extra_mismatch + routine_mismatch) * act_probability,
                expected_extra_not_reached=extra_kept * act_probability / 2,
                expected_routine_lost=routine_kept * act_probability / 2,
                expected_favourable_blocks=extra_kept * act_probability / 2)


def binomial_pmf(n, k, p):
    return math.comb(n, k) * p ** k * (1 - p) ** (n - k)


def rules_without_phase():
    """Expectations of the simple rule on the layouts of both series, with and without thinning (model)."""
    out = {}
    for name, lay in LAYOUT.items():
        mismatches = lay['extra_mismatch'] + lay['routine_mismatch']
        share = Fraction(lay['changes'], mismatches)
        args = (lay['extra_mismatch'], lay['routine_mismatch'], lay['extra_kept'], lay['routine_kept'])
        thinned = mismatch_coin(*args, float(share))
        out[name] = dict(
            layout=lay, mismatches=mismatches, act_probability_for_equal_price=str(share),
            equal_expected_price=thinned,
            every_mismatch=mismatch_coin(*args, 1.0),
            # Per applied change the two expectations do not depend on the thinning.
            extra_not_reached_per_change=str(Fraction(lay['extra_kept'], 2 * mismatches)),
            routine_lost_per_change=str(Fraction(lay['routine_kept'], 2 * mismatches)),
            # A single run of the random rule: the count is binomial, not a fixed number.
            probability_of_exactly_the_expected_extra_count=round(
                binomial_pmf(lay['extra_kept'], round(thinned['expected_extra_not_reached']), float(share) / 2), 6),
            probability_of_exactly_the_expected_routine_count=round(
                binomial_pmf(lay['routine_kept'], round(thinned['expected_routine_lost']), float(share) / 2), 6))
    return out


def build():
    table = []
    for b, w in SCENARIOS:
        table.append(dict(b=b, w=w, power={str(n): round(power(n, b, w), 6) for n in SIZES},
                          n_for_0_80=smallest_n(b, w, 0.80), n_for_0_90=smallest_n(b, w, 0.90)))
    return dict(evidence_kind='computed model; no measurement', alpha_one_sided=ALPHA,
                table_scope='future collection only: blocks must be independent draws from a declared random '
                            'population of scenarios; not applicable to the four existing series',
                table=table,
                rules_without_phase=rules_without_phase(), assumptions_of_rules_without_phase=list(ASSUMPTIONS),
                zero_discordance=dict(
                    bound_after_0_of={str(n): round(zero_discordance_bound(n), 6) for n in (60, 160, 320, 960)},
                    blocks_for_bound={str(d): blocks_for_bound(d) for d in (0.10, 0.05, 0.02, 0.01)}),
                random_equal_price_contrast26=random_equal_price(160, 140, 80 / 320),
                mismatch_coin_equal_price_contrast26=mismatch_coin(80, 20, 60, 20, 80 / 100),
                smallest_n_note='smallest n whose power stays above the target for the next 12 sizes')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--write', action='store_true')
    args = p.parse_args(argv)
    result = build()
    if args.write:
        with open(HERE / 'power.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True) + '\n')
    print('b     w     ' + ' '.join('%6d' % n for n in SIZES) + '   n(0.80) n(0.90)')
    for row in result['table']:
        print('%.2f  %.2f  ' % (row['b'], row['w']) + ' '.join('%6.3f' % row['power'][str(n)] for n in SIZES)
              + '   %7s %7s' % (row['n_for_0_80'], row['n_for_0_90']))
    print('zero discordance', result['zero_discordance'])
    print('random at equal price (contrast26 design)', result['random_equal_price_contrast26'])
    print('order mismatch + coin at equal price', result['mismatch_coin_equal_price_contrast26'])
    for name, row in result['rules_without_phase'].items():
        print(name, 'equal expected price', row['equal_expected_price'], '| every mismatch', row['every_mismatch'],
              '| per change', row['extra_not_reached_per_change'], row['routine_lost_per_change'],
              '| P(exact)', row['probability_of_exactly_the_expected_extra_count'],
              row['probability_of_exactly_the_expected_routine_count'])
    return result


if __name__ == '__main__':
    main()
