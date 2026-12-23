"""Search for a counterexample to the coincidence of the two rules: probes and a mutation search (article 3).

Evidence kind: code reading and a computed model; no measurement. The audited
functions are called read-only on synthetic inputs (see inputs.py). The program
is an adapted copy of the script of the cross-check (blind verifier, 22 December
2026); the pseudo-random generator has a fixed starting value, so every count is
reproducible.

A counterexample would be an input that passes the input check, on which the
estimator returns exactly one mechanism, and where the two rules give different
actions (or exactly one of them raises).

Parts
  seed_probe       every accepted base record x 4 states x 2 histories x 3 refresh records x 12 integer seeds
  non_integer_seed 5 values that are not of type int x 5 mechanisms (state 'different')
  refresh_probe    the refresh record must not enter either rule of pair A
  timing_probe     boundary values of the clocks
  search           mutation search: a valid input is damaged in 1-4 places

Usage (from the article directory):
    python -B crosscheck/fuzz.py                     # probes and 20 000 mutated inputs, a few seconds
    python -B crosscheck/fuzz.py --full              # 600 000 mutated inputs, about 3-5 minutes
    python -B crosscheck/fuzz.py --full --write      # also writes crosscheck/fuzz.json
"""
import argparse
from collections import Counter
import copy
from itertools import product
import json
from pathlib import Path
import random
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs as I  # noqa: E402

PRNG_START = 20261222
REDUCED_N = 20_000
FULL_N = 600_000
INTEGER_SEEDS = (0, 1, -1, 2, 7, 12345, 2**30 - 1, 2**30, 2**63, -2**70, 10**40, 99999)
OTHER_SEEDS = (None, True, 1.0, '7', 2.5)

POOL = [None, True, False, 0, 1, 2, 200, 200.0, 1.0, -1, '', ' ', 'channel', 'content', 'items', 'access', 'sample',
        'entry', 'copy', 'e', 's', 'use', 'advertise', 'edge', 'store', 'local', 'other', 'x', [], ['channel'],
        ['content'], ['items'], ['access'], ['sample'], ['entry'], ['channel', 'content'], ['content', 'channel'],
        ['items', 'access'], {}, I.KEY, I.BODY, I.OTHER, I.CH, I.E, I.O, I.D, I.OP, I.WHO['session'], 3, 4, 5, 10**9]


def seed_probe(a):
    c = Counter()
    for code, spec in I.BASE.items():
        for st, hi, rf in product(I.STATES, I.HISTORIES, I.REFRESH):
            recs = I.records(st, hi, rf, I.service(*spec))
            first = None
            for seed in INTEGER_SEEDS:
                p = a.arm('phase', recs, I.TICK, seed)
                o = a.arm('observable', recs, I.TICK, seed)
                if not (p[1] is True and p[2] == code):
                    raise ValueError('base record of %s is not accepted' % code)
                first = first or (p[0], o[0])
                c['checks'] += 1
                c['pair_of_actions_independent_of_seed'] += (p[0], o[0]) == first
                c['same_action'] += p[0] == o[0]
    return dict(c)


def non_integer_seed(a):
    """Only the rule with the phase reads the seed; a value that is not an int makes it raise."""
    rows = Counter()
    for seed in OTHER_SEEDS:
        for code, spec in I.BASE.items():
            recs = I.records('different', 'es', 's', I.service(*spec))
            p = a.arm('phase', recs, I.TICK, seed)
            o = a.arm('observable', recs, I.TICK, seed)
            rows['probes'] += 1
            rows['rule_with_phase_raises_ValueError'] += p[0] == 'raises:ValueError'
            rows['direct_rule_returns_an_action'] += o[0] in ('a0', 'aE', 'aS')
    return dict(rows)


def refresh_probe(a):
    c = Counter()
    for code, spec in I.BASE.items():
        for st, hi in product(I.STATES, I.HISTORIES):
            seen = set()
            for rf in I.REFRESH:
                recs = I.records(st, hi, rf, I.service(*spec))
                seen.add((a.arm('phase', recs, I.TICK, 3)[0], a.arm('observable', recs, I.TICK, 3)[0]))
            c['groups'] += 1
            c['one_pair_of_actions_for_all_refresh_records'] += len(seen) == 1
    return dict(c)


def timing_probe(a):
    c = Counter()
    ms = a.monitor.MS
    tick = 300 * ms
    cases = {
        'ok': ((tick - 249 * ms, tick - 240 * ms), (tick - 200 * ms, tick - 100 * ms), (tick - 50 * ms, tick - 1)),
        'equal_chain': ((tick - 10, tick - 10), (tick - 10, tick - 10), (tick - 10, tick - 10)),
        'arrived_equals_tick': ((100 * ms, 110 * ms), (120 * ms, 130 * ms), (140 * ms, tick)),
        'age_equals_250_ms': ((tick - 250 * ms, tick - 240 * ms), (tick - 200 * ms, tick - 100 * ms),
                              (tick - 50 * ms, tick - 1)),
        'age_1_ns_below_250_ms': ((tick - 250 * ms + 1, tick - 240 * ms), (tick - 200 * ms, tick - 100 * ms),
                                  (tick - 50 * ms, tick - 1)),
        'out_of_order': ((120 * ms, 130 * ms), (100 * ms, 110 * ms), (140 * ms, 150 * ms)),
        'float_time': ((100.0 * ms, 110 * ms), (120 * ms, 130 * ms), (140 * ms, 150 * ms)),
        'bool_time': ((True, 110 * ms), (120 * ms, 130 * ms), (140 * ms, 150 * ms)),
        'negative': ((-5, 110 * ms), (120 * ms, 130 * ms), (140 * ms, 150 * ms)),
    }
    accepted = {}
    for name, times in cases.items():
        for code, spec in I.BASE.items():
            for st, hi in product(I.STATES, I.HISTORIES):
                recs = I.records(st, hi, 's', I.service(*spec), times=times)
                p = a.arm('phase', recs, tick, 3)
                o = a.arm('observable', recs, tick, 3)
                c['checks'] += 1
                c['same_action'] += p[0] == o[0]
                accepted[name] = accepted.get(name, 0) + (p[1] is True)
    for code, spec in I.BASE.items():
        for opened, start, cut in ((1, 2, 5), (1, 2, 2), (2, 2, 5), (0, 1, 5), (1, 6, 5), (1, 2, 4), (1, 3, 5),
                                   (1, 4, 5), (True, 2, 5)):
            svc = I.service(*spec)
            svc.update(opened=opened, start=start, cut=cut)
            for st, hi in product(I.STATES, I.HISTORIES):
                recs = I.records(st, hi, 's', svc)
                p = a.arm('phase', recs, I.TICK, 3)
                o = a.arm('observable', recs, I.TICK, 3)
                c['service_clock_checks'] += 1
                c['service_clock_one_mechanism'] += p[1] is True
                c['service_clock_one_mechanism_same_action'] += p[1] is True and p[0] == o[0]
                c['service_clock_abstained_different_action'] += p[1] is not True and p[0] != o[0]
    return dict(counts=dict(c), inputs_accepted_by_case=accepted)


def tree_paths(obj, prefix=()):
    out = [prefix] if prefix else []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += tree_paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += tree_paths(v, prefix + (i,))
    return out


def mutate(rng, recs):
    """Damage a copy of the three messages in 1-4 places."""
    recs = copy.deepcopy(recs)
    for _ in range(rng.choice((1, 1, 1, 2, 2, 3, 4))):
        p = rng.choice(tree_paths(recs))
        parent = recs
        for k in p[:-1]:
            parent = parent[k]
        op = rng.random()
        try:
            if op < 0.55:
                parent[p[-1]] = copy.deepcopy(rng.choice(POOL))
            elif op < 0.70:
                del parent[p[-1]]
            elif op < 0.80 and isinstance(parent[p[-1]], list):
                parent[p[-1]].append(copy.deepcopy(rng.choice(POOL)))
            elif op < 0.88 and isinstance(parent[p[-1]], list) and len(parent[p[-1]]) > 1:
                parent[p[-1]].reverse()
            elif op < 0.94 and isinstance(parent[p[-1]], dict):
                parent[p[-1]][rng.choice(('extra', 'fields', 'stored_digest', 'channel', 'secondary'))] = \
                    copy.deepcopy(rng.choice(POOL))
            else:
                # splice the same place of another valid input (other mechanism)
                src = I.records('different', 'se', 'e', I.service(*I.BASE[rng.choice(list(I.BASE))]))
                for k in p:
                    src = src[k]
                parent[p[-1]] = copy.deepcopy(src)
        except (KeyError, IndexError, TypeError):
            pass
    return recs


def search(a, n, start=PRNG_START):
    rng = random.Random(start)
    c = Counter()
    raised = Counter()
    classes = Counter()
    by_mechanism = Counter()
    found = []
    for i in range(n):
        code = rng.choice(list(I.BASE))
        spec = list(I.BASE[code])
        if rng.random() < 0.3:                      # start from another route
            spec[0], spec[1] = rng.choice(I.ZONES[:4]), rng.choice(I.ZONES[:4])
        st = rng.choice(('different', 'different', 'different', 'match', 'absent', 'conflict'))
        recs = mutate(rng, I.records(st, rng.choice(('es', 'se')), rng.choice(('none', 's', 'e')), I.service(*spec)))
        seed = rng.choice((0, 1, 5, 2**30 - 1, -3))
        c['inputs'] += 1
        try:
            a.monitor.check_inputs(I.WHO, recs, I.TICK)
            admissible = True
        except I.CAUGHT:
            admissible = False
        c['admissible'] += admissible
        p = a.arm('phase', recs, I.TICK, seed)
        o = a.arm('observable', recs, I.TICK, seed)
        same = p[0] == o[0]
        c['condition_predicts_pair_A'] += (not same) == a.in_excluded_set(recs, I.TICK)
        if p[1] is True:
            c['one_mechanism'] += 1
            c['one_mechanism_A_same'] += same
            c['one_mechanism_A_different'] += not same
            by_mechanism[p[2]] += 1
            svc = recs[1]['reply']['answer']['service']
            classes[p[2], svc['request']['src'], svc['request']['dst']] += 1
            _, linked, forecast = a.reservation_pair(recs, I.TICK, seed)
            c['one_mechanism_B_same'] += linked == forecast
            c['one_mechanism_B_different'] += linked != forecast
            if not same and len(found) < 20:
                found.append(dict(index=i, rule_with_phase=p[0], direct_rule=o[0], seed=seed, records=recs))
        elif admissible:
            c['abstained'] += 1
            if o[0].startswith('raises:'):
                c['abstained_A_direct_rule_raised'] += 1
                raised[o[0][7:]] += 1
            elif p[0].startswith('raises:'):
                c['abstained_A_rule_with_phase_raised'] += 1
            elif same:
                c['abstained_A_same'] += 1
            else:
                c['abstained_A_different'] += 1
        else:
            c['rejected_by_input_check'] += 1
            c['rejected_both_keep'] += p[0] == o[0] == 'a0'
    return dict(inputs=n, prng_start=start, counts=dict(sorted(c.items())),
                direct_rule_raised_by_type=dict(sorted(raised.items())),
                one_mechanism_by_mechanism=dict(sorted(by_mechanism.items())),
                accepted_classes={'%s %s->%s' % k: v for k, v in sorted(classes.items())},
                accepted_classes_count=len(classes), counterexamples=found)


def build(full=False, audited=None):
    a = audited or I.Audited()
    out = dict(evidence_kind='code reading and computed model; no measurement',
               seed_probe=seed_probe(a), non_integer_seed=non_integer_seed(a), refresh_probe=refresh_probe(a),
               timing_probe=timing_probe(a), reduced=search(a, REDUCED_N))
    if full:
        started = time.time()
        out['full'] = search(a, FULL_N)
        out['full_seconds'] = round(time.time() - started)
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--full', action='store_true', help='600 000 mutated inputs')
    p.add_argument('--write', action='store_true', help='write fuzz.json next to this file (requires --full)')
    args = p.parse_args(argv)
    if args.write and not args.full:
        p.error('--write stores both results and therefore needs --full')
    result = build(args.full)
    if args.write:
        with open(HERE / 'fuzz.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    for name in ('seed_probe', 'non_integer_seed', 'refresh_probe', 'timing_probe'):
        print(name, result[name])
    for name in ('reduced', 'full'):
        if name in result:
            r = result[name]
            print(name, r['counts'])
            print(' ', r['direct_rule_raised_by_type'], r['one_mechanism_by_mechanism'],
                  'classes', r['accepted_classes_count'], 'counterexamples', len(r['counterexamples']))
    return result


if __name__ == '__main__':
    main()
