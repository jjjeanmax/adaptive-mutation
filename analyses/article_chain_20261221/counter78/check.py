"""Independent, retrospective verification of the frozen counter78 records.

Run python -B -I -S check.py [--all]. The optional switch prints the full
cross-tabulation. Only the standard library, PLAN.md and the archived rows
are used. No new measurements and no interpretation as incident labels.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import gzip
import json
import sys


HERE = Path(__file__).resolve().parent
PIN = '3d9731dbdf1ed025cff775bc3c891799a1ee756845a2f5d6d9d6840dd9577f6f'
LIMIT = 250_000_000
DIM = ('owner', 'start', 'first', 'lane', 'dest', 'kind', 'diverted', 'closed', 'fault')
ARMS = ('receipt', 'demand', 'order', 'single', 'shared', 'early')
PHASES = tuple('q'+str(i) for i in range(6))
BOTH = {0, 1}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def grid():
    return product(*(range(1, 6) if k == 'kind' else range(12) if k == 'fault'
                     else range(2) for k in DIM))


def expected(key):
    owner, start, first, lane, dest, kind, diverted, closed, fault = key
    assigned = owner ^ lane
    served = assigned ^ diverted
    mask = fault if fault < 8 else 0
    receipt = {served ^ (mask & 1)}
    # First recorded debit is attributed to the first *started* job in
    # the early comparator, even if the other job reached the ledger first.
    first_debit = owner ^ diverted ^ first ^ ((mask >> 1) & 1)
    early = {first_debit ^ int(lane != start)}
    demand = {first_debit ^ int(lane != first)} if closed else BOTH
    order = {served ^ (mask >> 2)} if fault < 8 else BOTH
    # Single failure requires support by at least two channels. For the
    # shared failure the trusted evidence is either the ledger alone, or
    # the agreement of dispatcher and counters. Missing evidence is neutral.
    single = (receipt & demand) | (receipt & order) | (demand & order)
    shared = order | (receipt & demand)
    phase = lambda unit: 'q0' if unit == dest else PHASES[kind]
    answers = {name: {phase(x) for x in choices} for name, choices in
               zip(ARMS, (receipt, demand, order, single, shared, early), strict=True)}
    return assigned, served, phase(assigned), phase(served), answers


def strata(key):
    *_, diverted, closed, fault = key
    scope = ('diverted' if diverted else 'as_assigned')
    windows = 'closed' if closed else 'overlap'
    family = 'in_model' if fault <= 4 else 'outside' if fault <= 7 else 'unavailable'
    yield from ('all', scope, windows, family, f'fault/{fault}', f'{scope}/{family}',
                f'{scope}/{family}/{windows}', f'{scope}/{windows}/fault/{fault}')
    yield 'starts_first' if key[1] == key[2] else 'starts_second'


def record(stats, choices, label, on_time):
    stats['n'] += 1
    stats['on_time'] += on_time
    if label not in choices:
        stats['excluded'] += 1
    elif len(choices) == 1:
        stats['correct'] += 1
        stats['timely_correct'] += on_time
    else:
        stats['ambiguous'] += 1


def summarize(c):
    n = c['n']
    check(n and n == c['correct'] + c['excluded'] + c['ambiguous'], 'status partition')
    return {k: c[k] for k in ('n','correct','excluded','ambiguous','on_time','timely_correct')} | {
        'numeric_80_5': 5*c['timely_correct'] >= 4*n and 20*c['excluded'] <= n}


def verify(rows):
    pending = set(grid())
    check(len(pending) == 7680, 'protocol size')
    table = defaultdict(Counter)
    twins = {}
    elapsed = []
    for line, row in enumerate(rows, 1):
        d = row['design']
        check(set(d) == set(DIM) and all(type(v) is int for v in d.values()), f'design {line}')
        key = tuple(d[k] for k in DIM)
        check(key in pending, f'duplicate or invalid combination {line}')
        pending.remove(key)
        assigned, served, truth, actual, model = expected(key)
        check(all(type(row[k]) is int for k in ('assigned','served')) and
              (row['assigned'], row['served'], row['truth'], row['actual'])
              == (assigned, served, truth, actual), f'references {line}')
        ns, answers = row['elapsed_ns'], row['answers']
        check(type(ns) is int and ns >= 0 and set(answers) == set(ARMS), f'envelope {line}')
        elapsed.append(ns)
        groups = list(strata(key))
        for arm, choices in answers.items():
            check(type(choices) is list and len(choices) == len(model[arm])
                  and set(choices) == model[arm], f'{line} {key} {arm}: {choices} != {model[arm]}')
            for ref, label in (('assigned', truth), ('served', actual)):
                for group in groups:
                    record(table[group,ref,arm,'all'], choices, label, ns <= LIMIT)
                    record(table[group,ref,arm,label], choices, label, ns <= LIMIT)
        # Flip both the owner's assignment and deviation from it. Check the
        # archived answer sets, not equality of incidental execution timings.
        pair = (key[0] ^ 1, *key[1:6], key[6] ^ 1, *key[7:])
        if pair in twins:
            previous, other, outputs = twins.pop(pair)
            check(previous == served and {other, truth} == {'q0', PHASES[key[5]]}
                  and outputs == model, 'assignment symmetry')
        else:
            twins[key] = (served, truth, model)
    check(not pending, 'missing combinations')
    check(not twins, 'unpaired assignment reversal')
    data = {k:summarize(c) for k,c in table.items()}
    for mode in ('overlap', 'closed'):
        base = f'as_assigned/in_model/{mode}'
        shared = data[base,'assigned','shared','all']
        demand = data[base,'assigned','demand','all']
        check(shared['n'] == 800 and shared['excluded'] == 0, 'main safety condition')
        if mode == 'overlap':
            check(shared['correct'] > demand['correct'], 'main comparison')
    elapsed.sort()
    duration = dict(n=len(elapsed), p50=elapsed[3839], p95=elapsed[7295], maximum=elapsed[-1],
                    at_limit=elapsed.count(LIMIT), late=sum(ns > LIMIT for ns in elapsed))
    for arm in ARMS:
        counts = data['all','assigned',arm,'all']
        check(counts['correct'] == counts['excluded'], 'asymmetric counts across owner reversal')
    return data, duration


def report(full=False):
    check(sha256((HERE/'PLAN.md').read_bytes().replace(b'\r\n', b'\n')).hexdigest() == PIN, 'plan')
    with gzip.open(HERE/'records.jsonl.gz') as stream:
        data, elapsed = verify(map(json.loads, stream))
    print('elapsed_ns', json.dumps(elapsed, sort_keys=True))
    print('group reference method phase n correct excluded ambiguous on_time timely_correct numeric_80_5')
    for key, counts in sorted(data.items()):
        group, ref, arm, phase = key
        if full or (group == 'all' and (phase == 'all' or arm == 'shared')) or (
                group.startswith('as_assigned/in_model/') and ref == 'assigned' and phase == 'all') or (
                arm == 'shared' and phase == 'all' and group.count('/') == 1 and not group.startswith('fault')):
            print(*key, *counts.values())


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--all']), 'usage: check.py [--all]')
    report(bool(sys.argv[1:]))
