"""Offline verification of the frozen 283B measurements and use of the sums.

Run with no arguments to compare the aggregate with scores283b.json. No
consumer, database or timing experiment is started during verification.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from random import Random
import sys
import zlib

import capture283b as series
from capture283b import (BindingView, Call, Comparison, HERE, Result, Scope,
                         Seen, VersionedEstimate, forecast, recheck)
from phase_consumer_dependency import BOTH, Link, Snapshot
from phase_consumer_revision import (Assignment, ConsumerEstimate, Evidence,
                                     FILL, Owner, Reserve, REVISE, Waiting)
from phase_request_handler_history import OPEN
from phase_request_two_lines import ALL, GAP


INPUTS = {
    'observations283b.zb64': '450580c9c12ca5ebe23fa78416c24c1b168dc711d1b90d9bd0e5719b11de3e20',
    'applications283b.zb64': '6c5bf54bed95960f250f01756d5180fdb910838d75f51a0aba1b8b8f2b3b039e',
}
DEST = HERE / 'scores283b.json'
LIMIT = 250_000_000


def require(condition, what):
    if not condition:
        raise ValueError(what)


def load(name):
    raw = (HERE / name).read_bytes()
    require(sha256(raw).hexdigest() == INPUTS[name], name)
    return json.loads(zlib.decompress(b64decode(raw.strip(), validate=True)))


def decode(row):
    (o, a, w), c = row
    owner = Owner(*o[:-1], tuple(Reserve(*r) for r in o[-1]))
    assignment = Assignment(Scope(*a[0]), Call(*a[1]), *a[2:])
    snap = Snapshot(Link(*w[3][0]), *w[3][1:])
    waiting = Waiting(Scope(*w[0]), Call(*w[1]), w[2], snap)
    return BindingView(Evidence(owner, assignment, waiting), Comparison(Scope(*c[0]), *c[1:]))


def inspect_view(view, scope, call, lower, upper):
    (o, a, w), c = view
    s = w.observed
    require(a.call == w.call == call and scope == a.scope == w.scope == c.scope, 'wrong call')
    require(o[:5] == (scope.session, scope.resource, scope.version, scope.recipient,
                      scope.generation) and o.complete, 'owner revision')
    require(s.link == Link(scope.recipient, scope.task, scope.resource, scope.version, scope.future)
            and s.waiting and s.complete, 'wrong continuation')
    require(lower <= a.received <= s.sampled <= s.received <= o.sampled <= o.received < upper,
            'collection chronology')
    require(0 < a.issued < c.observed == s.compared <= a.received and s.mismatch is c.mismatch,
            'missing renewed comparison')
    require(len(o.rows) == 2 and len({r.slot for r in o.rows}) == 2
            and len({r.receipt for r in o.rows}) == 2, 'reservations')
    matches = [r for r in o.rows if r.slot == w.slot == c.slot and r.receipt == a.receipt]
    require(len(matches) == 1, 'assignment to consumer')
    return matches[0].occupied


def fault_checks(scope, call, now, v, refreshed, prior_time, counts):
    (o, a, w), c = v
    other, = [r for r in o.rows if r.slot != c.slot]
    # Include a consistent but stale timestamp at both endpoints. A mere
    # disagreement between copies would test a different condition.
    for name, when in [('pre_issue', a.issued - 1), ('same_tick', a.issued)]:
        stale = w._replace(observed=w.observed._replace(compared=when))
        altered = BindingView(Evidence(o, a, stale), c._replace(observed=when))
        require(forecast(scope, call, now, (altered,)) == BOTH, name)
        counts[name] += 1
    swapped = w._replace(slot=other.slot)
    foreign = BindingView(Evidence(o, a, swapped), c._replace(slot=other.slot))
    invalid = {
        'other_slot': (foreign,),
        'other_receipt': (BindingView(Evidence(o, a._replace(receipt=other.receipt), w), c),),
        'old_generation': (v._replace(comparison=c._replace(
            scope=scope._replace(generation=scope.generation-1))),),
        'late_owner': (BindingView(Evidence(o._replace(received=now), a, w), c),),
        'missing': (), 'duplicate': (v, v),
    }
    for name, batch in invalid.items():
        require(forecast(scope, call, now, batch) == BOTH, name)
        counts[name] += 1
    require(forecast(scope, call, a.issued + GAP + 1, (v,)) == BOTH, 'expiry')
    counts['expiry'] += 1
    sc, fresh, at = refreshed
    # Reusing a prior snapshot for a new check must not preserve a decision.
    expired = recheck(sc, call, at, (v,), v, forecast(scope, call, now, (v,)), prior_time)
    require(not expired.current and expired.use == BOTH, 'reused snapshot')
    counts['no_revival'] += 1
    # A fully consistent wrong binding is indistinguishable by these checks.
    # This is a counterfactual, never an actual outcome from the workload.
    if c.mismatch:
        forged = foreign._replace(evidence=foreign.evidence._replace(
            assignment=a._replace(receipt=other.receipt)))
        baseline = forecast(scope, call, now, (v,))
        other_use = forecast(scope, call, now, (forged,))
        require({baseline, other_use} == {REVISE, FILL}, 'consistent substitution')
        counts['coherent_false_binding_not_detected'] += 1


def replay(pair, setup, faults):
    model = VersionedEstimate(*setup)
    reference = ConsumerEstimate(*setup)
    silent = VersionedEstimate(*setup)
    for k, row in enumerate(pair):
        q, s = Call(*row['read']), Scope(*row['scope'])
        op, token, done = row['opening']
        opening = Call(token, 'line'+str(k), 'POST', q.service, OPEN)
        require(op < done <= row['prepare'] < row['start'] <= row['at'] <
                row['got'] < row['delivered'] < row['closed'], 'caller time')
        require(row['start'] < row['begin'] < row['end'] < row['closed']
                and len(row['controls']) == 2 and min(row['controls']) > 0, 'reader time')
        for machine in (model, reference, silent):
            machine.estimate(op, opening)
            machine.close(Result(token, q.before, 200, False), True, access_source=True, closed=done)
        v = decode(row['event'])
        inspect_view(v, s, q, row['prepare'], row['start'])
        at = row['at']
        receipt = (Seen(token, q.before, done),)
        use = forecast(s, q, at, (v,))
        whole = model.observe_version(at, q, receipt, scope=s, views=(v,), require_revision=True)
        old = reference.estimate(at, q, receipt)
        missing = silent.observe_version(at, q, receipt)
        require(missing.original == old and missing.use == BOTH and missing.phases == old.possible,
                'compatibility without source')
        guarded = ALL if old.possible == 1 and use != REVISE else old.possible
        require([list(old), use, guarded] == row['forecast']
                and whole.original == old and whole.use == use == row['preview']
                and whole.phases == row['forecast'][2], 'preview or full estimate')
        for machine in (model, reference, silent):
            machine.close(Result(q.token, q.before, 200, False), closed=row['closed'])
            require(not machine.broken, 'history')
        scope, evidence, when, answer, received = row['refresh']
        sc, fresh = Scope(*scope), decode(evidence)
        require(row['closed'] < when < received, 'recheck time')
        checked = recheck(sc, q, when, (fresh,), v, use, row['got'])
        require(list(checked) == answer, 'saved recheck')
        fault_checks(s, q, at, v, (sc, fresh, when), row['got'], faults)

def verify_use(pair, applied, n, mode):
    locked, release, resumed, commit, (journal, attribution, balances, lists) = applied
    total = n*(n+1)//2
    require(len(journal) == 2 + int(mode == 4) and len(attribution) == len(resumed) == 2
            and len(balances) == len(lists) == 1, 'application ledger')
    require(balances[0][1] == lists[0][1] == total, 'sum')
    target = {balances[0][0]: REVISE, lists[0][0]: FILL}
    require(len(target) == 2 and set(target) == {r['read'][0] for r in pair}, 'consumers')
    require(pair[0]['closed'] < pair[1]['opening'][0] and pair[1]['closed'] < locked
            and pair[0]['refresh'][4] < pair[1]['refresh'][2] < release < commit, 'pair order')
    slots = {op:(slot, gen) for slot, op, gen in attribution}
    require(slots.keys() == target.keys() and len(set(x[0] for x in slots.values())) == 2,
            'consumer attribution')
    require(pair[0]['event'][0][0][-1] == pair[1]['event'][0][0][-1], 'shared reservation')
    for row, (began, ended) in zip(pair, resumed, strict=True):
        call = Call(*row['read'])
        expected = target[call.token]
        slot, gen = slots[call.token]
        require(gen == 1 + (mode != 1), 'final generation')
        prior = (total if mode == 4 else 0) if expected == REVISE else None
        # The maintenance update retains version 1. Never score it as a
        # consumer write, including when both updates write the same number.
        expected_rows = [[slot, gen, prior, total, 1, 2]]
        if mode == 4 and expected == REVISE:
            expected_rows.append([slot, 1, 0, total, 1, 1])
        require(sorted(r for r in journal if r[0] == slot) == sorted(expected_rows),
                'trigger history')
        s = Scope(*row['scope'])
        previous, event = decode(row['previous']), decode(row['event'])
        sc, raw, at, (new, current, reason), done = row['refresh']
        sc, fresh = Scope(*sc), decode(raw)
        inspect_view(previous, s._replace(generation=1), call, 0, pair[0]['opening'][0])
        occupied = inspect_view(fresh, sc, call, locked, at)
        require(occupied == (prior is not None) and fresh.comparison.mismatch == (prior != total),
                'verified prior')
        require(s.generation == 1 + (mode in (2, 4)) and sc == s._replace(generation=gen)
                and fresh.comparison.slot == slot, 'current binding')
        for left, right, changed in ((previous, event, mode in (2,4)), (event, fresh, mode == 3)):
            require((left.comparison.slot != right.comparison.slot) == changed, 'slot switch')
            if changed:
                require(left.evidence.owner.received < right.evidence.assignment.issued
                        and right.evidence.assignment.issued < right.comparison.observed,
                        'reassignment chronology')
            else:
                require(left.comparison == right.comparison, 'stable comparison')
        if mode == 3:
            require(pair[1]['closed'] < fresh.evidence.assignment.issued < locked,
                    'change after prediction')
        require(locked < at < done < release <= began < ended <= commit, 'actual resumption')
        require((new, current, reason) == (
            (BOTH, False, 'unverified') if prior == total else
            (expected, False, 'superseded') if mode == 3 else
            (expected, True, 'unchanged')), 'recheck versus application')
    return target


def metrics(row, actual):
    use = row['preview']
    _, _, _, (new, current, reason), _ = row['refresh']
    hit = use == actual
    values = dict(n=1, correct=hit, excluded=not (use & actual), uncertain=use == BOTH,
                  refreshed_correct=new == actual, refreshed_uncertain=new == BOTH,
                  refreshed_excluded=not (new & actual), confirmed=current,
                  superseded=reason == 'superseded', unverified=reason == 'unverified')
    for label, field in (('preview','got'), ('full','delivered')):
        t = row[field]
        values[label+'_before_begin'] = t < row['begin']
        values[label+'_before_end'] = t < row['end']
        for origin in ('start', 'prepare'):
            lag = t - row[origin]
            stem = label+'_'+origin
            values[stem+'_within_limit'] = lag <= LIMIT
            values[stem+'_both_controls'] = lag < min(row['controls'])
            timely = lag <= LIMIT and t < row['end'] and lag < min(row['controls'])
            values[stem+'_timely'] = timely
            values[stem+'_timely_correct'] = timely and hit
    return values


def threshold(count):
    require(count['correct'] + count['uncertain'] + count['excluded'] == count['n'],
            'outcome partition')
    require(count['confirmed'] + count['superseded'] + count['unverified'] == count['n'],
            'recheck partition')
    return {f'{label}_{origin}': (5*count[f'{label}_{origin}_timely_correct'] >= 4*count['n']
                                  and 20*count['excluded'] <= count['n'])
            for label, origin in product(('preview','full'), ('start','prepare'))}


def summarize(values):
    seq = sorted(values)
    # Twice the exact median avoids rounding when two central values differ.
    return dict(n=len(seq), min_ns=seq[0], max_ns=seq[-1],
                twice_median_ns=seq[(len(seq)-1)//2]+seq[len(seq)//2])


def audit():
    obs = load('observations283b.zb64')
    require(obs['pins'] == series.pins(), 'implementation hashes')
    rows = obs['observations']
    require(len(rows) == 256 and all(len(p) == 2 for p in rows), 'sample size')
    setup = series.f.model()
    faults = Counter()
    for pair in rows:
        replay(pair, setup, faults)
    # Outcomes are loaded only after every saved estimate has been replayed.
    outcomes = load('applications283b.zb64')
    require(outcomes['observations'] == INPUTS['observations283b.zb64'], 'pairing')
    rng = Random(2832)
    schedule = []
    for block in range(32):
        order = list(product((4096, 65536), range(1, 5)))
        rng.shuffle(order)
        schedule.extend((block, n, mode) for n, mode in order)
    groups = defaultdict(lambda: defaultdict(Counter))
    delays = defaultdict(lambda: defaultdict(list))
    last_commit = 0
    for pair, (block, n, mode, applied), index in zip(rows, outcomes['ledger'], schedule, strict=True):
        require((block, n, mode) == index and last_commit < pair[0]['opening'][0], 'block schedule')
        last_commit = applied[3]
        target = verify_use(pair, applied, n, mode)
        measures = []
        keys = ('total', str(n), f'{n}_mode{mode}')
        for k,row in enumerate(pair):
            actual = target[row['read'][0]]
            measure = metrics(row, actual)
            measures.append(measure)
            times = dict(collection=row['start'] - row['prepare'],
                         preview_start=row['got'] - row['start'],
                         full_start=row['delivered'] - row['start'],
                         preview_prepare=row['got'] - row['prepare'],
                         full_prepare=row['delivered'] - row['prepare'],
                         query=row['end'] - row['begin'],
                         recheck=row['refresh'][4] - row['refresh'][2],
                         resume=applied[2][k][0] - applied[1])
            for name in keys:
                groups[name]['revise' if actual == REVISE else 'fill'].update(measure)
                groups[name]['readings'].update(measure)
                for key, value in times.items():
                    delays[name][key].append(value)
        # Each pair succeeds only if both members independently meet the test.
        both = {key: all(m[key] for m in measures) for key in measures[0]}
        both['distinct_outputs'] = pair[0]['preview'] != pair[1]['preview']
        both['any_exclusion'] = any(m['excluded'] for m in measures)
        both['any_uncertainty'] = any(m['uncertain'] for m in measures)
        for name in keys:
            groups[name]['both_members'].update(both)
    report = {}
    for key, group in groups.items():
        required = 256 if key == 'total' else 32 if '_mode' in key else 128
        require(group['both_members']['n'] == group['revise']['n'] == group['fill']['n']
                == required, 'balance')
        sides = {name:threshold(group[name]) for name in ('revise','fill')}
        report[key] = dict(counts=group, timing={k:summarize(v) for k,v in delays[key].items()},
                           passes_80_5=sides)
    return dict(inputs=INPUTS, groups=report, fault_controls=faults, replayed=512,
                matched_without_source=512,
                limits=dict(incident_phases=None, client_network_delivery=None,
                            task_pairs_sequential_reads=True, recheck_controls_use=False,
                            size_4096_and_65536_separate=True))


if __name__ == '__main__':
    result = audit()
    if sys.argv[1:] == ['--record']:
        with DEST.open('x', encoding='utf8', newline='\n') as out:
            json.dump(result, out, sort_keys=True, indent=2)
            out.write('\n')
    else:
        require(not sys.argv[1:], 'usage: score283b.py [--record]')
        require(json.loads(DEST.read_bytes()) == result, 'aggregate mismatch')
    print(json.dumps(result['groups']['total']['counts']['readings'], sort_keys=True))
