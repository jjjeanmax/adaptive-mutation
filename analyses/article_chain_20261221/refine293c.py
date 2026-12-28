"""Passive matched refinement, the 258B routine control, and no new training."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

from contrast293 import new, prior, protocol, HERE, a, check, verify_or_write, LOCK
import control258 as ordinary
from phase_request_conditional_refinement import refine

OUT = HERE/'refine293c.json'
ARMS = ('prior', 'refined', 'retained', 'swapped', 'missing')


def choices(base, pair, idx):
    other = None if idx is None else 1-idx
    results = (base, refine(base, pair, idx, retain_routine=False),
               refine(base, pair, idx), refine(base, pair, other, retain_routine=False),
               refine(base, pair, None))
    check(results[0] == results[-1])
    check(all(0 < x <= 63 and x & base == x for x in results))
    check((results[2] & 1) == (base & 1))
    return results


def record(t, q, base, current):
    bit = 1 << q
    t.update(n=1, correct=int(current == bit), excluded=int(not current & bit),
             changed=int(base != current), wrong=int(current.bit_count() == 1 and current != bit),
             new_exclusions=int(bool(base & bit) and not current & bit),
             lost=int(base == bit and current != bit), gained=int(base != bit and current == bit))


def passes(rows):
    return int(all(5*t['correct'] >= 4*t['n'] and 20*t['excluded'] <= t['n'] for t in rows))


def archive(root):
    check(a.c.digest(new.OUT) == LOCK and a.c.digest(prior.p.DEST) == prior.LOCK)
    forecasts = json.loads(new.OUT.read_bytes())
    previous = json.loads(prior.p.DEST.read_bytes())
    check(forecasts['pins'] == new.pins() and previous['pins'] == prior.p.pins())
    protocol.order.provenance(root)
    table = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    for i, rec in enumerate(a.ARCH.m.source(root)):
        for mode in prior.MODES:
            rows = new.decode(forecasts['records'][f'r08b/{i}/{mode}'])
            older = prior.p.unpack(previous['records'].pop(f'{i}/{mode}'))
            answers = [choices(x[1], y[:2], y[10] if y[10] < 2 else None)
                       for x,y in zip(older, rows, strict=True)]
            # Only the sealed predictions are used above.
            refs = protocol.reference(rec)
            order = protocol.order.ordering(rec)
            pairs, first = protocol.groups(refs)
            for view in protocol.VIEWS:
                phase = protocol.phases(refs, order, view)
                for col, arm in enumerate(ARMS):
                    values = [z[col] for z in answers]
                    tab = table[f'{mode}/{view}'][arm]
                    six = [Counter() for q in range(6)]
                    for j, (r,q,z) in enumerate(zip(refs,phase,values,strict=True)):
                        base = answers[j][0]
                        record(six[q], q, base, z)
                        keys = ['all', f'q{q}']
                        if j in first:
                            keys.append('first')
                        if r[0] < r[1]:
                            keys.append('positive')
                        for key in keys:
                            record(tab[key], q, base, z)
                    if all(t['n'] for t in six):
                        tab['full_runs'].update(n=1, passed=passes(six))
                        tab['by_run'][i] = passes(six)
                    for q,l,h,_ in pairs:
                        check(phase[l] == 0 and phase[h] == q)
                        correct = values[l] == 1 and values[h] == 1 << q
                        could = refs[l][0] < refs[l][1] and refs[h][0] < refs[h][1]
                        for key in ('pairs', f'pair_q{q}'):
                            tab[key].update(n=1, correct=int(correct), positive=int(could),
                                            possible=int(could and correct))
    check(not previous['records'])
    control = json.loads((HERE/'contrast293.json').read_bytes())['results']
    for key, scenarios in table.items():
        check(scenarios['missing'] == scenarios['prior'])
        for stat in ('all','pairs','first','positive','pair_q3'):
            check(scenarios['prior'][stat]['correct'] == control[key][stat]['prior'])
    return table


def control_rows(model, count, n, first, case, *, include_features=False):
    # Rebuild the public observer view of control258. The only possible
    # service outcomes in this arithmetic control are known after the call.
    c = new.c
    history = {}
    aliases = ['left', 'right']
    tick = 0
    for j in range(count+n):
        opening = j < count
        for line in (first,1-first):
            tick += 4_000_000
            hidden = ((case == 'lost_open' and j == count-1) or
                      (case == 'lost_first' and j == count and line == first) or
                      (case == 'lost_second' and j == count and line != first))
            if case == 'no_second_open' and opening and line != first:
                continue
            before = aliases[line]
            verb = 'POST' if opening else 'GET'
            kind = 0 if hidden else (ordinary.jobs.OPEN if opening else ordinary.jobs.CATALOG)
            if not opening:
                idx = tuple(history).index(before) if before in history else None
                pair = tuple((list(history.values()) + [c.History()]*2)[:2])
                obs = {tuple(None if x is None else x[:new.pc.WIDTH] for x in state)
                       for state in c.options((pair,), tick, verb, 0, kind)}
                masks, _ = new.predict(model, obs, kind)
                output = (int(line != first), j-count, masks[:2], idx)
                yield (*output,kind,obs) if include_features else output
            prior_state = history.pop(before, c.History())
            after = 'id'+str(tick) if opening else before
            state = c.advance(prior_state, tick, (c.METHOD[verb], 0 if hidden else 1, kind), 0)
            history[after] = state._replace(received=tick+1)
            aliases[line] = after


def benign():
    p = ordinary.p
    check(a.c.digest(ordinary.c.DEST) == ordinary.BASE)
    check(json.loads(ordinary.c.DEST.read_bytes())['pins'] == ordinary.c.pins())
    base = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    model = new.fit.load()
    table = defaultdict(lambda: defaultdict(Counter))
    schedules = 0
    for count,n,case in product(ordinary.LENGTHS,ordinary.LENGTHS,ordinary.CASES):
        for first in (0,1):
            branches = list(control_rows(model,count,n,first,case))
            for same in (True,False):
                old = ordinary.replay(base,count,n,first,same,case)
                key = ('same/' if same else 'different/') + case
                for (second,j,initial,_,_), (s,k,pair,idx) in zip(old,branches,strict=True):
                    check((second,j) == (s,k))
                    for arm, ans in zip(ARMS,choices(initial,pair,idx),strict=True):
                        for label in (key, key+('/second' if s else '/first')):
                            record(table[label][arm], 0, initial, ans)
                schedules += 1
    check(schedules == 980)
    for label, rows in table.items():
        check(rows['missing'] == rows['prior'])
        check(rows['prior']['n'] == (4844 if label.count('/') == 1 else 2422))
    check(table['same/clean']['prior']['excluded'] == 2852)
    return table


def assess(root):
    data = archive(root)
    controls = benign()
    gates = {}
    for arm in ARMS[1:3]:
        gates[arm] = dict(
            improved=all(v[arm]['pair_q3']['correct'] > v['prior']['pair_q3']['correct']
                         for k,v in data.items() if k.endswith('/primary')),
            no_new_errors=all(v[arm]['all']['new_exclusions'] == 0 for v in data.values()),
            retained_runs=all(v[arm]['by_run'][j] >= n for v in data.values()
                              for j,n in v['prior']['by_run'].items()),
            routine=all(v[arm]['new_exclusions'] == 0 for v in controls.values()))
    return dict(raw=data, routine=controls, criteria=gates, baseline=prior.LOCK, forecast=LOCK,
                schedules=980, delivery=None, external=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(verify_or_write(OUT, assess(Path(sys.argv[1])), bool(sys.argv[2:])))
