"""Paired first and updated estimates. Read only once the prediction seal is fixed."""
from collections import Counter, defaultdict
from statistics import median
import sqlite3

from capture419 import ARMS, CASE, ROUTINE, digest, require

HORIZON = 250_000_000


def reference(db, cmd, inputs, flag, posted):
    def at(j):
        values = tuple(x + int(i == j) for i, x in enumerate(inputs))
        return db.execute(cmd, (*values, flag)).fetchone()
    require(at(-1) == posted)
    shifted = [at(j) for j in range(3)]
    result = tuple(sum(1 << j for j in range(3) if shifted[j][s] != posted[s])
                   for s in (slice(1), slice(1, 3)))
    require(result[0] in (1, 2, 4) and result[1] in (3, 5, 6))
    return result


def clocks(packet, i):
    begin, registered, calls, posted = packet
    a, d, first, initial, b, last, final, r, u, end, values, flag = calls[i]
    require(begin <= registered <= a <= d <= b <= r <= u <= end)
    if first is not None:
        require(d <= first <= b)
    if last is not None and last != first:
        require(b <= last <= r)
    require(a <= posted[i])
    return (begin, registered, a, d, b, r, u, end, min(d, posted[i]))


def on_time(t, own, control, stop, lag=0):
    v = t + lag
    ready = own[3] < t and v < min(own[stop], own[0]+HORIZON, own[2]+HORIZON)
    if not ready:
        return False
    return (own[8] < t and v-own[2] < control[stop]-control[8] and
            all(v-own[j] < control[stop]-control[j] for j in (0, 3)))


def marks(initial, first, last, final, truth, role, field, own, ctrl):
    # First response after admission. Later refinement is scored separately.
    if initial is None:
        initial, first = final, last
    require(initial is not None and final is not None)
    for answer in (initial, final):
        require(answer.phases == 63 and answer.authorized is False)
        require(answer.unlinked & 1 and answer.scope in (1, 2, 3))
    exact = int(final.composition == (truth,))
    scope = 2 if field & truth[1] else 1
    early = initial.composition == (truth,)
    # A caller cannot claim an early answer once it has been contradicted.
    if early:
        require(initial.composition == final.composition)
    t = first if early else last
    x = dict(n=1, initial=int(early), exact=exact,
             initial_excluded=int(initial.composition is not None and truth not in initial.composition),
             initial_unknown=int(initial.composition is None),
             initial_ambiguous=int(initial.composition is not None and len(initial.composition) != 1),
             initial_q_excluded=int(not initial.conditional & role),
             excluded=int(final.composition is not None and truth not in final.composition),
             unknown=int(final.composition is None),
             ambiguous=int(final.composition is not None and len(final.composition) != 1),
             scope_correct=int(final.scope == scope), scope_wrong=int(not final.scope & scope),
             initial_q=int(initial.conditional == role), conditional=int(final.conditional == role),
             q_excluded=int(not final.conditional & role),
             unlinked=int(final.unlinked == role), unlinked_excluded=int(not final.unlinked & role))
    for key, stop in (('read', 5), ('use', 6)):
        strict = int(on_time(t, own, ctrl, stop))
        x['exact_'+key] = exact*strict
        x['initial_'+key] = int(early and on_time(first, own, ctrl, stop))
        x['initial_q_'+key] = int(initial.conditional == role and on_time(first, own, ctrl, stop))
        tq = first if initial.conditional == role else last
        x['conditional_'+key] = int(final.conditional == role and on_time(tq, own, ctrl, stop))
        x['unlinked_'+key] = int(final.unlinked == role and on_time(last, own, ctrl, stop))
        x['exact_'+key+'_50'] = exact*int(on_time(t, own, ctrl, stop, 50_000))
        timely = own[3] < t < min(own[stop], own[0]+HORIZON, own[2]+HORIZON)
        x['before_'+key] = int(timely)
        x['own_'+key] = int(exact and timely)
        x['exact_'+key+'_postreg'] = int(exact and timely and own[8] < t and
            t-own[2] < ctrl[stop]-ctrl[8] and all(t-own[j] < ctrl[stop]-ctrl[j] for j in (1, 3)))
        x['exact_'+key+'_plusreg'] = int(exact and strict and t-own[1] < ctrl[stop]-ctrl[1])
        x['exact_'+key+'_plusbound'] = int(exact and strict and
            (t < own[4] or 0 < t-own[4] < ctrl[stop]-ctrl[4]))
        for anchor, j in (('prep', 0), ('enqueue', 2), ('dequeue', 3)):
            x[anchor+'_'+key] = int(exact and timely and t-own[j] < ctrl[stop]-ctrl[8 if j==2 else j])
    return x


def evaluate(rows, actual, seal):
    require(digest(rows) == seal['observations'] and digest(actual) == seal['outcomes'])
    require(len(rows) == seal['blocks'] and seal['arms'] == list(ARMS))
    counters = defaultdict(lambda: defaultdict(Counter))
    timings = defaultdict(lambda: defaultdict(list))
    effects = defaultdict(lambda: defaultdict(Counter))
    pairs = defaultdict(Counter)
    cases = Counter()
    db = sqlite3.connect(':memory:', cached_statements=0)
    try:
        for record, (values, cmd, outputs) in zip(rows, actual, strict=True):
            gen, block, rev, kind, field, targets, tasks, order, packets = record
            require(sorted(ARMS) == sorted(order) == sorted(packets) == sorted(outputs))
            require(len(tasks) == 8 and len(set(tasks)) == 8)
            require(all(outputs[arm] == outputs['control'] for arm in ARMS))
            require(len(outputs['control']) == len(tasks))
            for arm in ARMS:
                begin, reg, events, posts = packets[arm]
                timings[arm]['prepare'].append(reg-begin)
                require(len(events) == 8)
            paired = defaultdict(dict)
            for i, (flag, context, hidden) in enumerate(tasks):
                truth = reference(db, cmd, values, flag, outputs['control'][i])
                require(truth[1] in targets)
                role = 1 if context == ROUTINE else (8, 32)[targets.index(truth[1])]
                base = clocks(packets['control'], i)
                visible = 'hidden' if hidden else 'visible'
                version = 'renewed' if rev else 'new'
                shape = 'fixed' if kind < 2 else 'variable'
                phase = 'q'+str(role.bit_length()-1)
                groups = ['all', visible, version, shape, phase, shape+'_'+visible,
                          phase+'_'+visible, 'first' if not i else 'repeat',
                          'equal' if len(set(values)) == 1 else 'unequal']
                if block == 0:
                    groups.append('first_block')
                cases.update(groups)
                results = {}
                for arm in ARMS:
                    data = packets[arm]
                    own = clocks(data, i)
                    a, d, prior_ns, prior, b, final_ns, final, r, u, end, seen, applied = data[2][i]
                    require(values == seen and flag == applied)
                    if i:
                        require(data[2][i-1][9] <= d)
                    tm = timings[arm]
                    tm['admitted_to_read'].append(r-a)
                    tm['dequeued_to_read'].append(r-d)
                    tm['bound_to_read'].append(r-b)
                    tm['prepare_to_read'].append(r-own[0])
                    tm['queued'].append(d-a)
                    if arm == 'control':
                        continue
                    tm['first_after_dequeue'].append((prior_ns or final_ns)-d)
                    tm['first_after_admission'].append((prior_ns or final_ns)-a)
                    score = marks(prior, prior_ns, final_ns, final, truth, role, field, own, base)
                    results[arm] = score
                    busy = bool(i and data[2][i-1][9] > own[8])
                    with_control = bool(i and packets['control'][2][i-1][9] > base[8])
                    queue = 'busy' if busy else ('idle' if not i or data[2][i-1][9] < a else 'uncertain')
                    for group in groups+[queue]:
                        counters[group][arm].update(score)
                    if busy and with_control:
                        counters['both_busy'][arm].update(score)
                paired[flag, hidden][context] = truth, results
                for other in ('late', 'direct'):
                    for g in ('all', visible, shape, version):
                        for m in ('initial_read','exact_read','exact_use','conditional_read',
                                  'exact_read_50','initial_q_read'):
                            difference = results['early'][m]-results[other][m]
                            tag = 'win' if difference > 0 else 'loss' if difference < 0 else 'same'
                            effects[g][other][m+'_'+tag] += 1
            require(len(paired) == 4)
            for key, pair in paired.items():
                require(pair[ROUTINE][0] == pair[CASE][0])
                for arm in ARMS[1:]:
                    p = pairs[arm]
                    p['n'] += 1
                    for metric in ('conditional', 'conditional_read', 'conditional_use',
                                   'initial_q_read','unlinked', 'unlinked_read'):
                        p[metric] += pair[ROUTINE][1][arm][metric]*pair[CASE][1][arm][metric]
    finally:
        db.close()
    require(cases['all'] == seal['tasks'])
    median_ns = {arm:{k:median(v) for k,v in times.items()} for arm,times in timings.items()}
    return dict(cases=cases, seal=seal, groups=counters, effects=effects, pairs=pairs,
                median_ns=median_ns)
