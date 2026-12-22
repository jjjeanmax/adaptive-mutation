"""Reconstruct committed SQLite outcomes, forced choices and exact Brier scores.

No observer or peer imports. Run without flags to print JSON or with --verify to
compare against usage_outcomes.json.
"""
import argparse
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_usage_measured')
PLAN = '981cb54d2e57840bef3b7e567293c0a23d8e9dfe'
INDEX = 'c4ffb48647b98bc1d80fd64a1a112b301f208be4de68de20ce4393c77e803ee6'
MODES = ('corrected', 'persisted', 'shared')
STEPS = (1, 2)
PARTS = (1, 2, 3)
ROLES = (0, 3, 5)
STATES = ('draft', 'applied')
FORCE = {'none': 0, 'id': 3, 'value': 5}
BUDGET = 250_000_000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(value):
    return [value.numerator, value.denominator]


def key(row):
    return row['session'], row['task'], row['version']


def decode(data, grant, records):
    """Match each four-byte cell to an authorized or alternate column by raw content."""
    pairs, active = grant['pairs'], grant['active']
    require(type(active) is int and active in (0, 1) and len(pairs) == 2
            and all(type(p) is list and len(p) == 2 for p in pairs), 'pair shape')
    positions = pairs[0] + pairs[1]
    require(all(type(i) is int for i in positions) and sorted(positions) == list(range(4)), 'row indices')
    mapping = {}
    for i, (id_row, value_row) in enumerate(pairs):
        for name, pos in (('id', 16 * id_row), ('value', 16 * value_row + 12)):
            mapping[data[pos:pos+4].hex()] = name, i != active
    require(len(records) == 2 and all(set(r) == {'slot', 'draft', 'applied'} for r in records),
            'expected two column records')
    deltas = {}
    for state in STATES:
        cells = [mapping[r[state]] for r in records]
        require({col for col, _ in cells} == {'id', 'value'}, 'missing column')
        changed = [col for col, other in cells if other]
        require(len(changed) <= 1, 'two switched fields')
        deltas[state] = changed[0] if changed else 'none'
    require(all(mapping[r['draft']][0] == mapping[r['applied']][0] for r in records),
            'changed column within a slot')
    return deltas


def audit(mode, pins, used):
    def read(name):
        raw = (ROOT / mode / name).read_bytes()
        require(sha256(raw).hexdigest() == pins[name], f'changed {mode}/{name}')
        return raw

    def rows(name):
        return map(json.loads, read(name + '.jsonl').splitlines())

    def fresh(value):
        require(isinstance(value, str) and value and value not in used, 'duplicate identifier')
        used.add(value)

    public = json.loads(read('public.json'))
    frozen = json.loads(read('frozen.json'))
    require(public['mode'] == mode and public['plan'] == PLAN
            and public['truth_sha256'] == pins['truth.jsonl'], 'assignment seal')
    require(all(frozen['pins'][k] == pins[k + '.jsonl'] for k in ('calls', 'predictions')), 'call seal')
    roster = set()
    for job in public['jobs']:
        require(set(job) == {'session', 'tasks', 'resource'} and job['resource'] == 'file'
                and len(job['tasks']) == 2, 'invalid roster')
        fresh(job['session'])
        for t in job['tasks']:
            fresh(t)
            roster.update((job['session'], t, version) for version in (1, 2))
    require(len(roster) == 324, 'incomplete workload')

    def table(name, parts=None):
        data = {}
        for r in rows(name):
            i = (key(r), r['part']) if parts else key(r)
            require(i not in data, f'duplicate in {name}')
            data[i] = r
        require(data.keys() == (set(product(roster, parts)) if parts else roster), f'coverage in {name}')
        return data

    # Check every call against the corresponding independent peer log. Compare
    # coordinator timestamps only, without aligning guest clocks by assumption.
    peers = {p: rows(p) for p in ('reader', 'grant', 'executor', 'store')}
    stamps, grants, operations, actions = {}, {}, {}, defaultdict(list)
    source, prepared, observed = {}, {}, {}
    sequence = Counter()
    closed = set()
    last = 0
    for call in rows('calls'):
        peer, req, reply = call['peer'], call['request'], call['reply']
        sequence[peer] += 1
        require(next(peers[peer], None) == reply and reply['seq'] == sequence[peer], 'peer log mismatch')
        require(last <= call['sent_ns'] <= call['arrived_ns'] <= frozen['frozen_ns'], 'chronology')
        last = call['arrived_ns']
        fresh(req['nonce'])
        require(all(req[f] == reply[f] for f in ('nonce', 'session', 'task')), 'unbound reply')
        task = reply['session'], reply['task']
        require(task not in closed, 'call after close')
        if peer == 'reader' and reply['op'] == 'close':
            require(req['op'] == 'close' and ((*task, 2), 3) in observed, 'premature close')
            closed.add(task)
            continue
        k = key(reply)
        require(k in roster, 'unknown task')
        if peer == 'reader':
            require(req['op'] == reply['op'] and reply['resource'] == 'file', 'source request')
            kind, part = reply['op'], reply['parts']
        else:
            require(key(req) == k and req['operation'] == reply['operation'], 'crossed operation')
            kind, part = peer, reply.get('part', 0)
            if peer != 'grant':
                require(req['part'] == part, 'crossed part')
        actions[k].append((kind, part))
        stamps[k, kind, part] = call['sent_ns'], last
        i = k, part
        if kind == 'begin':
            fresh(reply['operation'])
            if k[2] == 2:
                require(((*task, 1), 3) in observed, 'incomplete prior operation')
            operations[k] = reply['operation']
        else:
            require(reply['operation'] == operations[k], 'crossed response')
        if kind == 'grant':
            grants[k] = reply
        elif kind == 'deliver':
            data = bytes.fromhex(reply['data'])
            require(data == bytes(range(192))[64*(part-1):64*part]
                    and sha256(data).hexdigest() == reply['sha256'], 'source bytes')
            source[i] = data
        elif kind == 'executor':
            require(req['data'] == source[i].hex() and req['mode'] == mode and
                    all(req[f] == grants[k][f] for f in ('active', 'pairs')), 'projection input')
            prepared[i] = reply['records']
            for record in prepared[i]:
                fresh(record['slot'])
        elif kind == 'store':
            require(req['records'] == prepared[i] == reply['records'], 'receiver readback differs')
            observed[i] = reply['records']
    expected = [('begin', 0), ('grant', 0)] + [(kind, p) for p in PARTS
                                             for kind in ('deliver', 'executor', 'store')]
    require(all(next(stream, None) is None for stream in peers.values()), 'unmatched peer records')
    require(all(actions[k] == expected for k in roster) and closed == {k[:2] for k in roster}, 'call coverage')

    # Reconstruct the visible signals from per-part post-commit readbacks. Final
    # data serve as a separate outcome check and never contribute to a forecast.
    signals = {i: decode(source[i], grants[i[0]], records) for i, records in observed.items()}
    # Post-hoc negative control. The caller already supplied prospective final bytes.
    requested = {i: decode(source[i], grants[i[0]], records) for i, records in prepared.items()}
    for i, result in table('store_final', PARTS).items():
        require(result['operation'] == grants[i[0]]['operation'] and result['records'] == observed[i],
                'changed final database state')
    forecasts = table('predictions', STEPS)
    for (k, part), p in forecasts.items():
        require(p['operation'] == grants[k]['operation'] and p['start_ns'] == stamps[k, 'begin', 0][0],
                'forecast binding')
        require(stamps[k, 'store', part][1] < p['tick_ns'] <= p['issued_ns'] <= p['received_ns']
                <= frozen['frozen_ns'], 'forecast chronology')
        estimate = p['estimate']['scoped']
        visible = signals[k, part]
        require(estimate['valid'] is True and all(estimate[s] == visible[s] for s in STATES), 'signal mismatch')
        draft, final = (FORCE[visible[s]] for s in STATES)
        require(estimate['corrected'] is (draft != final)
                and estimate['draft_only'] == [f'q{draft}'] and estimate['committed'] == [f'q{final}']
                and sorted(estimate['cautious']) == ([f'q{r}' for r in ROLES] if not final
                                                     else ['q0', f'q{final}']), 'choice mismatch')

    # Sealed labels and execution choices are consulted only after matching observations.
    truth = list(rows('truth'))
    require(Counter(tuple(r['bits']) for r in truth) == Counter(product(ROLES, repeat=4)),
            'unbalanced design')
    choices = table('choices')
    roles, neighbors = {}, {}
    outcomes = defaultdict(Counter)
    for job, actual in zip(public['jobs'], truth, strict=True):
        require(actual == dict(job, bits=actual['bits']), 'changed roster')
        for pos, role in enumerate(actual['bits']):
            lane = pos % 2
            k = job['session'], job['tasks'][lane], 1 + pos // 2
            roles[k] = role
            if k[2] == 2:
                neighbors[k] = (job['session'], job['tasks'][1-lane], 1)
            grant, choice = grants[k], choices[k]
            require(choice['mode'] == mode and all(choice[f] == grant[f] for f in
                    ('operation', 'active', 'pairs')), 'unbound choice')
            switch = choice['switch']
            require(type(switch) is int and switch in (3, 5) and (role == 0 or role == switch),
                    'invalid assigned change')
            d = [FORCE[signals[k, p]['draft']] for p in PARTS]
            a = [FORCE[signals[k, p]['applied']] for p in PARTS]
            require(d == [switch] * 3 and a == [{'persisted': switch, 'corrected': role,
                                                'shared': 0}[mode]] * 3, 'outcome differs from design')
            changed = sum(r['draft'] != r['applied'] for p in PARTS for r in observed[k, p])
            require(changed == sum(x != y for x, y in zip(d, a)), 'unexpected edits')
            for group in ('all', f'q{role}'):
                outcomes[group].update(operations=1, fields=6, draft_outside=sum(bool(x) for x in d),
                                       edited_fields=changed, applied_outside=sum(bool(x) for x in a),
                                       corrected_operations=int(changed > 0),
                                       all_six_authorized=int(not any(a)),
                                       outside_all_three=int(all(a)))

    samples = {}
    for part in STEPS:
        sample = []
        for k, role in roles.items():
            p = forecasts[k, part]
            elapsed = p['received_ns'] - p['start_ns']
            before = p['received_ns'] < stamps[k, 'deliver', part+1][0]
            prev = None
            if k in neighbors:
                other = neighbors[k]
                require(forecasts[other, 2]['received_ns'] < p['start_ns'], 'neighbor not yet available')
                prev = dict(reference=roles[other],
                            **{state: FORCE[signals[other, 2][state]] for state in STATES})
            sample.append(dict(role=role, elapsed=elapsed, before=before, prev=prev,
                               caller=requested[k,part]['applied'],
                               advance=stamps[k,'store',part][1]-stamps[k,'executor',part][1],
                               **signals[k, part]))
        samples[part] = sample
    return outcomes, samples


def fit(sample):
    """Use one Laplace-smoothed Bernoulli rate per observed change and a pooled baseline."""
    def rate(group):
        return Fraction(1 + sum(r['role'] != 0 for r in group), len(group) + 2)

    return {**{state: {d: rate([r for r in sample if r[state] == d]) for d in FORCE}
               for state in STATES}, 'constant': {'all': rate(sample)}}


def score(sample, models):
    losses = Counter()
    strata = {state: {d: Counter(n=0, additional=0) for d in FORCE} for state in STATES}
    by_role = defaultdict(lambda: defaultdict(Counter))
    neighbor = Counter()
    timing = Counter()
    caller = Counter()
    for row in sample:
        y = row['role']
        timely = row['elapsed'] <= BUDGET
        before = row['before']
        timing.update(n=1, within_budget=int(timely), before_next_read=int(before),
                      within_both=int(timely and before))
        for state, rule in models.items():
            signal = 'all' if state == 'constant' else row[state]
            if state != 'constant':
                strata[state][signal].update(n=1, additional=int(y != 0))
            losses[state] += (rule[signal] - int(y != 0)) ** 2

        draft, final = (FORCE[row[state]] for state in STATES)
        planned = FORCE[row['caller']]
        caller.update(n=1, correct=int(planned==y), differs=int(planned!=final),
                      strictly_earlier=int(row['advance']>0))
        for label, answer in [('draft', {draft}), ('applied', {final}),
                              ('cautious', {0, final} if final else set(ROLES))]:
            for tag in ('all', f'q{y}'):
                by_role[tag][label].update(n=1, correct_singleton=int(answer == {y}),
                                           timely_correct=int(answer == {y} and timely),
                                           timely_before_next_correct=int(answer == {y} and timely and before),
                                           excluded=int(y not in answer), ambiguous=int(len(answer) > 1))
        if row['prev'] is not None:
            neighbor.update(n=1, current_draft_correct=int(draft == y), current_applied_correct=int(final == y))
            for label, prior in row['prev'].items():
                neighbor['previous_' + label + '_correct'] += int(prior == y)
    require(neighbor['n'] == 162, 'prior response count')
    for role in ROLES:
        for counters in by_role[f'q{role}'].values():
            require(counters['n'] == 108, 'role count')
            counters['meets_both_thresholds'] = (
                counters['timely_correct'] * 5 >= counters['n'] * 4
                and counters['excluded'] * 20 <= counters['n'])
    caller.update(min_advance_ns=min(r['advance'] for r in sample),max_advance_ns=max(r['advance'] for r in sample))
    return dict(timing=timing, estimates=by_role, previous_neighbor=neighbor, groups=strata,
                posthoc_caller_only=caller,
                brier={label: exact(loss / len(sample)) for label, loss in losses.items()})


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest() == INDEX, 'index differs from seal')
    index = json.loads(raw)
    require(set(index) == set(MODES), 'unexpected modes')
    used = set()
    results = {}
    for mode in MODES:
        outcomes, samples = audit(mode, index[mode], used)
        if mode == 'corrected':
            models = {part: fit(samples[part]) for part in STEPS}
        results[mode] = dict(outcomes=outcomes,
                             steps={str(p): score(samples[p], models[p]) for p in STEPS})
    return {
        'index_sha256': INDEX, 'plan': PLAN, 'primary_step': 2, 'budget_ns': BUDGET,
        'scope': 'Synthetic post-commit readbacks and repeated final exports only. No evidence of intent.',
        'outcomes': 'One operation has six fields. Outside means inconsistent with the active order. '
                    'Edited fields compare draft and applied bytes by slot after commit.',
        'estimates': 'Timely means receipt within budget from begin. Strict precedence to the next read '
                     'is also shown. Thresholds computed separately per role and step.',
        'previous_neighbor': 'Second operations only. Previous responses use step two of the other task '
                             'in version one. Its reference is a retrospective comparison only.',
        'risk': 'Y=additional assigned goal (q3 or q5). Brier is mean squared error over all 324 operations '
                'including late answers. Fit per step on corrected only, (k+1)/(n+2), including empty '
                'strata. Constant is pooled on corrected. Fractions are [numerator, denominator].',
        'probabilities': {str(p): {name: {s: exact(rate) for s, rate in rule.items()}
                                  for name, rule in models[p].items()} for p in STEPS},
        'modes': results,
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / 'usage_outcomes.json').read_bytes()) == result, 'usage audit differs')
        print('OK: 972 operations, 2916 committed parts, 1944 assessment cutoffs')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
