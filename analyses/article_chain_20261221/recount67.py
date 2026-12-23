"""Independent, offline recount of study 67. No estimator, driver or network imports.

The primary cut is the latest version, keeping the previous receipt when an
update is absent. Score the first timely singleton separately. Match execution
pairs by attempt group, and follow/free by the remaining seven *design* axes.
These comparisons concern different units. Only the former uses the very same
page and actual destination. All references come from synthetic registrations
and committed changes. No field incident, operator intent or policy outcome
can be inferred here.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent / 'response67'
ALL = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
ROLES = ('budget', 'owner', 'order', 'receiver')


def check(ok, why='inconsistent observations'):
    if not ok:
        raise ValueError(why)


def wire(x):
    return (json.dumps(x, separators=(',', ':'), sort_keys=True, allow_nan=False) + '\n').encode()


def rows(mode, pins, name):
    """Check all records including final newline. Hash uncompressed bytes."""
    digest = sha256()
    with gzip.open(HERE / mode / (name + '.gz')) as f:
        for raw in f:
            digest.update(raw)
            yield json.loads(raw)
    check(digest.hexdigest() == pins[name], name + ' digest')


def check_clocks(stamps, last, role):
    """Compare local arrival times and each source's timestamps on separate clocks."""
    start, stop, remote_start, remote_stop = stamps
    check(all(type(t) is int for t in stamps))
    check(last['local'] <= start <= stop and last[role] <= remote_start <= remote_stop, role)
    last['local'], last[role] = stop, remote_stop


GRID = tuple(product(range(1, 6), ('sql', 'python'), (False, True), (1, 32),
                     ('follow', 'free'), ('clean', 'papers', 'need', 'both'),
                     ('none', 'changes', 'need'), range(3)))
EARLY = ('papers', 'need', 'agree')
SOURCES = ('properties', 'changes')
LATE = tuple(f'{base}_{src}' for base in EARLY for src in (*SOURCES, 'joint'))
TRIGGER = {'0100': {'q1'}, '0001': {'q2'}, '1100': {'q3'},
           '0000': {'q2', 'q3', 'q4'}, '0011': {'q5'}}


def packet(row, lower, upper):
    check(lower <= row['issued'] <= row['received'] <= upper, 'delivery times')
    check(row['ack'] == sha256(wire(row['answers'])).hexdigest(), 'delivery receipt')


def support(src, bits):
    check(len(bits) == 4 and all(type(b) is bool for b in bits))
    if src == 'changes':
        return TRIGGER[''.join('1' if b else '0' for b in bits)]
    check(src == 'properties')
    x, y, z, w = bits
    return {q for q, b in zip(ALL[1:], (x, y, y, z, w)) if b}


def verify(answer, expected):
    check(set(answer) == {'lab', 'public'} and expected)
    for result in answer.values():
        check(set(result) == {'phases', 'reason', 'automatic_defender_action_authorized'})
        check(result['automatic_defender_action_authorized'] is False)
    check(answer['public']['phases'] == list(ALL) and answer['public']['reason'] == 'outside_exercise')
    unresolved = 'q0' in expected and len(expected) > 1
    check(answer['lab']['reason'] == ('unresolved' if unresolved else 'compatible'))
    check(answer['lab']['phases'] == sorted(expected), 'unexplained output')
    return frozenset(answer['lab']['phases'])


def versions(snap, early, lane, changes, end):
    """Use one attempt's prefix only. The handler, private records and peer are unavailable."""
    key, ids, cut = snap['attempt'], snap['accounts'], snap['cut']
    check(set(snap) == {'attempt', 'accounts', 'cut', 'destination', 'budget', 'route', 'need', 'received'})
    check(len(key) == 7 and len(set(key + ids)) == 10)
    check(len(ids) == 3 and len(set(ids)) == 3 and 0 <= snap['received'] < cut)
    target, need = snap['destination'], snap['need']
    check(target in ids and (need is None or need in ids))
    check(len(snap['route']) == len(snap['budget']) == 2)
    a, b = set(snap['route']), set(snap['budget'])
    check(all(len(s) == 2 and s < set(ids) for s in (a, b)))
    paper, = a & b
    claims = {'papers': paper, 'need': need, 'agree': need if need == paper else None}
    answers = early['answers'][lane]
    check(set(answers) == set(EARLY))
    traces = {}
    for method, claim in claims.items():
        initial = set(ALL) if claim is None else ({'q0'} if claim == target else set(ALL[1:]))
        traces[method] = [('early', early['received'], verify(answers[method], initial))]
    for method in LATE:
        traces[method] = traces[method.split('_')[0]].copy()
    inputs = {}
    last = cut
    for update in changes:
        message, receipt = update['message'], update['receipt']
        check(set(message) == {'attempt', 'source', 'values', 'at'} and message['attempt'] == key)
        check(cut < message['at'] < receipt and last <= receipt)
        packet(update, receipt, end)
        last = update['received']
        src = message['source']
        check(src in SOURCES and src not in inputs)
        inputs[src] = tuple(message['values'])
        check(set(update['answers']) == {f'{base}_{s}' for s in (src, 'joint') for base in EARLY})
        for method, answer in update['answers'].items():
            base, feature = method.split('_')
            expected = set(traces[base][0][2])
            for name, bits in inputs.items():
                if feature in (name, 'joint'):
                    expected &= {'q0'} | support(name, bits)
            traces[method].append((src, last, verify(answer, expected)))
    # Discard names, timing, delivery order and all planned values.
    signature = tuple(sorted((x == target, x in a, x in b, x == need) for x in ids))
    return traces, paper, (signature, tuple(sorted(inputs.items())))


def evaluate(trace, rec, truth):
    opened, start, stop, finish = (rec[k] for k in ('opened', 'start', 'committing', 'finish'))

    def valid(src, t):
        return t < opened + 250_000_000 and (t < start if src == 'early' else start < t < finish)

    check(all(a[2] >= b[2] for a, b in zip(trace, trace[1:])))
    src, t, last = trace[-1]
    on_time = valid(src, t)
    timely = last == {truth} and on_time
    first = next((v for v in trace if len(v[2]) == 1 and valid(*v[:2])), None)
    first_hit = first is not None and first[2] == {truth}
    known_status = 'q0' not in last or last == {'q0'}
    correct_status = known_status and (('q0' in last) == (truth == 'q0'))
    return dict(n=1, timely=timely, excluded=truth not in last,
                late=last == {truth} and not on_time, ambiguous=len(last) > 1 and truth in last,
                wrong_single=len(last) == 1 and truth not in last, before_commit=timely and t < stop,
                status_hit=on_time and correct_status, status_error=on_time and known_status and not correct_status,
                first_hit=first_hit, first_wrong=first is not None and not first_hit,
                first_erased=first_hit and not timely, early_hit=timely and src == 'early',
                repeated=timely and src != 'early' and trace[0][2] == last,
                first_before_commit=first_hit and first[1] < stop,
                update_excluded=truth in trace[0][2] and truth not in last)


def compare(old, new):
    x, y = old['timely'], new['timely']
    ex, ey = old['excluded'], new['excluded']
    return dict(n=1, won=y and not x, lost=x and not y,
                restored=ex and not ey, lost_truth=ey and not ex,
                restored_hit=ex and y, restored_ambiguous=ex and new['ambiguous'],
                first_won=new['first_hit'] and not old['first_hit'],
                first_lost=old['first_hit'] and not new['first_hit'])


def archive(mode):
    pins = json.loads((HERE / 'hashes.json').read_bytes())[mode]
    head, = rows(mode, pins, 'plan.json')
    finish, = rows(mode, pins, 'finish.json')
    check(finish['observed'] == pins['observed.jsonl'] and head['mode'] == mode)
    count = 8 if mode == 'smoke' else len(GRID)
    check(len(head['lanes']) == len(head['plan']) == len(head['rolls']) == count)
    check(Counter(map(wire, head['plan'])) <= Counter(map(wire, GRID)))
    streams = {key: rows(mode, pins, key + '.jsonl') for key in (*ROLES, 'observed')}
    last = Counter()
    seen = set()
    for n, plan in enumerate(head['plan']):
        event = next(streams['observed'])
        times = event['times']
        check(event['index'] == n and head['lanes'][n] in (0, 1))
        for role in ROLES:
            check_clocks(times[role if role != 'receiver' else 'pair'], last, role)
        check(times['pair'][2] <= event['opened'] <= event['cut'])
        check(len(head['rolls'][n]) == 2)
        early = event['outputs']
        packet(early, event['cut'], times['pair'][3])
        check(len(early['answers']) == len(event['input']) == len(event['updates']) == 2)
        left, right = event['input']
        check(left['accounts'] == right['accounts'] and left['destination'] == right['destination'])
        check(left['attempt'][:3] == right['attempt'][:3])
        pair = {}
        for lane, snap in enumerate((left, right)):
            key, changes = snap['attempt'], event['updates'][lane]
            check(snap['cut'] == event['cut'] and key[3] not in seen)
            seen.add(key[3])
            traces, paper, signature = versions(snap, early, lane, changes, times['pair'][3])
            # Only now join private records via their own attempt id.
            books = {role: next(streams[role]) for role in ROLES}
            check(all(log['attempt'] == key for log in books.values()))
            for role in ROLES[:-1]:
                check(times[role][2] <= books[role]['registered'] <= times[role][3])
            rec = books['receiver']
            check(times['pair'][2] <= rec['ready'] and rec['changes']['at'] <= times['pair'][3])
            check(event['opened'] == rec['opened'] < rec['start'] < rec['committing']
                  <= rec['finish'] <= times['pair'][3])
            check(all(rec['start'] <= row['message']['at'] < row['receipt'] for row in changes))
            side = 'selected' if lane == head['lanes'][n] else 'control'
            pair[side] = inspect(plan, side, snap, books, paper, signature, changes, traces, head['rolls'][n][lane])
        yield n, pair, times
    for role in ROLES:
        check_clocks(finish['reads'][role], last, role)
    sentinel = object()
    for name, stream in streams.items():
        check(next(stream, sentinel) is sentinel, 'extra records in ' + name)


def endpoint(rec, owner, accounts):
    """Derive the label from the change at the recipient and the private nomination."""
    counts = list(map(len, rec['rows']))
    size = sum(counts)
    check(size in (1, 32) and sorted(counts) == [0, 0, 0, 0, size])
    k, body = rec['page']
    check(len(k) == 1 and k in 'abcdef' and body == 'from_a_to_b')
    for records, value in zip(rec['rows'], (len(k), 1, 1, 'from_a_to_b', body)):
        check(wire(records) == wire([[k, value]] * len(records)))
    units = rec['units']
    check(sorted(units) == [0, 0, 1] and all(type(x) is int for x in units))
    destination = accounts[units.index(1)]
    assigned, = owner['chain']
    check(assigned in accounts)
    current = counts.index(size) + 1
    truth = 'q0' if assigned == destination else ALL[current]
    return truth, assigned, destination, current, size


def inspect(plan, side, snap, books, paper, signature, changes, traces, rolls):
    op, impl, constant, size, mode, damage, missing, offset = plan
    if side == 'control':
        mode, damage, missing = 'free', 'clean', 'none'
    rec, accounts = books['receiver'], snap['accounts']
    demand = books['budget']
    check(demand['accounts'] == accounts and wire(sorted(demand['open'])) == wire([0, 0, 1]))
    need = accounts[demand['open'].index(1)]
    check(all(books['order'][k] == snap[k] for k in ('budget', 'route')))
    truth, assigned, actual, handler, length = endpoint(rec, books['owner'], accounts)
    check(actual == snap['destination'] and (op, size) == (handler, length))
    if side == 'selected':
        check((accounts.index(actual) - accounts.index(assigned)) % 3 == offset)
    check(mode != 'follow' or need == assigned)
    step, sign, moved = rolls
    check(all(x in (-1, 1) for x in rolls))
    expected_index = (accounts.index(assigned) + (step if damage in ('papers', 'both') else 0)) % 3
    check(paper == accounts[expected_index])
    for key, offset in (('budget', sign), ('route', -sign)):
        check(snap[key] == sorted((paper, accounts[(expected_index + offset) % 3])))
    expected_need = accounts[(accounts.index(need) + (moved if damage in ('need', 'both') else 0)) % 3]
    check(snap['need'] == (None if missing == 'need' else expected_need))
    features = dict(signature[1])
    check(set(features) == ({'properties'} if missing == 'changes' else set(SOURCES)))
    reference = ('0100', '0000' if constant else '0001', '0000' if constant else '1100',
                 '0000', '0011')[handler - 1]
    expected = {'changes': tuple(c == '1' for c in reference),
                'properties': (handler < 4, handler < 4, handler >= 4, handler >= 4)}
    check(all(values == expected[k] for k, values in features.items()))
    check(rec['catalog'] == rec['page'][0] == rec['attempt'][4])
    check(rec['ready'] <= snap['received'] <= rec['opened'] <= rec['start'] - 6_000_000)
    check(rec['start'] <= rec['read'] <= rec['properties']['at'] < rec['committing'])
    check(rec['read'] <= rec['probe_start'] <= rec['changes']['at'])
    for src in SOURCES:
        record = rec[src]
        check(record['attempt'] == rec['attempt'] and record['source'] == src)
        check(wire(record['values']) == wire(expected[src]))
    for version in changes:
        message = version['message']
        check(wire(message) == wire(rec[message['source']]))
    check(not changes or changes[0]['received'] >= traces['papers'][0][1])
    # Conditional ceiling for the registered set rule given exact assignment,
    # retaining the observed channels and ignoring delays.
    work = set(ALL[1:])
    for name, bits in features.items():
        work &= support(name, bits)
    check(ALL[handler] in work)
    singleton = truth == 'q0' or len(work) == 1
    scores = {m: evaluate(trace, rec, truth) for m, trace in traces.items()}
    for base in EARLY:
        target = base + '_joint'
        verdict = scores[target]
        # Partition the shortfall for this particular intersection rule in
        # fixed order. Exclusions can also occur in structurally ambiguous rows.
        verdict.update(work_limit=not singleton, assignment_error=singleton and verdict['excluded'],
                       assignment_unresolved=singleton and verdict['ambiguous'])
        check(sum(verdict[name] for name in ('work_limit', 'assignment_error', 'assignment_unresolved',
                                             'late', 'timely')) == 1)
        for method in ('properties', 'changes'):
            name = base + '_' + method
            scores[name + '_to_joint'] = compare(scores[name], scores[target])
    for name in ('papers_joint', 'need_joint'):
        scores[name + '_to_agree'] = compare(scores[name], scores['agree_joint'])
    agree = snap['need'] == paper
    status = ('correct_agree' if paper == assigned else 'wrong_agree') if agree else 'unresolved'
    groups = ['total', truth, mode, mode + '_' + truth, 'fault_' + damage, 'loss_' + missing, status,
              impl, 'size_' + str(size), 'constant' if constant else 'variable',
              mode + '_' + damage, mode + '_' + damage + '_' + missing]
    groups.append(mode + '_' + status)
    if damage == 'clean' and missing == 'none':
        groups.extend(('normal', 'normal_' + truth, mode + '_normal', mode + '_normal_' + truth))
    if side == 'selected':
        for label, value in (('policy', mode), ('lang', impl), ('constant', constant), ('size', size),
                             ('fault', damage), ('loss', missing), ('demand_matches', need == assigned)):
            name = f'{label}={value}'
            groups.extend((name, name + '_' + truth))
            if damage == 'clean' and missing == 'none':
                groups.extend(('normal_' + name, 'normal_' + name + '_' + truth))
    if damage == 'both':
        groups.extend(('both_' + status, mode + '_both_' + status))
    probe = next((p for p in changes if p['message']['source'] == 'changes'), None)
    deadline = min(rec['opened'] + 250_000_000, rec['finish'])
    if not probe:
        stage = 'omitted'
    elif probe['message']['at'] >= deadline:
        stage = 'late_at_sensor'
    elif probe['receipt'] >= deadline:
        stage = 'late_at_queue'
    elif probe['issued'] >= deadline:
        stage = 'late_at_computation'
    elif probe['received'] >= deadline:
        stage = 'late_at_consumer'
    else:
        stage = 'delivered_on_time'
    delays = dict(n=1, ready_after_finish=rec['changes']['at'] >= rec['finish'],
                  received_late=probe is not None and probe['receipt'] >= rec['finish'],
                  response_late=probe is not None and probe['received'] >= rec['finish'],
                  changes_first=changes[0]['message']['source'] == 'changes')
    delays[stage] = 1
    response_ns = {name: trace[-1][1] - rec['opened'] for name, trace in traces.items()}
    return dict(delays=delays, scores=scores, groups=groups, signature=signature, truth=truth, page=rec['page'],
                condition=tuple(plan[:4] + plan[5:]),
                singleton=singleton, documents=(snap['route'], snap['budget'], snap['need']),
                response_ns=response_ns, work=rec['finish'] - rec['start'],
                probe=rec['changes']['at'] - rec['probe_start'],
                status=status, mode=mode, handler=handler, assigned=assigned, need=need,
                final=sorted(traces['agree_joint'][-1][2]))


def paired(pair, stats, examples, index):
    main, peer = pair['selected'], pair['control']
    check(main['page'] == peer['page'] and main['handler'] == peer['handler'])
    if (main['truth'] == 'q0') == (peer['truth'] == 'q0'):
        return
    groups = ['total', ALL[main['handler']], main['mode'], main['status']]
    if 'normal' in main['groups']:
        groups.append('normal')
    if main['signature'][1] == peer['signature'][1]:
        groups.append('same_messages')
        if main['signature'] == peer['signature']:
            groups.append('same_normalized')
        if main['documents'] == peer['documents']:
            groups.append('same_documents_and_messages')
            check(main['final'] == peer['final'])
            examples.append(dict(index=index, selected=main['truth'], control=peer['truth'],
                                 answer=main['final'], status=main['status'],
                                 observed=dict(main['signature'][1]),
                                 selected_status_error=main['scores']['agree_joint']['status_error']))
    for arm in EARLY + LATE:
        a, b = main['scores'][arm], peer['scores'][arm]
        outcome = dict(n=1, both_timely=a['timely'] and b['timely'],
                       both_status=a['status_hit'] and b['status_hit'],
                       both_first=a['first_hit'] and b['first_hit'],
                       any_excluded=a['excluded'] or b['excluded'],
                       any_ambiguous=a['ambiguous'] or b['ambiguous'])
        for group in groups:
            stats[group][arm].update({k: int(v) for k, v in outcome.items()})


def quantiles(values):
    """Nearest ranks, with p50 the lower median at an even count."""
    data = sorted(values)
    return [data[(len(data) - 1) // 2], data[len(data) - len(data) // 20 - 1]]


def compare_modes(matched, stats):
    """Same planned conditions except assignment policy, with separately sampled registrations."""
    for pair in matched.values():
        follow, free = pair['follow'], pair['free']
        check(follow['truth'] == free['truth'])
        groups = ['total', follow['truth']]
        if 'normal' in follow['groups']:
            check('normal' in free['groups'])
            groups.append('normal')
        for name in LATE:
            diff = compare(follow['scores'][name], free['scores'][name])
            for group in groups:
                stats[group][name].update({k: int(v) for k, v in diff.items()})


def crosscheck(tables, archived):
    """The published numbers are consulted only after producing all estimates and labels."""
    def compare_group(side, key, saved):
        local = tables[side].get(key, {})
        check(set(saved) == set(LATE).intersection(local), (side, key))
        for name, expected in saved.items():
            actual = local[name]
            check(actual['passes'] == expected['meets'])
            for metric in ('timely', 'n', 'ambiguous', 'excluded', 'wrong_single', 'late',
                           'before_commit', 'lag_ns'):
                check(actual[metric] == expected[metric], (side, key, name, metric))

    def compare_phases(side, prefix, saved):
        compare_group(side, prefix or 'total', saved['total'])
        for q in ALL:
            key = prefix + '_' + q if prefix else q
            compare_group(side, key, saved['phases'][q])

    compare_phases('selected', '', archived['primary'])
    compare_phases('control', '', archived['controls'])
    compare_phases('selected', 'normal', archived['normal'])
    for prefix, section in (('', 'all_conditions'), ('normal_', 'normal_conditions')):
        for label, values in archived[section].items():
            for value, saved in values.items():
                compare_phases('selected', f'{prefix}{label}={value}', saved)
    for key, saved in archived['by_assignment'].items():
        compare_group('selected', key, saved)
    check(tables['time_ns'] == archived['time_ns'])
    c = tables['selected']['total']['diagnostics']
    check(c['n'] - c['ready_after_finish'] == archived['probe_before_end'])


def recount(mode='full'):
    tables = {name: defaultdict(lambda: defaultdict(Counter)) for name in ('selected', 'control')}
    matched = defaultdict(lambda: defaultdict(Counter))
    examples = []
    timing = defaultdict(list)
    lags = defaultdict(list)
    signatures = defaultdict(Counter)
    by_condition = defaultdict(dict)
    for index, pair, times in archive(mode):
        timing['reg'].append(times['order'][1] - times['budget'][0])
        timing['remote'].append(times['pair'][1] - times['budget'][0])
        for key in ('probe', 'work'):
            timing[key].append(pair['selected'][key])
        paired(pair, matched, examples, index)
        for side, row in pair.items():
            if side == 'selected':
                signatures[row['signature']][row['truth']] += 1
                by_condition[row['condition']][row['mode']] = row
            diagnostics = dict(row['delays'], exact_assignment_ceiling=row['singleton'],
                               need_honored=row['assigned'] == row['need'])
            for name, result in dict(row['scores'], diagnostics=diagnostics).items():
                positive = [k for k, v in result.items() if v]
                for group in row['groups']:
                    if '=' in group and '_to_' in name:
                        continue
                    c = tables[side][group][name]
                    if not c:
                        c.update(dict.fromkeys(result, 0))
                    c.update(positive)
                    if name in row['response_ns']:
                        lags[side, group, name].append(row['response_ns'][name])
    for side, groups in tables.items():
        for key, group in groups.items():
            for method in EARLY + LATE:
                c = group[method]
                check(c['timely'] + c['late'] + c['ambiguous'] + c['excluded'] == c['n'])
                check(c['first_hit'] == c['timely'] + c['first_erased'])
                check(c['timely'] + c['late'] <= group['diagnostics']['exact_assignment_ceiling'])
                c['passes'] = 5 * c['timely'] >= 4 * c['n'] and 20 * c['excluded'] <= c['n']
                c['lag_ns'] = quantiles(lags[side, key, method])
            for name, c in group.items():
                if '_to_' in name:
                    old, end = name.split('_to_')
                    new = old.split('_')[0] + '_joint' if end == 'joint' else 'agree_joint'
                    check(c['won'] - c['lost'] == group[new]['timely'] - group[old]['timely'])
                    check(c['restored'] - c['lost_truth'] == group[old]['excluded'] - group[new]['excluded'])
    mixed = [v for v in signatures.values() if 'q0' in v and len(v) > 1]
    tables['normalized'] = dict(n=sum(sum(v.values()) for v in signatures.values()),
                                cells=len(signatures), mixed_cells=len(mixed),
                                mixed_rows=sum(sum(v.values()) for v in mixed),
                                binary_majority_errors=sum(min(v['q0'], sum(v.values()) - v['q0']) for v in mixed),
                                majority_hits=sum(max(v.values()) for v in signatures.values()))
    tables['pairs'] = matched
    if mode == 'full':
        check(len(by_condition) * 2 == len(GRID))
        tables['follow_to_free'] = defaultdict(lambda: defaultdict(Counter))
        compare_modes(by_condition, tables['follow_to_free'])
    tables['same_documents_and_messages'] = examples
    tables['time_ns'] = {name: quantiles(values) for name, values in timing.items()}
    path = HERE / 'result.json'
    if path.exists():
        crosscheck(tables, json.loads(path.read_bytes())[mode])
    return tables


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('full', 'smoke'), default='full')
    parser.add_argument('--json', action='store_true', help='include all strata and paired contrasts')
    args = parser.parse_args()
    results = recount(args.mode)
    if args.json:
        print(json.dumps(results, sort_keys=True))
    else:
        for side in ('selected', 'control', 'pairs'):
            for method, c in results[side].get('total', {}).items():
                print(side, method, json.dumps(c, sort_keys=True))
        for key in ('normalized', 'time_ns'):
            print(key, json.dumps(results[key], sort_keys=True))
        for group in ('follow', 'free', 'follow_normal', 'free_normal'):
            if group in results['selected']:
                print(group, json.dumps(results['selected'][group]['agree_joint'], sort_keys=True))
        for group, values in results.get('follow_to_free', {}).items():
            print('follow_to_free', group, json.dumps(values['agree_joint'], sort_keys=True))
