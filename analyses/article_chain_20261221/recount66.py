"""Independent recount of the sealed study 66. Standard library only, read-only.

The primary endpoint is the last issued version, including late arrivals.
First timely hits, paired contrasts and normalized collisions are diagnostics.
Changes concern the previous handler only. All labels are exercise-specific.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent / 'relations66'
ALL = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
EARLY = ('documents', 'checked')
LATE = ('columns', 'relations', 'joint', 'guard')
CHANNELS = ('columns', 'relations')
ROLES = ('owner', 'budget', 'order', 'receiver')
GRID = tuple(product(range(1, 6), range(3), range(3), (False, True), (1, 32),
                     (False, True), ('none', *CHANNELS, 'both'),
                     ('clean', 'shared', 'permit', 'combined')))


def check(ok, why='inconsistent journal'):
    if not ok:
        raise ValueError(why)


def wire(x):
    return (json.dumps(x, separators=(',', ':'), sort_keys=True, allow_nan=False) + '\n').encode()


def verify_packet(packet, low, high):
    check(low <= packet['issued'] <= packet['received'] <= high)
    check(packet['ack'] == sha256(wire(packet['answers'])).hexdigest(), 'answer receipt')


def verify_answer(pair, expected, conflict):
    check(set(pair) == {'lab', 'public'} and expected)
    for side in pair.values():
        check(set(side) == {'phases', 'reason', 'automatic_defender_action_authorized'})
        check(side['automatic_defender_action_authorized'] is False)
    check(pair['public']['phases'] == list(ALL) and pair['public']['reason'] == 'outside_exercise')
    check(pair['lab']['phases'] == sorted(expected), 'unexplained output')
    check(pair['lab']['reason'] == ('uncertain_assignment' if conflict else 'compatible'))
    return frozenset(pair['lab']['phases'])


def compatible(channel, values):
    if channel == 'columns':
        return {('k', 'body'): set(ALL[1:]), ('k', 'body', 'k', 'k'): {'q1', 'q3'},
                ('k', 'body', 'k', 'body'): {'q2'}}[values]
    check(len(values) == 4 and all(type(b) is bool for b in values))
    # Two distinct operations can both return a Boolean.
    length, binary, transition, body = values
    return {q for q, b in zip(ALL[1:], (length, binary, binary, transition, body)) if b}


def versions(snapshot, grant, early, lane, changes, end):
    """Derive each answer from one attempt's prefix. No plan, ledger or peer answer."""
    key, ids = snapshot['attempt'], snapshot['accounts']
    cut, request = snapshot['cut'], snapshot['request']
    check(set(snapshot) == {'attempt', 'accounts', 'events', 'request', 'cut'})
    check(len(key) == 7 and len(ids) == 3 and len(set(key + ids)) == 10)
    check(set(request) == {'read', 'destination'} and request['read'] == 'page')
    target = request['destination']
    check(target in ids)
    check(set(grant) == {'attempt', 'allowed', 'received', 'version'})
    check(grant['attempt'] == key and grant['version'] == 1 and 0 <= grant['received'] < cut)
    values = {}
    for item in snapshot['events']:
        check(set(item) == {'attempt', 'source', 'value', 'received', 'version'})
        check(item['version'] == 1 and item['attempt'] == key and 0 <= item['received'] < cut)
        check(item['source'] not in values)
        values[item['source']] = item['value']
    check(set(values) == {'route', 'budget', 'previous', 'notice'} and values['notice'] is None)
    a, b, permit = map(set, (values['route'], values['budget'], grant['allowed']))
    check(all(len(s) == 2 for s in (values['route'], values['budget'], grant['allowed'])))
    check(all(len(s) == 2 and s < set(ids) for s in (a, b, permit)))
    declared, = a & b
    incompatible = declared not in permit
    core = {'q0'} if declared == target else set(ALL[1:])
    answers = early['answers'][lane]
    check(set(answers) == set(EARLY))
    traces = {}
    for method in EARLY:
        conflict = method == 'checked' and incompatible
        verdict = verify_answer(answers[method], set(ALL) if conflict else core, conflict)
        traces[method] = [('early', early['received'], verdict)]
    for method in LATE:
        traces[method] = traces['checked' if method == 'guard' else 'documents'].copy()
    inputs = {}
    last = cut
    for packet in changes:
        message, receipt = packet['message'], packet['receipt']
        check(set(message) == {'source', 'values', 'at', 'attempt'})
        check(message['attempt'] == key and cut < message['at'] < receipt and last <= receipt)
        verify_packet(packet, receipt, end)
        last = packet['received']
        src = message['source']
        check(src in CHANNELS and src not in inputs)
        inputs[src] = tuple(message['values'])
        check(set(packet['answers']) == {src, 'joint', 'guard'})
        for method, answer in packet['answers'].items():
            conflict = method == 'guard' and incompatible
            expected = set(ALL) if conflict else core.copy()
            for channel, features in inputs.items():
                if method in (channel, 'joint', 'guard'):
                    expected &= {'q0'} | compatible(channel, features)
            verdict = verify_answer(answer, expected, conflict)
            traces[method].append((src, last, verdict))
    # Normalize opaque names by membership. No timing, row id, peer or plan.
    signature = tuple(sorted((x == target, x in a, x in b, x in permit) for x in ids))
    names = (tuple(sorted(a)), tuple(sorted(b)), tuple(sorted(permit)))
    return traces, values, (signature, tuple(inputs.items())), incompatible, names


def endpoint(rec, owner, accounts):
    """Use committed counts and rows, never planned handler or requested destination."""
    k, body = rec['page']
    prior, counts = rec['prior']['after'], list(map(len, rec['rows']))
    check(k == rec['attempt'][4] and len(counts) == 5)
    check(rec['prior']['before'] == [0] * 5 and sorted(prior) == [0, 0, 0, 0, 1])
    check(rec['effect'] == dict(before=prior, after=counts))
    delta = [y - x for x, y in zip(prior, counts)]
    size = sum(delta)
    check(size in (1, 32) and sorted(delta) == [0, 0, 0, 0, size])
    handler = delta.index(size) + 1
    for rows, value in zip(rec['rows'], (len(k), 1, 1, 'from_a_to_b', body)):
        check(wire(rows) == wire([[k, value]] * len(rows)), 'committed rows')
    units = rec['units']
    check(all(type(x) is int for x in units) and sorted(units) == [0, 0, 1])
    actual, assigned = units.index(1), accounts.index(owner['chain'][-1])
    return ALL[0 if actual == assigned else handler], handler, assigned, actual, size


def sensors(rec, alternate, handler):
    """Check both streams against committed values, including undelivered observations."""
    k, body = rec['page']
    x = rec['rows'][handler - 1][-1][1]
    cols = ['k', 'body']
    if not alternate and handler <= 3:
        cols += ['k', 'body' if handler == 2 else 'k']
    check(rec['columns']['values'] == cols)
    flags = [x == len(k), x in (0, 1), x == 'from_a_to_b', x == body]
    check(wire(rec['relations']['values']) == wire(flags))
    check(rec['start'] <= rec['columns']['at'] <= rec['relations']['at'] < rec['committing'])
    for src in CHANNELS:
        check(rec[src]['attempt'] == rec['attempt'] and rec[src]['source'] == src)


def score(trace, rec, q):
    """Score the last answer and separately the first timely singleton."""
    opened, start, stop, finish = (rec[k] for k in ('opened', 'start', 'committing', 'finish'))

    def timely(source, t):
        return t < opened + 250_000_000 and (t < start if source == 'early' else start < t < finish)

    # Check that a later message could only narrow the previous set. Then
    # the first timely singleton can be selected without reviewing labels.
    check(all(after[2] <= before[2] for before, after in zip(trace, trace[1:])))
    first = next((v for v in trace if len(v[2]) == 1 and timely(*v[:2])), None)
    good = first is not None and first[2] == {q}
    src, t, last = trace[-1]
    initial = trace[0][2]
    ok = timely(src, t)
    hit = last == {q} and ok
    return dict(n=1, timely=hit, excluded=q not in last, uncertain=q in last and len(last) > 1,
                late=last == {q} and not ok, wrong_singleton=q not in last and len(last) == 1,
                before_commit_hit=hit and t < stop, fresh=src != 'early',
                retained_hit=hit and src == 'early', updated_timely=ok and src != 'early',
                any_hit=good, any_before_commit_hit=good and first[1] < stop,
                first_wrong=first is not None and not good,
                first_early=good and first[0] == 'early',
                first_columns=good and first[0] == 'columns',
                first_relations=good and first[0] == 'relations',
                erased_hit=good and not hit,
                lost_truth=q in initial and q not in last, restored_truth=q not in initial and q in last)


def compare(old, new):
    x, y = old['timely'], new['timely']
    ex, ey = old['excluded'], new['excluded']
    return dict(n=1, won=y and not x, lost=x and not y,
                first_lost=old['any_hit'] and not new['any_hit'],
                first_won=new['any_hit'] and not old['any_hit'],
                before_commit_won=new['before_commit_hit'] and not old['before_commit_hit'],
                before_commit_lost=old['before_commit_hit'] and not new['before_commit_hit'],
                lost_truth=ey and not ex, restored_truth=ex and not ey,
                restored_hit=ex and y, restored_uncertain=ex and new['uncertain'],
                restored_late=ex and new['late'])


def lines(mode, hashes, name):
    """Read each uncompressed byte once and check consistency with its published digest."""
    digest = sha256()
    with gzip.open(HERE / mode / (name + '.gz')) as f:
        for record in f:
            digest.update(record)
            yield json.loads(record)
    check(digest.hexdigest() == hashes[name], name + ' digest')


def read(mode):
    hashes = json.loads((HERE / 'hashes.json').read_bytes())[mode]
    head, = lines(mode, hashes, 'plan.json')
    finish, = lines(mode, hashes, 'finish.json')
    check(finish['observed'] == hashes['observed.jsonl'] and head['mode'] == mode)
    count = 8 if mode == 'smoke' else len(GRID)
    fields = ('lanes', 'plan', 'history', 'steps', 'peerspec', 'offsets', 'flips')
    check(all(len(head[k]) == count for k in fields))
    check(Counter(map(wire, head['plan'])) <= Counter(map(wire, GRID)))
    archives = {key: lines(mode, hashes, key + '.jsonl') for key in (*ROLES, 'observed')}
    seen = set()
    previous_end = 0
    for n, (op, initial, dest, alt, size, collision, loss, fault) in enumerate(head['plan']):
        event = next(archives['observed'])
        early, pair = event['outputs'], event['times']['pair']
        check(event['index'] == n and head['lanes'][n] in (0, 1))
        check(previous_end <= event['times']['owner'][0])
        for a, b in zip(('owner', 'budget', 'order'), ('budget', 'order', 'pair')):
            check(event['times'][a][1] <= event['times'][b][0])
        previous_end = pair[1]
        check(pair[2] <= event['opened'] <= event['cut'])
        verify_packet(early, event['cut'], pair[3])
        check(len(early['answers']) == len(event['input']) == len(event['updates']) == len(event['grants']) == 2)
        left, right = event['input']
        check(left['accounts'] == right['accounts'] and left['request'] == right['request'])
        check(left['attempt'][:3] == right['attempt'][:3])
        page = None
        for lane, snap in enumerate(event['input']):
            selected = lane == head['lanes'][n]
            current, owner_id, alternate, missing, damage = (
                (op, initial, alt, loss, fault) if selected else (*head['peerspec'][n], False, 'none', 'clean'))
            key, accounts = snap['attempt'], snap['accounts']
            grant, changes = event['grants'][lane], event['updates'][lane]
            check(snap['cut'] == event['cut'] and key[3] not in seen)
            seen.add(key[3])
            traces, values, signature, conflict, names = versions(snap, grant, early, lane, changes, pair[3])
            # Only here bring in the withheld ledgers.
            owner, budget, order, rec = logs = [next(archives[role]) for role in ROLES]
            check(all(row['attempt'] == key for row in logs))
            for role, log in zip(ROLES[:-1], logs):
                start, end = event['times'][role][2:]
                check(start <= log.get('granted', log['registered']) <= log['registered'] <= end)
            check(len(owner['chain']) == 1 and owner['allowed'] == grant['allowed'])
            check(order['chain'] == [values['route']] and budget['chain'] == [values['budget']])
            check(rec['prior']['after'] == values['previous'])
            check(rec['ready'] <= grant['received'] <= event['opened'] == rec['opened'])
            check(all(rec['ready'] <= e['received'] <= event['opened'] for e in snap['events']))
            check(event['opened'] + 6_000_000 <= rec['start'] < rec['committing'] <= rec['finish'] <= pair[3])
            if page is None:
                page = rec['page']
            check(page == rec['page'] and collision == (len(page[0]) == 1) == (page[1] == 'from_a_to_b'))
            truth, handler, intended, actual, length = endpoint(rec, owner, accounts)
            check((handler, intended, actual, length) == (current, owner_id, dest, size))
            check(snap['request']['destination'] == accounts[actual])
            prior = values['previous'].index(1) + 1
            check(prior == head['history'][n][lane])
            named, = set(values['route']) & set(values['budget'])
            offset, flip, step = (head[k][n][lane] for k in ('offsets', 'flips', 'steps'))
            check(offset in (-1, 1) and step in (-1, 1) and flip in (0, 1))
            idx = (intended + (offset if damage in ('shared', 'combined') else 0)) % 3
            check(accounts.index(named) == idx)
            for role, sign in (('route', 1), ('budget', -1)):
                other = (idx + (-sign if flip else sign)) % 3
                check(set(values[role]) == {named, accounts[other]})
            allow = {accounts[intended], accounts[(intended + step) % 3]}
            if damage in ('permit', 'combined'):
                allow = set(accounts) - {accounts[intended]}
            check(set(grant['allowed']) == allow)
            sensors(rec, alternate, handler)
            delivered = [rec[src] for src in CHANNELS if missing not in ('both', src)]
            check(wire(delivered) == wire([item['message'] for item in changes]))
            check(not changes or early['received'] <= changes[0]['received'], 'out-of-order versions')
            scores = {m: score(trace, rec, truth) for m, trace in traces.items()}
            for old, new in (('documents', 'joint'), ('columns', 'joint'),
                             ('relations', 'joint'), ('joint', 'guard'), ('columns', 'guard')):
                scores[old + '_to_' + new] = compare(scores[old], scores[new])
            groups = ['total', truth, 'changed' if prior != handler else 'unchanged',
                      'fault_' + damage, 'loss_' + missing, damage + '_' + missing,
                      'conflict' if conflict else 'aligned', 'collision' if collision else 'ordinary',
                      'alternate' if alternate else 'base', 'size_' + str(size)]
            if truth != 'q0':
                groups.append('changed_mismatch' if prior != handler else 'unchanged_mismatch')
            groups.append(groups[2] + '_' + truth)
            if damage == 'clean' and missing == 'none':
                groups.extend(('clean_none_' + truth, 'clean_none_' + groups[2]))
            signature += (collision, prior)
            yield ('selected' if selected else 'control'), groups, scores, signature, truth, handler, names, n
    check(all(previous_end <= finish['reads'][role][0] for role in ROLES))
    sentinel = object()
    for name, stream in archives.items():
        check(next(stream, sentinel) is sentinel, 'extra rows in ' + name)


def crosscheck(counts, published):
    """Compare only after independent scoring. Never read a published score as truth."""
    for side, arm, prefix in (('selected', 'primary', ''), ('control', 'controls', ''),
                              ('selected', 'normal', 'clean_none')):
        for phase in ('total', *ALL):
            key = (prefix or phase) if phase == 'total' else '_'.join(filter(None, (prefix, phase)))
            official = published[arm]['total'] if phase == 'total' else published[arm]['phases'][phase]
            local = counts[side].get(key, {})
            check(set(official) == set(EARLY + LATE).intersection(local), (arm, phase))
            for method, row in official.items():
                c = local[method]
                fields = dict(n=c['n'], timely=c['timely'], excluded=c['excluded'],
                              late=c['late'], ambiguous=c['uncertain'], meets=c['passes'],
                              wrong_single=c['wrong_singleton'], before_commit=c['before_commit_hit'])
                check(all(row[name] == value for name, value in fields.items()), (arm, phase, method))


def matched_pair(pair, counts, examples):
    """Post hoc contrast within one pair. Same read and effect type, different assignments."""
    groups, main, main_sig, main_truth, handler, names, index = pair['selected']
    _, peer, peer_sig, peer_truth, other, peer_names, peer_index = pair['control']
    check(index == peer_index)
    if handler != other or (main_truth == 'q0') == (peer_truth == 'q0'):
        return
    strata = ['total', ALL[handler], *(g for g in groups if g.startswith(('fault_', 'loss_')))]
    if main_sig[1] == peer_sig[1]:
        strata.append('same_messages')
        if main_sig[0] == peer_sig[0]:
            strata.append('same_normalized_documents_grant_messages')
        if names == peer_names:
            strata.append('same_documents_grant_messages')
            if main_sig == peer_sig:
                strata.append('same_documents_grant_messages_prior')
                examples.append(dict(index=index, selected=main_truth, control=peer_truth,
                                     current_handler=handler, previous_handler=main_sig[3],
                                     observed_values=dict(main_sig[1])))
    if 'clean_none' in groups:
        strata.append('clean_none')
    for arm in EARLY + LATE:
        left, right = main[arm], peer[arm]
        result = dict(n=1, both_timely=left['timely'] and right['timely'],
                      both_any_hit=left['any_hit'] and right['any_hit'],
                      any_excluded=left['excluded'] or right['excluded'],
                      both_truths_included=not left['excluded'] and not right['excluded'],
                      any_uncertain=left['uncertain'] or right['uncertain'])
        for stratum in strata:
            counts[stratum][arm].update({k: int(v) for k, v in result.items()})


def recount(mode='full'):
    counts = {k: defaultdict(lambda: defaultdict(Counter)) for k in ('selected', 'control')}
    cells = defaultdict(lambda: defaultdict(Counter))
    matches = defaultdict(lambda: defaultdict(Counter))
    examples = []
    pair = {}
    for side, groups, scores, signature, truth, handler, names, index in read(mode):
        check(side not in pair)
        pair[side] = groups, scores, signature, truth, handler, names, index
        if len(pair) == 2:
            matched_pair(pair, matches, examples)
            pair.clear()
        for method, result in scores.items():
            increments = {k: int(v) for k, v in result.items()}
            for group in groups:
                counts[side][group][method].update(increments)
        if side == 'selected':
            # Conditional in-sample maxima for specified feature projections only.
            ids, signals, collision, prior = signature
            plain = tuple(sorted(x[:3] for x in ids))
            for variant, key in (('documents_signals', (plain, signals)),
                                 ('with_grant', (ids, signals)),
                                 ('with_grant_prior_key_class', signature)):
                cells[variant][key][truth] += 1
    check(not pair)
    for table in counts.values():
        for group in table.values():
            for method in EARLY + LATE:
                c = group[method]
                check(c['timely'] + c['uncertain'] + c['late'] + c['excluded'] == c['n'])
                check(c['first_early'] + c['first_columns'] + c['first_relations'] ==
                      c['any_hit'] == c['timely'] + c['erased_hit'])
                c['passes'] = c['timely'] * 5 >= c['n'] * 4 and c['excluded'] * 20 <= c['n']
            for name, c in group.items():
                if '_to_' in name:
                    old, new = (group[k] for k in name.split('_to_'))
                    check(c['won'] - c['lost'] == new['timely'] - old['timely'])
                    check(c['lost_truth'] - c['restored_truth'] == new['excluded'] - old['excluded'])
                    check(c['restored_truth'] == c['restored_hit'] + c['restored_uncertain'] + c['restored_late'])
    counts['pairs'] = matches
    counts['same_documents_grant_messages_prior'] = examples
    counts['normalized'] = {}
    for variant, table in cells.items():
        mixed = [v for v in table.values() if 'q0' in v and len(v) > 1]
        counts['normalized'][variant] = dict(
            cells=len(table), n=sum(sum(v.values()) for v in table.values()),
            majority_hits=sum(max(v.values()) for v in table.values()),
            mixed_q0_cells=len(mixed), mixed_q0_rows=sum(sum(v.values()) for v in mixed),
            binary_majority_errors=sum(min(v['q0'], sum(v.values()) - v['q0']) for v in mixed))
    path = HERE / 'result.json'
    if path.exists():
        crosscheck(counts, json.loads(path.read_bytes())[mode])
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('full', 'smoke'), default='full')
    parser.add_argument('--json', action='store_true', help='also report strata and all paired contrasts')
    args = parser.parse_args()
    result = recount(args.mode)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        for side in ('selected', 'control'):
            for k, v in result[side]['total'].items():
                print(side, k, json.dumps(v, sort_keys=True))
        for k, v in result['pairs'].get('total', {}).items():
            print('pairs', k, json.dumps(v, sort_keys=True))
        print('same_documents_grant_messages_prior', json.dumps(result['same_documents_grant_messages_prior']))
        print('normalized', json.dumps(result['normalized'], sort_keys=True))
