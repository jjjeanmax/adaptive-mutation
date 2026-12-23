"""Independent offline recount. Rebuild decisions before reading either private label.

The finite bound fixes the visible projection, the measured cut (when used),
and one deterministic answer per group. No raw identifiers, channel timestamps,
peer answer, plan, outcome, backend, row count or group number enters that key.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
from itertools import product
import json
from pathlib import Path
import sys

from limits68 import ALL, bound, require, verify as verify_counts

HERE = Path(__file__).resolve().parent / 'accept70'
ARMS = ('previous', 'reported', 'reread', 'papers', 'combined', 'reread_raw')
MODES = ('follow', 'switch', 'free')
CASES = ('fresh', 'missing', 'peer', 'early', 'silent', 'altered', 'shared', 'withdrawn')
LIMIT = 250_000_000


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def predict(p, msg):
    """Use only the delivered packet and this attempt's local observations."""
    key, t, dest = p['attempt'], msg['receipt'], p['destination']
    ids, allowed = set(p['accounts']), set(p['eligible'])
    require(len(ids) == 3 and len(allowed) == 2 and allowed < ids and dest in ids)
    paper, = set(p['route']) & set(p['budget'])
    draft = dict(p['mapping'])[p['request']['slot']]
    require(p['request']['attempt'] == key and p['request']['version'] == 2)
    require(paper in allowed and draft in allowed and p['received'] < t)
    # Represent transfer identity by equality, independently of revision equality.
    feeds, tokens, revisions = {}, [], []
    for stamp, source, body in p['receipts']:
        require(stamp < t and source not in feeds)
        if body['transfer'] not in tokens:
            tokens.append(body['transfer'])
        if body['revision'] not in revisions:
            revisions.append(body['revision'])
        feeds[source] = (body['attempt'] == key, revisions.index(body['revision']), tokens.index(body['transfer']),
                         body.get('active'), t - stamp < LIMIT)
    require(tuple(feeds) in (('dispatch','accepted','reread'), ('dispatch','reread')))
    units = {source: body.get('unit') for _, source, body in p['receipts']}
    accepted, current = units.get('accepted'), units['reread']
    require(accepted in ids | {None} and current in allowed)
    stamps = {s: t0 for t0, s, _ in p['receipts']}
    later = stamps['reread'] > max(stamps['dispatch'], stamps.get('accepted', -1))
    dispatch = feeds['dispatch']
    valid = dispatch[0] and dispatch[4]
    expected = (True, *dispatch[1:3], True, True)
    reported = accepted if valid and accepted in allowed and feeds.get('accepted') == expected else None
    checked = reported if later and feeds['reread'] == expected and current == reported else None
    raw, copy = msg['actual'], msg['copy']
    require(raw['attempt'] == copy['attempt'] == key and raw['version'] == copy['version'] == 2)
    require(raw['at'] < t and copy['at'] < t and raw['page'] == copy['page'] and raw['value'] == copy['base'])
    props, bits = tuple(raw['values']), tuple(copy['bits'])
    require(all(type(x) is bool for x in props + bits))
    broad = {(True, True, False, False): ALL[1:4], (False, False, True, True): ALL[4:]}[props]
    code = ''.join(str(int(b)) for b in bits)
    narrow = dict(zip(('0100','0001','1100','0000','0011'), ALL[1:]))[code]
    require(narrow in broad)
    # Uniquely resolvable in this cohort only. No constant functions here.
    attributes = tuple(sorted((u == dest, u in allowed, u in p['budget'], u in p['route'],
                               u == draft, u == accepted, u == current) for u in ids))
    signature = (attributes, tuple(sorted(feeds.items())), later, props, bits)
    claims = (paper if draft == paper else None, reported, checked,
              reported if reported == paper else None, checked if checked == paper else None, checked)
    require(set(msg['answers']) == set(ARMS))
    for name, claim in zip(ARMS, claims):
        options = list(broad) if name == 'reread_raw' else [narrow]
        if dest in allowed:
            if claim is None:
                options.insert(0, 'q0')
            elif claim == dest:
                options = ['q0']
        expected = dict(phases=options, reason='uncertain' if dest in allowed and claim is None else 'matched',
                        automatic_defender_action_authorized=False)
        require(wire(msg['answers'][name]) == wire(expected))
    return signature, checked, paper, draft


def load(mode):
    pins = json.loads((HERE / 'hashes.json').read_bytes())[mode]

    def read(name):
        blob = gzip.decompress((HERE / mode / (name + '.gz')).read_bytes())
        require(sha256(blob).hexdigest() == pins[name])
        return json.loads(blob) if name.endswith('.json') else map(json.loads, blob.splitlines())

    plan, end = read('plan.json'), read('finish.json')
    require(end['observed'] == pins['observed.jsonl'])
    grid = product(range(1, 6), ('sql', 'python'), (1, 32), MODES, range(3), ('clean', 'both'), CASES)
    require(Counter(map(tuple, plan['plan'])) <= Counter(grid))
    streams = {n: read(n + '.jsonl') for n in ('budget', 'order', 'owner', 'receiver', 'observed')}
    n = 8 if mode == 'smoke' else 2880
    require(len(plan['plan']) == len(plan['lanes']) == n)
    result, known, seen = [], {}, set()
    for i, (op, lang, size, policy, offset, fault, state) in enumerate(plan['plan']):
        event = next(streams['observed'])
        require(event['index'] == i and plan['lanes'][i] in (0,1))
        times, opened = event['times'], event['opened']
        require(times['budget'][0] < times['lookup'][0] < times['lookup'][1] <= times['pair'][0])
        require(times['pair'][1] <= end['reads']['owner'][0])
        inputs, reports = event['input'], event['updates']
        require(len(inputs) == len(reports) == 2)
        require(all(inputs[0][key] == inputs[1][key] for key in ('destination','accounts')))
        require(all(reports[0]['actual'][k] == reports[1]['actual'][k] for k in ('page','value','values')))
        require(reports[0]['copy']['bits'] == reports[1]['copy']['bits'])
        pair = []
        windows = []
        for j, (p, msg) in enumerate(zip(inputs, reports)):
            key, ids = p['attempt'], p['accounts']
            require(key[3] not in seen and key[:3] == inputs[0]['attempt'][:3])
            seen.add(key[3])
            require(sha256(wire(msg['answers'])).hexdigest() == msg['ack'])
            signature, checked, paper, draft = predict(p, msg)
            frozen = wire(msg['answers'])
            require(known.setdefault(signature, frozen) == frozen)
            # Outcomes come only from private owner and committed service records.
            consumer, docs, owner, r = [next(streams[k]) for k in ('budget','order','owner','receiver')]
            require(all(x['attempt'] == key for x in (consumer, docs, owner, r)))
            require(consumer['original'] == p['request'] and consumer['mapping'] == p['mapping'])
            require(consumer['eligible'] == p['eligible'] and draft == consumer['unit'])
            require(all(p[u] == docs[u] for u in ('budget','route')))
            assigned, = owner['chain']
            require(assigned in p['eligible'])
            require(sorted(r['units']) == [0,0,1] and all(type(u) is int for u in r['units']))
            actual = ids[r['units'].index(1)]
            mechanism, = [k for k, table in enumerate(r['rows'], 1) if table]
            require(mechanism == op and actual == p['destination'] and len(r['rows']) == 5)
            require(r['actual'] == msg['actual'] and r['prepared'] == msg['copy'])
            require(wire(r['rows'][mechanism-1]) == wire([[key[4], msg['actual']['value']]] * size))
            require(msg['actual']['page'] == r['page'] == [key[4],'from_a_to_b'])
            truth = 'q0' if assigned == actual else ALL[mechanism]
            lane = j == plan['lanes'][i]
            case = state if lane else 'fresh'
            require((paper != assigned) == (lane and fault == 'both'))
            require(not lane or (ids.index(actual)-ids.index(assigned)) % 3 == offset)
            require(not lane or policy == 'free' or (policy == 'follow') == (draft == assigned))
            require((consumer['current']['unit'] != assigned) == (case == 'shared'))
            require(consumer['current']['active'] == (case != 'withdrawn'))
            require(consumer['current'] == p['receipts'][-1][2])
            require((checked is not None) == (case in ('fresh','shared')))
            require((checked is not None and checked != assigned) == (case == 'shared'))
            start, finish, delivery = r['start'], r['finish'], msg['received']
            require(opened == r['opened'] and p['received'] <= opened <= start <= r['read'])
            require(r['read'] <= msg['actual']['at'] < r['committing'] <= finish)
            require(msg['receipt'] <= msg['issued'] <= delivery <= times['pair'][3])
            require(all(delivery - stamp < LIMIT for stamp, _, _ in p['receipts']))
            lag = delivery - opened
            due = start < delivery < finish and lag < LIMIT
            windows.append((start, finish))
            pair.append(dict(id=i, selected=lane, key=signature, lang=lang, size=size, pair_state=state, tech=(lang, size, key[4]),
                             truth=truth, due=due, commit=due and delivery < r['committing'],
                             lag=lag, answers=msg['answers'], state=case, outside=actual not in p['eligible'],
                             docs=times['lookup'][1]-times['budget'][0], read_ns=times['lookup'][1]-times['lookup'][0],
                             policy=policy if lane else 'free', fault=fault if lane else 'clean',
                             agreed=paper == checked, aligned=draft == assigned))
        overlap = max(s for s, _ in windows) < min(t for _, t in windows)
        for row in pair:
            row['overlap'] = overlap
            require((row['truth'] not in row['answers']['reread']['phases']) ==
                    (row['state'] == 'shared' and not row['outside']))
        result.extend(pair)
    require(all(next(s, None) is None for s in streams.values()))
    return result


def contrast(rows, source, target='reread'):
    totals = Counter(n=len(rows))
    for row in rows:
        old, new = (row['answers'][k]['phases'] for k in (source, target))
        truth = row['truth']
        a, b = old == [truth], new == [truth]
        totals.update(won=b and not a, lost=a and not b, timely_won=row['due'] and b and not a,
                      timely_lost=row['due'] and a and not b, restored=truth not in old and truth in new,
                      lost_truth=truth in old and truth not in new,
                      restored_ambiguous=truth not in old and truth in new and len(new) > 1)
    return dict(totals)


def paired(rows):
    pairs = [(a, b) for a, b in zip(rows[::2], rows[1::2])
             if (a['truth'] == 'q0') != (b['truth'] == 'q0')]
    out = {}
    for method in ARMS:
        both = [(a, b) for a, b in pairs if all(r['answers'][method]['phases'] == [r['truth']] for r in (a, b))]
        out[method] = dict(n=len(pairs), both=sum(a['due'] and b['due'] for a, b in both),
                           both_any_time=len(both),
                           any_excluded=sum(any(r['truth'] not in r['answers'][method]['phases']
                                                for r in pair) for pair in pairs))
    return out


def verify(rows, summary):
    verify_counts(rows, summary)

    def ranks(field):
        data = sorted(r[field] for r in rows)
        return [data[(len(data)-1)//2], data[len(data)-1-len(data)//20]]

    lags = ranks('lag')
    require(all(summary[arm]['lag_ns'] == lags for arm in ARMS))
    require(summary['meta'] == dict(n=len(rows), copy=len(rows), docs=ranks('docs'), read_ns=ranks('read_ns'),
                                     aligned=sum(x['aligned'] for x in rows), outside=sum(x['outside'] for x in rows),
                                     on_time=sum(x['due'] for x in rows), before=sum(x['commit'] for x in rows)))


def checks(rows, fixed):
    main = [x for x in rows if x['selected']]
    verify(main, fixed['total'])
    verify([x for x in rows if not x['selected']], fixed['control'])
    for key in ('truth', 'policy', 'lang', 'size', 'fault', 'state', 'overlap'):
        for value, reference in fixed[key].items():
            verify([x for x in main if str(x[key]) == value], reference)
    for state, group in fixed['by_state'].items():
        local = [x for x in main if x['state'] == state]
        for field, column in (('phases','truth'), ('faults','fault'), ('policy','policy')):
            for value, reference in group[field].items():
                verify([x for x in local if x[column] == value], reference)
        for policy, strata in group['cross'].items():
            for fault, reference in strata.items():
                verify([x for x in local if x['policy'] == policy and x['fault'] == fault], reference)
        counts = paired([x for x in rows if x['pair_state'] == state])
        for method, ref in group['pairs'].items():
            require(all(counts[method][k] == v for k,v in ref.items()))
    return main


def quota(rows, groups, cut):
    """Maxima for individual phases do not in general form one feasible lookup table."""
    full = bound(rows, when=cut)
    counts, pure, ceilings = Counter(r['truth'] for r in rows), Counter(), Counter()
    for q in ALL:
        # Target q alone. Each mixed class is q0/qk, so costs separate by excluded phase.
        knapsacks = {p: [0] * (counts[p]//20 + 1) for p in ALL if p != q}
        for cell in groups.values():
            gain = sum(x['truth'] == q and (cut is None or x[cut]) for x in cell)
            if not gain:
                continue
            others = [x['truth'] for x in cell if x['truth'] != q]
            if not others:
                pure[q] += gain
                continue
            other, = set(others)
            dp = knapsacks[other]
            for i in range(len(dp)-1, len(others)-1, -1):
                dp[i] = max(dp[i], dp[i-len(others)] + gain)
        ceilings[q] = pure[q] + sum(v[-1] for v in knapsacks.values())
    require(ceilings['q0'] == full['max_routine'])
    required = {q:(4*counts[q]+4)//5 for q in ALL}
    # If all non-routine thresholds already hold on pure groups, the q0 optimum
    # is attainable simultaneously without issuing any other mixed singleton.
    witness = all(pure[q] >= required[q] for q in ALL[1:]) and ceilings['q0'] >= required['q0']
    feasible = False if any(ceilings[q] < required[q] for q in ALL) else (True if witness else None)
    return dict(ceiling=full['capped'], majority=full['majority'], phases=dict(ceilings),
                pure=dict(pure), required=required, feasible_in_sample=feasible)


def recount(mode):
    rows = load(mode)
    fixed = json.loads((HERE / 'result.json').read_bytes())[mode]
    main = checks(rows, fixed)
    if mode == 'smoke':
        return dict(packets=len(rows))
    groups = defaultdict(list)
    for r in main:
        groups[r['key']].append(r)
    mixed = [v for v in groups.values() if len({r['truth'] for r in v}) > 1]
    require(all({r['state'] for r in v} == {'fresh','shared'} for v in mixed))
    # Cross-row comparisons, not independent task pairs. Tech is for reporting only.
    examples = [(a,b) for cell in mixed for a in cell for b in cell
                if a['state'] == 'fresh' and b['state'] == 'shared' and a['truth'] != b['truth']]
    due = [(a,b) for a,b in examples if a['due'] and b['due']]
    matched = [(a,b) for a,b in due if a['tech'] == b['tech']]
    require(all(a['fault'] != b['fault'] for a,b in examples))
    observed = {}
    for name in ('total','inside','outside',*CASES,*ALL):
        subset = [r for r in main if name in ('total', 'outside' if r['outside'] else 'inside',
                                               r['truth'], r['state'])]
        observed[name] = dict(n=len(subset), delivered=sum(r['due'] for r in subset),
                              under_250ms=sum(r['lag'] < LIMIT for r in subset),
                              before_commit=sum(r['commit'] for r in subset),
                              excluded=sum(r['truth'] not in r['answers']['reread']['phases'] for r in subset),
                              matches=sum(r['truth'] == 'q0' for r in subset),
                              agreed=sum(r['agreed'] for r in subset),
                              contrasts={m:contrast(subset,m) for m in ARMS if m != 'reread'})
    return dict(packets=len(rows), observations=observed, groups=len(groups), mixed=len(mixed),
                mixed_rows=sum(map(len,mixed)), cross_rows=len(examples), timely_cross_rows=len(due),
                same_tech_timely=len(matched),
                clean_fresh_vs_shared_both={k:sum(a['fault']=='clean' for a,_ in pairs) for k,pairs in
                                            (('all',examples),('timely',due),('same_tech_timely',matched))},
                witnesses=[[(r['id'],r['truth'],r['fault'],r['answers']['reread']['phases']) for r in pair]
                           for pair in matched if pair[0]['fault']=='clean'][:3],
                bounds={k:quota(main, groups, t) for k,t in (('untimed',None),('due','due'),('before','commit'))},
                overlap_pairs=sum(r['overlap'] for r in main), matched_pairs=paired(rows),
                overlap_status_pairs=paired([r for r in rows if r['overlap']]))


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--record']))
    result = {mode:recount(mode) for mode in ('smoke','full')}
    path = HERE.parent / 'recount70.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write((json.dumps(result, indent=2, sort_keys=True)+'\n').encode())
    require(json.loads(path.read_bytes()) == json.loads(wire(result)))
    print('Independent recount verified', result['full']['bounds'])
