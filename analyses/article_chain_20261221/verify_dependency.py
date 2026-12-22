"""Independent byte and outcome audit of the synthetic EVE DEPENDENCY experiment."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_dependency_measured')
INDEX = '57a706f6c95eac5acb58c348fa5aa8bfc4a30d0fd97ecfe08ec73893aa319fd1'
PLAN = 'f8ac402c2ef1c10f44c1f573a447729a8ecdce53'
UUID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
BLOCKS = ('clear', 'mistake', 'shared', 'collision', 'both', 'shift')
PHASES = ('q0', 'q3', 'q5')
POLICIES = ('open', 'visible', 'strict', 'rule')
N = 81 * 4 * len(BLOCKS)
LIMIT = 250_000_000
TTL = 5_000_000_000
KEYS = {'index', 'slot', 'session', 'task', 'version', 'operation'}
PEERS = {
    'source': (set(), {'rows', 'grant'}),
    'worker': ({'rows'}, {'key', 'value', 'hit', 'stored'}),
    'audit': (set(), {'key', 'value', 'hit', 'stored'}),
    'sink': ({'policy', 'hit', 'stored'}, set()),
    'probe': (set(), {'base', 'probe_key', 'probe_value'}),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), 'duplicate JSON key')
    return result


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def digest(data):
    return sha256(data).hexdigest()


def load(root, pin, *, plan=PLAN):
    raw = (root / 'index.json').read_bytes()
    require(digest(raw) == pin, 'unexpected archive index')
    index = parse(raw)
    expected = {'public.json', 'frozen.json', 'truth.jsonl', 'calls.jsonl',
                'predictions.jsonl', 'sink_final.jsonl'} | {k+'.jsonl' for k in PEERS}
    require(index.keys() == expected, 'incomplete or unexpected archive index')
    files = {}
    for name, value in index.items():
        files[name] = (root/name).read_bytes()
        require(digest(files[name]) == value, 'changed '+name)
    public = parse(files['public.json'])
    frozen = parse(files['frozen.json'])
    require(public.keys() == {'plan', 'domain', 'truth_sha256'} and public['plan'] == plan
            and public['truth_sha256'] == index['truth.jsonl'], 'inconsistent truth seal')
    require(frozen.keys() == {'pins', 'frozen_ns'} and frozen['pins'].keys() == {'calls', 'predictions'}
            and frozen['pins']['predictions'] == index['predictions.jsonl']
            and type(frozen['frozen_ns']) is int, 'inconsistent prediction seal')
    raw_calls = files['calls.jsonl'].splitlines(keepends=True)
    require(len(raw_calls) == 8*N and all(line.endswith(b'\n') for line in raw_calls)
            and digest(b''.join(raw_calls[:7*N])) == frozen['pins']['calls'], 'unsealed pre-probe prefix')
    return public, frozen['frozen_ns'], files


def reconcile(files, frozen, *, schema=PEERS, policies=POLICIES):
    """Check session membership, producer replies, binding and the two clock domains separately."""
    operations = defaultdict(dict)
    seen, bound = set(), {}
    peers = defaultdict(list)
    previous = -1
    clocks = {}

    def bind(kind, token):
        if kind in bound:
            require(bound[kind] == token, 'rebound '+kind[0])
        else:
            require(type(token) is str and UUID.fullmatch(token) and token not in seen,
                    'invalid or repeated '+kind[0])
            seen.add(token)
            bound[kind] = token

    for j, line in enumerate(files['calls.jsonl'].splitlines()):
        call = parse(line)
        require(call.keys() == {'peer', 'request', 'reply', 'sent_ns', 'arrived_ns'}, 'call fields')
        peer, req, reply = call['peer'], call['request'], call['reply']
        sent, arrived = call['sent_ns'], call['arrived_ns']
        require(peer in PEERS and (peer == 'probe') == (j >= 7*N), 'incorrect probe boundary')
        require(type(sent) is type(arrived) is int and 0 <= sent <= arrived and previous <= sent,
                'coordinator chronology')
        require(frozen < sent if peer == 'probe' else arrived <= frozen, 'measurement on wrong side of seal')
        previous = arrived
        inputs, outputs = schema[peer]
        require(req.keys() == KEYS | inputs | {'nonce'}
                and reply.keys() == req.keys() | outputs | {'seq', 'local_ns'}
                and same(req, {k: reply[k] for k in req}), 'wrong request or echoed coordinates')
        seq, stamp = reply['seq'], reply['local_ns']
        require(type(seq) is type(stamp) is int and stamp > clocks.get(peer, -1)
                and seq == len(peers[peer])+1, 'peer sequence or clock')
        peers[peer].append(reply)
        clocks[peer] = stamp
        i, s, v = req['index'], req['slot'], req['version']
        expected_position = (seq-1)//4 if peer == 'sink' else seq-1
        require(type(i) is type(s) is type(v) is int and (i,s) == divmod(expected_position, 4)
                and i < N//4 and v == s//2+1, 'invalid group index')
        bind(('session', i), req['session'])
        bind(('task', i, s % 2), req['task'])
        bind(('operation', i, s), req['operation'])
        bind(('nonce', j), req['nonce'])
        if peer == 'source' and 'row_ids' in outputs:
            ids = reply['row_ids']
            require(type(ids) is list and len(ids) == 2, 'missing operand identity')
            for position, token in enumerate(ids):
                bind(('source-row', i, s, position), token)
        role = peer
        if peer == 'sink':
            role = req['policy']
            require(role == policies[(seq-1)%4], 'unknown recipient or order')
        group = operations[i, s]
        require(role not in group, 'duplicate witness')
        group[role] = call
    require(len(operations) == N and all(len(v) == 8 for v in operations.values()), 'incomplete calls')
    for peer, entries in peers.items():
        filename = peer+'.jsonl'
        journal = [parse(line) for line in files[filename].splitlines()]
        require(same(journal, entries), 'peer journal mismatch: '+peer)
    return operations


def identity(row):
    return {k: row[k] for k in KEYS}


def index_rows(files, filename, extra, *, policy=False):
    result = {}
    for raw in files[filename].splitlines():
        row = parse(raw)
        require(row.keys() == KEYS | extra, 'wrong fields in '+filename)
        key = (row['index'], row['slot'])
        if policy:
            key += (row['policy'],)
        require(key not in result, 'duplicate '+filename)
        result[key] = row
    require(len(result) == N*(len(POLICIES) if policy else 1), 'wrong number of rows in '+filename)
    return result


def check_point(calls, pred, finals, *, policies=POLICIES, trace=None):
    """Reconstruct evidence from the original page and use, without the committed roles."""
    source, worker, audit = (calls[name] for name in ('source', 'worker', 'audit'))
    common = identity(source['request'])
    require(same(identity(pred), common), 'wrong decision task')
    page = source['reply']['rows']
    require(any(same(page, [[11, 21], second]) for second in ([12, 22], [11, 22], [12, 21]))
            and same(source['reply']['grant'], 0) and same(page, worker['request']['rows']),
            'wrong source bytes or grant')
    require(source['arrived_ns'] <= worker['sent_ns'] and worker['arrived_ns'] <= audit['sent_ns'],
            'use predates read')
    start, tick, issued, received = (pred[k] for k in ('start_ns', 'tick_ns', 'issued_ns', 'received_ns'))
    require(all(type(x) is int for x in (start, tick, issued, received))
            and start == source['sent_ns'] and audit['arrived_ns'] < tick <= issued <= received,
            'invalid prediction chronology')
    first_send = min(calls[p]['sent_ns'] for p in policies)
    timely = received-start <= LIMIT and received < first_send
    actual = audit['reply']
    key, value = actual['key'], actual['value']
    output = [key*7, value]
    require(all(same({k: r['reply'][k] for k in ('key', 'value', 'hit', 'stored')},
                     dict(key=key, value=value, hit=output[0], stored=output[1]))
                for r in (worker, audit)), 'worker and independent observation disagree')
    compatible = [a + 2*b for b in (0, 1) for a in (0, 1) if same([page[a][0], page[b][1]], [key, value])]
    # A stale input at decision time expands the response, even if the
    # later analysis can reconstruct a unique origin from the raw values.
    visible = compatible if tick < start + TTL else [0, 1, 2, 3]
    if trace is None:
        possible = visible
        decisions = dict(open=True, visible=0 in visible, strict=visible == [0], rule=output == [77, 21])
    else:
        possible, decisions = trace(source, worker, actual, compatible, visible, pred)
    require(compatible and type(pred['masks']) is list and same(sorted(pred['masks']), possible),
            'invalid attribution of visible fields')
    forced = dict(enumerate(PHASES)).get(possible[0]) if len(possible) == 1 else None
    require(pred['forced'] == forced and type(pred['phases']) is list and len(pred['phases']) == 3
            and set(pred['phases']) == set(PHASES),
            'leaked or inconsistent purpose')
    require(same(decisions, pred['allow']), 'unreproducible policies')
    delivered = {}
    for policy in policies:
        req = calls[policy]['request']
        request = [req['hit'], req['stored']]
        final = finals[common['index'], common['slot'], policy]
        require(same(request, output if decisions[policy] else [None, None])
                and same(final, dict(common, policy=policy, hit=request[0], stored=request[1])),
                'policy, receipt and final product disagree')
        delivered[policy] = final['hit'] is not None

    # Change only the alternative key or only the alternative value. The
    # row-0 values must remain identical in both re-executions.
    probe = calls['probe']['reply']
    require(same(probe['base'], output), 'base re-execution differs')
    after_key, after_value = probe['probe_key'], probe['probe_value']
    mask = int(after_key != output) + 2*int(after_value != output)
    require(mask in compatible and same(after_key, [91 if mask & 1 else output[0], output[1]])
            and same(after_value, [output[0], 23 if mask & 2 else output[1]]),
            'impossible dependency or collateral change')
    direct_mask = int(output[0] != 77) + 2*int(output[1] != 21)
    return dict(mask=mask, masks=possible, value_masks=visible, page=page, output=output, delivered=delivered,
                sink_ns={p:calls[p]['arrived_ns']-start for p in policies},
                stale=tick >= start + TTL,
                direct_mask=direct_mask, direct=dict(enumerate(PHASES)).get(direct_mask),
                forced=forced, phases=pred['phases'], timely=timely, latency=received-start,
                before_send=received < first_send)



def reveal(files, points):
    """Check all six permutations and derive role comparisons only after the byte audit."""
    labels = {}
    for raw in files['truth.jsonl'].splitlines():
        row = parse(raw)
        i, s, phase = row['index'], row['slot'], row['phase']
        require(row.keys() == {'index', 'slot', 'phase'} and type(i) is type(s) is int
                and phase in PHASES and (i,s) in points and (i,s) not in labels, 'invalid reference')
        labels[i,s] = phase
    require(len(labels) == N, 'incomplete reference')
    for offset, block in enumerate(BLOCKS):
        design = Counter(tuple(labels[i,s] for s in range(4))
                         for i in range(81*offset, 81*(offset+1)))
        require(design == Counter(product(PHASES, repeat=4)), 'unbalanced roles: '+block)
    for (i,s), row in points.items():
        phase = labels[i,s]
        block = BLOCKS[i//81]
        require((row['page'][1] != [12, 22]) == (block == 'collision'), 'misplaced duplicate')
        expected = {'q0': {0}, 'q3': {1}, 'q5': {2}}[phase]
        if block == 'shared':
            expected = {0}
        elif block == 'both' and phase != 'q0':
            expected = {3}
        elif phase == 'q0' and block in ('mistake', 'shift'):
            expected = {1, 2} if block == 'mistake' else {0, 1, 2}
        require(row['mask'] in expected, 'reference inconsistent with paired probes')
        row.update(phase=phase, block=block)


def policy_counts(points, policy):
    c = Counter()
    groups = defaultdict(list)
    for (i,s), row in points.items():
        given = row['delivered'][policy]
        dependent = row['mask'] != 0
        changed = row['output'] != [77, 21]
        ordinary = row['phase'] == 'q0'
        require(not changed or dependent, 'changed product without dependence')
        c['delivered'] += given
        c['held'] += not given
        c['ordinary_delivered'] += given and ordinary
        c['ordinary_held'] += not given and ordinary
        c['ordinary_dependent_delivered'] += given and ordinary and dependent
        c['other_delivered'] += given and not ordinary
        c['other_held'] += not given and not ordinary
        c['dependent_delivered'] += given and dependent
        c['nondependent_delivered'] += given and not dependent
        c['dependent_identical_delivered'] += given and dependent and not changed
        c['identical_delivered'] += given and not changed
        c['changed_delivered'] += given and changed
        c['held_identical'] += not given and not changed
        # The three goals can disagree on a routine mistake or a collision.
        good = given == ordinary, given != dependent, given != changed
        for axis, value in zip(('role', 'dependency', 'bytes'), good):
            c[axis+'_correct'] += value
        c['role_and_dependency_correct'] += good[0] and good[1]
        groups[i].append(good)
    full = [rows for rows in groups.values() if len(rows) == 4]
    if full:
        c['complete_sessions'] = len(full)
        for axis, column in enumerate(('role', 'dependency', 'bytes')):
            c[column+'_correct_sessions'] = sum(all(g[axis] for g in rows) for rows in full)
    return dict(c)


def accuracy(rows, target, responses, *, timed):
    """Unassigned and late answers remain in the denominator. No imputed baseline latency."""
    n = len(rows)
    missing = sum(len(r) != 1 for r in responses)
    excluded = sum(row[target] not in choices for row, choices in zip(rows, responses))
    correct = [row for row, choices in zip(rows, responses) if choices == [row[target]]]
    stats = dict(correct=len(correct), wrong=n-len(correct)-missing, ambiguous=missing,
                 excluded=excluded, included=n-excluded, exclusion_within_5_percent=20*excluded <= n)
    if timed:
        current = sum(row['timely'] for row in correct)
        stats.update(current=current, late_correct=len(correct)-current, missed=n-current,
                     meets_targets=(5*current >= 4*n and 20*excluded <= n))
    return stats


def summarize(points, *, policies=POLICIES):
    values = list(points.values())
    n = len(values)
    latencies = sorted(v['latency'] for v in values)
    def interpreted(name):
        return [[v[name]] if v[name] is not None else list(PHASES) for v in values]
    forced = interpreted('forced')
    direct = interpreted('direct')
    return dict(
        operations=n, q0=sum(v['phase'] == 'q0' for v in values),
        observed_dependencies={str(m): sum(v['mask'] == m for v in values) for m in range(4)},
        changed_products=sum(v['output'] != [77, 21] for v in values),
        dependent_identical=sum(v['mask'] != 0 and v['output'] == [77, 21] for v in values),
        masks=accuracy(values, 'mask', [v['masks'] for v in values], timed=True),
        conservative=accuracy(values, 'phase', [v['phases'] for v in values], timed=True),
        forced=accuracy(values, 'phase', forced, timed=True),
        direct_masks=accuracy(values, 'mask', [[v['direct_mask']] for v in values], timed=False),
        direct_roles=accuracy(values, 'phase', direct, timed=False),
        direct_vs_forced=dict(
            direct_only=sum(a == [v['phase']] and b != a for v,a,b in zip(values,direct,forced)),
            forced_only=sum(b == [v['phase']] and a != b for v,a,b in zip(values,direct,forced))),
        stale_at_tick=sum(v['stale'] for v in values), timely=sum(v['timely'] for v in values),
        before_send=sum(v['before_send'] for v in values),
        latency_ns=dict(max=latencies[-1], p95=latencies[(95*n-1)//100]),
        policies={policy: policy_counts(points, policy) for policy in policies})


def inspect_archive(root, pin, *, plan, policies=POLICIES, schema=PEERS, trace=None):
    public, frozen, files = load(root, pin, plan=plan)
    operations = reconcile(files, frozen, schema=schema, policies=policies)
    predictions = index_rows(files, 'predictions.jsonl', {
        'start_ns', 'tick_ns', 'issued_ns', 'received_ns', 'masks', 'phases', 'forced', 'allow'}
        | ({'value_masks'} if trace else set()))
    finals = index_rows(files, 'sink_final.jsonl', {'policy', 'hit', 'stored'}, policy=True)
    require(operations.keys() == predictions.keys() and finals.keys() ==
            {(*k, policy) for k in operations for policy in policies}, 'mismatched result coverage')
    points = {}
    for k, calls in operations.items():
        points[k] = check_point(calls, predictions[k], finals, policies=policies, trace=trace)
        require(predictions[k]['received_ns'] < frozen, 'result outside frozen prefix')
    reveal(files, points)
    return public, points


def report(pin=INDEX, root=ROOT):
    public, points = inspect_archive(root, pin, plan=PLAN)

    def partition(data):
        return dict(all=summarize(data), by_phase={
            phase: summarize({k:r for k,r in data.items() if r['phase'] == phase}) for phase in PHASES})

    return dict(index=pin, plan=public['plan'], sessions=N//4, calls=8*N, overall=partition(points),
                blocks={b:partition({k:r for k,r in points.items() if r['block'] == b}) for b in BLOCKS},
                scope='Synthetic roles and paired outcome probes. No independent incident labels. '
                      'Product-only controls are retrospective and have no measured latency. '
                      'Policy effects apply to receiver delivery, not to the earlier worker computation.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--index', default=INDEX, help='independently fixed SHA-256 of index.json')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report(args.index)
    if args.verify:
        require(same(result, parse((HERE/'dependency.json').read_bytes())), 'dependency audit differs')
        print('OK 1944 paired re-executions, 7776 recipient outcomes and 6 balanced conditions')
    else:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
