"""Independent offline replay of three assignments per synthetic EVE operation."""
import argparse
from collections import Counter
from itertools import product, combinations
import json
from pathlib import Path

if __package__:
    from . import verify_dependency as dep
else:
    import verify_dependency as dep


HERE = Path(__file__).resolve().parent
ROOT = dep.ROOT.with_name('eve_revision_measured')
INDEX = '8991b83ce6ed2fec8e6e3f953c962cac901507057d0e4dac51cd9f72faf6f71d'
PLAN = 'dddd850f43c1508828f1da0b93f3cc804506a896'
BLOCKS = ('fresh', 'lag', 'fixed', 'no_change', 'shared', 'late')
PHASES = ('q0', 'q3', 'q5')
POLICIES = ('open', 'current', 'history', 'cautious')
PARTS = (1, 2, 3)
N = 81 * 4 * len(BLOCKS)
LIMIT = 250_000_000
TTL = 5_000_000_000
PAGE = [[11, 21], [12, 22], [13, 23]]
COMMON = {'index', 'slot', 'session', 'task', 'version', 'operation', 'part'}
ACTUAL = {'key', 'value', 'hit', 'stored'}
OUTPUT = {'policy', 'hit', 'stored'}
SCHEMA = {
    'source': (set(), {'rows', 'grant'}),
    'worker': ({'rows', 'grant'}, ACTUAL),
    'audit': (set(), ACTUAL),
    'sink': (OUTPUT, set()),
}
PRED = {'start_ns', 'tick_ns', 'issued_ns', 'received_ns', 'phases', 'allow'}
require, parse, same = dep.require, dep.parse, dep.same


def _sealed(root, pin):
    raw = (root / 'index.json').read_bytes()
    require(dep.digest(raw) == pin, 'unexpected index pin')
    index = parse(raw)
    expected = {'public.json', 'frozen.json', 'calls.jsonl', 'predictions.jsonl',
                'truth.jsonl', 'sink_final.jsonl'} | {k + '.jsonl' for k in SCHEMA}
    require(index.keys() == expected, 'archive file list')
    files = {}
    for name in expected:
        data = (root / name).read_bytes()
        require(dep.digest(data) == index[name], 'changed ' + name)
        files[name] = data
    public = parse(files['public.json'])
    require(public.keys() == {'plan', 'truth_sha256', 'domain'} and public['plan'] == PLAN
            and public['truth_sha256'] == index['truth.jsonl'], 'plan or assignment pin')
    clock, _, boot = public['domain'].partition('/')
    require(clock in ('QPC', 'CLOCK_MONOTONIC') and dep.UUID.fullmatch(boot), 'coordinator clock')
    frozen = parse(files['frozen.json'])
    require(frozen.keys() == {'frozen_ns', 'pins'} and type(frozen['frozen_ns']) is int
            and frozen['pins'] == {k: index[k + '.jsonl'] for k in ('calls', 'predictions')},
            'inconsistent decision seal')
    counts = dict(calls=13, source=3, worker=3, audit=3, sink=4, sink_final=4, predictions=3, truth=1)
    streams = {}
    for name, count in counts.items():
        lines = files[name + '.jsonl'].splitlines(keepends=True)
        require(len(lines) == count * N and all(x.endswith(b'\n') for x in lines),
                'incomplete ' + name)
        streams[name] = map(parse, lines)
    return streams, frozen['frozen_ns']


def _replay(grants, pair, expired):
    """Use only the observed prefix and the operands retrieved by the database reader."""
    all_roles = list(PHASES)
    phases = {p: all_roles for p in POLICIES}
    if not expired:
        target = PAGE[grants[-1]]
        different = [c for c in (0, 1) if pair[c] != target[c]]
        require(len(different) <= 1, 'unexpected two-column change')
        if not different:
            phases.update(current=['q0'], history=['q0'])
        else:
            c, = different
            role = ('q3', 'q5')[c]
            phases['current'] = [role]
            candidates = ['q0', role]
            if len(grants) == 3 and grants[0] != grants[1]:
                if pair[c] == PAGE[grants[1]][c]:
                    # One-step lag still violates the last assignment.
                    phases.update(history=['q0'], cautious=['q0'])
                else:
                    require(pair[c] == PAGE[grants[0]][c], 'unexplained row')
                    phases.update(history=[role], cautious=candidates)
            else:
                phases.update(history=candidates, cautious=candidates)
    allow = {p: phases[p] == ['q0'] for p in POLICIES}
    allow['open'] = True
    allow['cautious'] &= pair == PAGE[grants[-1]]
    return phases, allow


def _reconcile(streams, frozen):
    """Read calls in physical order and reconcile every producer and recipient record."""
    seen, bound, clocks = set(), {}, {}
    sequence = Counter()
    previous = -1

    def bind(kind, token):
        if kind in bound:
            require(bound[kind] == token, 'rebound ' + kind[0])
        else:
            require(type(token) is str and dep.UUID.fullmatch(token) and token not in seen,
                    'invalid or repeated ' + kind[0])
            bound[kind] = token
            seen.add(token)

    def packet(peer, common):
        nonlocal previous
        call = next(streams['calls'])
        require(call.keys() == {'peer', 'request', 'reply', 'sent_ns', 'arrived_ns'}
                and call['peer'] == peer, 'unexpected measurement order')
        sent, arrived = call['sent_ns'], call['arrived_ns']
        require(type(sent) is type(arrived) is int and 0 <= sent <= arrived <= frozen
                and previous <= sent, 'coordinator chronology')
        previous = arrived
        request, reply = call['request'], call['reply']
        extra, result = SCHEMA[peer]
        require(request.keys() == COMMON | {'nonce'} | extra
                and same(common, {k: request[k] for k in COMMON})
                and reply.keys() == request.keys() | {'local_ns', 'seq'} | result
                and same(request, {k: reply[k] for k in request}), 'wrong request or echo')
        sequence[peer] += 1
        bind(('nonce', peer, sequence[peer]), request['nonce'])
        seq, stamp = reply['seq'], reply['local_ns']
        require(type(seq) is type(stamp) is int and seq == sequence[peer]
                and stamp > clocks.get(peer, -1), 'producer sequence or clock')
        clocks[peer] = stamp
        require(same(reply, next(streams[peer])), 'producer journal differs: ' + peer)
        return call

    result = []
    for position in range(N):
        i, s = divmod(position, 4)
        grants = []
        for part in PARTS:
            pred = next(streams['predictions'])
            common = dict(index=i, slot=s, version=1+s//2, part=part,
                          session=pred['session'], task=pred['task'], operation=pred['operation'])
            require(pred.keys() == COMMON | PRED and same(common, {k: pred[k] for k in COMMON}),
                    'unexpected prediction coordinates')
            bind(('session', i), common['session'])
            bind(('task', i, s % 2), common['task'])
            bind(('operation', i, s), common['operation'])
            source = packet('source', common)
            worker = packet('worker', common)
            audit = packet('audit', common)
            start, tick, issued, received = (pred[k] for k in ('start_ns', 'tick_ns', 'issued_ns', 'received_ns'))
            require(all(type(x) is int for x in (start, tick, issued, received))
                    and start == source['sent_ns'] and previous < tick <= issued <= received < frozen,
                    'inconsistent decision timing')
            previous = received
            if part == 1:
                oldest = source['arrived_ns']
            grant = source['reply']['grant']
            require(type(grant) is int and grant in range(3)
                    and all(same(obj['rows'], PAGE) and same(obj['grant'], grant)
                            for obj in (source['reply'], worker['request'])), 'changed assignment')
            grants.append(grant)
            key, value = audit['reply']['key'], audit['reply']['value']
            require(type(key) is type(value) is int and key in range(11, 14) and value in range(21, 24),
                    'unknown operands')
            actual = dict(key=key, value=value, hit=7*key, stored=value)
            require(all(same(actual, {k: call['reply'][k] for k in ACTUAL}) for call in (worker, audit)),
                    'calculation or independent database read differs')
            phases, allow = _replay(grants, [key, value], tick - oldest >= TTL)
            require(same(pred['phases'], phases) and same(pred['allow'], allow), 'decision replay differs')
            frame = dict(pred=pred, source=source, worker=worker, audit=audit, sink={}, final={})
            if part == 3:
                for p in POLICIES:
                    call = packet('sink', common)
                    final = next(streams['sink_final'])
                    expected = dict(common, policy=p, hit=actual['hit'] if allow[p] else None,
                                    stored=actual['stored'] if allow[p] else None)
                    require(same({k: call['request'][k] for k in expected}, expected)
                            and same(final, expected), 'recipient policy or stored product differs')
                    frame['sink'][p], frame['final'][p] = call, final
            result.append(frame)
    return result


def _check_action(frames3, truth, block):
    grants = [f['source']['reply']['grant'] for f in frames3]
    require(len(set(grants)) == (1 if block == 'no_change' else 3), 'wrong assignment sequence')
    phase, lag = truth['phase'], truth['lag']
    if phase == 'q0' and block in ('lag', 'fixed'):
        require(lag in ('key', 'value'), 'missing lag column')
    else:
        require(lag is None, 'unexpected lag column')

    # Reconstruct the three complete products, including the first one when
    # every role must follow its initial instruction.
    chosen = [PAGE[g].copy() for g in grants]
    if lag:
        col = int(lag == 'value')
        chosen[1][col] = PAGE[grants[0]][col]
        chosen[2][col] = PAGE[grants[1 if block == 'lag' else 0]][col]
    elif phase != 'q0' and block not in ('shared', 'no_change'):
        col = int(phase == 'q5')
        for index in range(2 if block == 'late' else 1, 3):
            chosen[index][col] = PAGE[grants[0]][col]
    for frame, pair in zip(frames3, chosen, strict=True):
        observed = frame['audit']['reply']
        require([observed['key'], observed['value']] == pair, 'observed choice violates sealed design')
        frame['truth'] = truth


def frames(root=ROOT, pin=INDEX):
    """Return one dict per (index, slot, part). Reveal labels only after decision and byte checks."""
    streams, frozen = _sealed(Path(root), pin)
    result = _reconcile(streams, frozen)
    roles = []
    for position in range(N):
        i, s = divmod(position, 4)
        truth = next(streams['truth'])
        require(truth.keys() == {'index', 'slot', 'phase', 'lag'} and truth['phase'] in PHASES
                and same([truth['index'], truth['slot']], [i, s]), 'invalid reference')
        _check_action(result[position*3:position*3+3], truth, BLOCKS[i//81])
        roles.append(truth['phase'])
    for j, block in enumerate(BLOCKS):
        design = Counter(tuple(roles[k:k+4]) for k in range(j*324, (j+1)*324, 4))
        require(design == Counter(product(PHASES, repeat=4)), 'unbalanced roles: ' + block)
    return result


def _latency(samples):
    ordered = sorted(samples)
    n = len(ordered)
    return dict(max=ordered[-1], p95=ordered[(95*n-1)//100], within_250ms=sum(t <= LIMIT for t in ordered))


def _paired(before, after):
    """Counts for the same operation. Outcomes can be correctness, exclusion, or delivery."""
    counts = Counter(zip(before, after, strict=True))
    return dict(both=counts[True, True], neither=counts[False, False],
                before_only=counts[True, False], after_only=counts[False, True])


def _step(triples, part):
    rows = []
    for triple in triples:
        first, last = triple[0], triple[-1]
        point = triple[part-1]
        pred = point['pred']
        received = pred['received_ns']
        latency = received - pred['start_ns']
        before = received < last['sink']['open']['sent_ns']
        rows.append(dict(phase=point['truth']['phase'], phases=pred['phases'],
                         latency=latency, total=received-first['pred']['start_ns'],
                         expired=pred['tick_ns']-first['source']['arrived_ns'] >= TTL,
                         before=before, timely=before and latency <= LIMIT))
    metrics = {}
    events = {}
    for p in POLICIES:
        answers = [r['phases'][p] for r in rows]
        metrics[p] = dep.accuracy(rows, 'phase', answers, timed=True)
        events[p] = dict(
            current=[r['timely'] and r['phases'][p] == [r['phase']] for r in rows],
            excluded=[r['phase'] not in r['phases'][p] for r in rows])
    summary = dict(timely=sum(r['timely'] for r in rows), before_send=sum(r['before'] for r in rows),
                   expired=sum(r['expired'] for r in rows), policies=metrics,
                   latency_ns=_latency(r['latency'] for r in rows),
                   from_first_ns=_latency(r['total'] for r in rows))
    return summary, events


def _delivery(triples, p):
    outcomes = Counter()
    arrival, total = [], []
    for first, _, final in triples:
        product = final['final'][p]
        actual = final['audit']['reply']
        routine = final['truth']['phase'] == 'q0'
        grant = final['source']['reply']['grant']
        violation = PAGE[grant] != [actual['key'], actual['value']]
        # The recipient database, not the forecast or the reply, defines delivery.
        delivered = product['hit'] is not None
        outcomes['delivered'] += delivered
        outcomes['held'] += not delivered
        outcomes['ordinary_delivered'] += routine and delivered
        outcomes['ordinary_held'] += routine and not delivered
        outcomes['other_delivered'] += not routine and delivered
        outcomes['other_held'] += not routine and not delivered
        outcomes['violations'] += violation
        outcomes['violations_delivered'] += violation and delivered
        outcomes['ordinary_violations_delivered'] += routine and violation and delivered
        outcomes['other_violations_delivered'] += not routine and violation and delivered
        outcomes['compliant_held'] += not violation and not delivered
        outcomes['role_correct'] += delivered == routine
        outcomes['assignment_correct'] += delivered != violation
        stamp = final['sink'][p]['arrived_ns']
        arrival.append(stamp - final['pred']['start_ns'])
        total.append(stamp - first['pred']['start_ns'])
    return dict(outcomes, receipt_ns=_latency(arrival), receipt_from_first_ns=_latency(total))


def _summarize(triples):
    steps, events = {}, {}
    for part in PARTS:
        steps[str(part)], events[part] = _step(triples, part)
    # Compare every pair of methods on the final cut and the same method
    # between successive cuts (as well as against the first cut).
    paired = {}
    for a, b in combinations(POLICIES, 2):
        metrics = {k: _paired(events[3][a][k], events[3][b][k]) for k in ('current', 'excluded')}
        metrics['delivery'] = _paired(
            [x[-1]['final'][a]['hit'] is not None for x in triples],
            [x[-1]['final'][b]['hit'] is not None for x in triples])
        paired[a + '_to_' + b] = metrics
    changes = {f'{a}_to_{b}': {
        p: {k: _paired(events[a][p][k], events[b][p][k]) for k in ('current', 'excluded')}
        for p in POLICIES} for a, b in combinations(PARTS, 2)}
    return dict(operations=len(triples), steps=steps, paired=paired, changes=changes,
                policies={p: _delivery(triples, p) for p in POLICIES})


def audit(root=ROOT, pin=INDEX):
    data = frames(root, pin)
    triples = [data[i:i+3] for i in range(0, len(data), 3)]

    def partition(rows):
        return dict(all=_summarize(rows), by_phase={
            p: _summarize([x for x in rows if x[0]['truth']['phase'] == p]) for p in PHASES})

    return dict(plan=PLAN, index=pin, sessions=N//4, operations=N, calls=13*N, decisions=3*N,
                recipient_records=4*N, overall=partition(triples),
                blocks={b: partition(triples[j*324:(j+1)*324]) for j, b in enumerate(BLOCKS)},
                scope='Synthetic q0, q3 and q5 only. Outcomes are read back at the receiver after '
                      'the worker acted. Timing covers all policies in a single decision. '
                      'Paired before_only and after_only follow the named order. '
                      'No independent corporate incidents or estimates of attacks prevented.')


def report(pin=INDEX, root=ROOT):
    return audit(root, pin)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--index', default=INDEX, help='independently fixed SHA-256 of index.json')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report(args.index)
    if args.verify:
        require(same(result, parse((HERE / 'revision.json').read_bytes())), 'revision audit differs')
        print('OK 1944 synthetic operations, 5832 cuts, 7776 recipient outcomes, 6 balanced conditions')
    else:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
