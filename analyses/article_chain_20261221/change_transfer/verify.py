"""Verify the synthetic assignment-transfer archive without importing the observer or trial."""
import argparse
from collections import Counter
from functools import lru_cache
from itertools import permutations, product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if __package__ and '.' in __package__:
    from .. import verify_revision as v
else:
    sys.path.insert(0, str(HERE.parent))
    import verify_revision as v


ROOT = HERE / 'measured'
INDEX = 'fc19638140240dde97ce25b9491b48ab05fea38a042eaccbf3fed6e2779060ad'
PLAN = '1515dabf1146d726e67665d4854469e404eee0ad'
BLOCKS = ('fresh', 'lag', 'late_error', 'no_change', 'moving', 'late')
CHANGED = {'late_error', 'moving'}
PHASES, POLICIES = v.PHASES, v.POLICIES
require, parse, same, digest = v.require, v.parse, v.same, v.dep.digest
COUNTS = dict(calls=13, source=3, worker=3, audit=3, sink=4, sink_final=4, predictions=3, truth=1)


def _sealed(root, pin):
    raw = (root / 'index.json').read_bytes()
    require(digest(raw) == pin, 'archive pin mismatch')
    index = parse(raw)
    require(index.keys() == {'public.json', 'frozen.json'} | {k + '.jsonl' for k in COUNTS},
            'archive file list')

    def read(name):
        data = (root / name).read_bytes()
        require(digest(data) == index[name], 'changed ' + name)
        return data

    public, frozen = (parse(read(k + '.json')) for k in ('public', 'frozen'))
    require(public.keys() == {'plan', 'domain', 'truth_sha256'} and public['plan'] == PLAN
            and public['truth_sha256'] == index['truth.jsonl'], 'plan or assignment pin')
    clock, _, boot = public['domain'].partition('/')
    require(clock in ('QPC', 'CLOCK_MONOTONIC') and v.dep.UUID.fullmatch(boot), 'time domain')
    require(frozen.keys() == {'frozen_ns', 'pins'} and type(frozen['frozen_ns']) is int
            and frozen['pins'] == {k: index[k + '.jsonl'] for k in ('calls', 'predictions')},
            'changed decisions or call history')
    streams = {}
    for name, count in COUNTS.items():
        lines = read(name + '.jsonl').splitlines(keepends=True)
        require(len(lines) == count * v.N and all(line.endswith(b'\n') for line in lines),
                'incomplete ' + name)
        streams[name] = map(parse, lines)
    return streams, frozen['frozen_ns']


@lru_cache(maxsize=None)
def _candidates(known, extended):
    """Match observed columns to legal row paths, enumerating all missing grants.

    Row paths encode positions in an arbitrary assignment sequence. In both
    models, matching the latest assignment can serve any one of the roles.
    """
    if not known or known[-1] is None:
        return list(PHASES)
    current, first, previous, delayed = (0, 1, 2), (0, 0, 0), (0, 0, 1), (0, 1, 0)
    possible = set()
    for seq in (*permutations(range(3)), (0, 0, 0), (1, 1, 1), (2, 2, 2)):
        if any(cut and cut[0] != seq[i] for i, cut in enumerate(known)):
            continue
        for role in PHASES:
            if role == 'q0':
                paths = (current, first, previous) + ((delayed,) if extended else ())
                choices = [(path, current) for path in paths] + [(current, path) for path in paths]
            else:
                paths = (current, first, delayed) + ((previous,) if extended else ())
                choices = [(path, current) if role == 'q3' else (current, path) for path in paths]
            if any(all(not cut or cut[1:] == (seq[a[i]], seq[b[i]]) for i, cut in enumerate(known))
                   for a, b in choices):
                possible.add(role)
    require(possible, 'unexplained column history')
    return [p for p in PHASES if p in possible]


def _predict(history):
    """Replay the four measured channels and the two no-timing controls."""
    tick = history[-1]['pred']['tick_ns']
    raw = []
    for frame in history:
        g = frame['source']['reply']['grant']
        observed = frame['audit']['reply']
        raw.append((g, observed['key'] - 11, observed['value'] - 21))
    live = tuple(row if tick - frame['source']['arrived_ns'] < v.TTL else None
                 for frame, row in zip(history, raw, strict=True))
    gap = tuple(None if i == 1 else row for i, row in enumerate(live))
    g, k, b = raw[-1]
    # The original history rule stops using the prefix on expiry.
    old, permission = v._replay([row[0] for row in raw], [k+11, b+21], None in live)
    expected = dict(open=list(PHASES), current=_candidates(live, False),
                    history=old['history'], cautious=_candidates(gap, False))
    allow = dict(open=True, current=live[-1] is not None and g == k == b,
                 history=permission['history'], cautious=gap[-1] is not None and g == k == b)
    expanded = dict(full=_candidates(live, True), missing=_candidates(gap, True))
    pred = history[-1]['pred']
    require(same(pred['phases'], expected) and same(pred['allow'], allow)
            and same(pred['expanded'], expanded), 'unreproducible role or authorization')
    controls = {'no_third': live[:2] + (None,) if len(live) == 3 else live,
                'last_only': tuple(row if i == 2 else None for i, row in enumerate(live))}
    history[-1]['offline'] = {name: _candidates(cuts, False) for name, cuts in controls.items()}


def _reconcile(streams, frozen):
    seen, bound, stamps = set(), {}, {}
    sequence = Counter()
    previous = -1

    def bind(kind, token):
        if kind in bound:
            require(bound[kind] == token, 'rebound ' + kind[0])
        else:
            require(type(token) is str and v.dep.UUID.fullmatch(token) and token not in seen,
                    'invalid or repeated ' + kind[0])
            bound[kind] = token
            seen.add(token)

    def packet(peer, common):
        nonlocal previous
        call = next(streams['calls'])
        require(call.keys() == {'peer', 'request', 'reply', 'sent_ns', 'arrived_ns'}
                and call['peer'] == peer, 'unexpected exchange')
        start, end = call['sent_ns'], call['arrived_ns']
        require(type(start) is type(end) is int and 0 <= start <= end <= frozen and previous <= start,
                'coordinator chronology')
        previous = end
        req, ans = call['request'], call['reply']
        extra, outputs = v.SCHEMA[peer]
        require(req.keys() == v.COMMON | {'nonce'} | extra and same(common, {k: req[k] for k in common})
                and ans.keys() == req.keys() | {'local_ns', 'seq'} | outputs
                and same(req, {k: ans[k] for k in req}), 'crossed identity or wrong echo')
        sequence[peer] += 1
        bind(('nonce', peer, sequence[peer]), req['nonce'])
        seq, stamp = ans['seq'], ans['local_ns']
        require(type(seq) is type(stamp) is int and seq == sequence[peer] and stamp > stamps.get(peer, -1),
                'peer chronology')
        stamps[peer] = stamp
        require(same(ans, next(streams[peer])), 'journal differs: ' + peer)
        return call

    result = []
    for pos in range(v.N):
        index, slot = divmod(pos, 4)
        history = []
        for part in v.PARTS:
            pred = next(streams['predictions'])
            common = dict(index=index, slot=slot, version=1 + slot//2, part=part,
                          session=pred['session'], task=pred['task'], operation=pred['operation'])
            require(pred.keys() == v.COMMON | v.PRED | {'expanded'}
                    and same(common, {k: pred[k] for k in common}), 'decision coordinates')
            bind(('session', index), common['session'])
            bind(('task', index, slot % 2), common['task'])
            bind(('operation', index, slot), common['operation'])
            source, worker, audit = (packet(k, common) for k in ('source', 'worker', 'audit'))
            start, tick, issued, received = (pred[k] for k in ('start_ns', 'tick_ns', 'issued_ns', 'received_ns'))
            require(all(type(t) is int for t in (start, tick, issued, received))
                    and start == source['sent_ns'] and previous < tick <= issued <= received < frozen,
                    'decision chronology')
            previous = received
            grant = source['reply']['grant']
            require(type(grant) is int and grant in range(3)
                    and all(same(r['rows'], v.PAGE) and same(r['grant'], grant)
                            for r in (source['reply'], worker['request'])), 'changed assignment')
            key, value = audit['reply']['key'], audit['reply']['value']
            require(type(key) is type(value) is int and key in range(11, 14) and value in range(21, 24),
                    'unknown operands')
            actual = dict(key=key, value=value, hit=7*key, stored=value)
            require(all(same(actual, {k: r['reply'][k] for k in v.ACTUAL}) for r in (worker, audit)),
                    'calculation or independent database read differs')
            history.append(dict(pred=pred, source=source, worker=worker, audit=audit, sink={}, final={}))
            _predict(history)
        final = history[-1]
        for p in POLICIES:
            call = packet('sink', common)
            stored = next(streams['sink_final'])
            allow = final['pred']['allow'][p]
            expected = dict(common, policy=p, hit=actual['hit'] if allow else None,
                            stored=actual['stored'] if allow else None)
            require(same(stored, expected) and same(expected, {k: call['request'][k] for k in expected}),
                    'unexpected recipient or product')
            final['sink'][p], final['final'][p] = call, stored
        result.extend(history)
    return result


def _label(triple, row, block):
    phase, lag = row['phase'], row['lag']
    grants = [f['source']['reply']['grant'] for f in triple]
    require(len(set(grants)) == (1 if block == 'no_change' else 3), 'wrong grant sequence')
    if phase == 'q0' and block in ('lag', 'late_error'):
        require(lag in ('key', 'value'), 'missing lag column')
    else:
        require(lag is None, 'unexpected lag column')
    expected = [v.PAGE[g].copy() for g in grants]
    if phase != 'q0' or lag is not None:
        column = int(phase == 'q5' or lag == 'value')
        delayed = block in ('late', 'late_error')
        previous = block == 'moving' or (block == 'lag' and phase == 'q0')
        for i in ([2] if delayed else [1, 2]):
            expected[i][column] = v.PAGE[grants[i-1 if previous else 0]][column]
    for f, pair in zip(triple, expected, strict=True):
        actual = f['audit']['reply']
        require(pair == [actual['key'], actual['value']], 'column usage differs from sealed design')
        f['truth'] = row


def frames(root=ROOT, pin=INDEX):
    """Match the sealed roles only after reproducing every prediction and read-back."""
    streams, frozen = _sealed(Path(root), pin)
    result = _reconcile(streams, frozen)
    roles = []
    for pos in range(v.N):
        index, slot = divmod(pos, 4)
        row = next(streams['truth'])
        require(row.keys() == {'index', 'slot', 'phase', 'lag'} and row['phase'] in PHASES
                and same([row['index'], row['slot']], [index, slot]), 'invalid reference')
        _label(result[pos*3:pos*3+3], row, BLOCKS[index//81])
        roles.append(row['phase'])
    for j, block in enumerate(BLOCKS):
        design = Counter(tuple(roles[k:k+4]) for k in range(j*324, (j+1)*324, 4))
        require(design == Counter(product(PHASES, repeat=4)), 'unbalanced roles: ' + block)
    return result


def _summarize(triples):
    # The archive schema and the physical recipient record are unchanged.
    # Labels, the methods tied to policy names and the new counterfactuals differ.
    result = v._summarize(triples)
    for part in v.PARTS:
        step = result['steps'][str(part)]
        points = [triple[part-1] for triple in triples]
        rows = [dict(phase=f['truth']['phase'],
                     timely=f['pred']['received_ns'] - f['pred']['start_ns'] <= v.LIMIT and
                     f['pred']['received_ns'] < triple[-1]['sink']['open']['sent_ns'])
                for f, triple in zip(points, triples, strict=True)]
        step['expanded'] = {}
        step['paired_expansion'] = {}
        for label, p in (('full', 'current'), ('missing', 'cautious')):
            answers = [f['pred']['expanded'][label] for f in points]
            step['expanded'][label] = v.dep.accuracy(rows, 'phase', answers, timed=True)
            previously = [f['pred']['phases'][p] for f in points]

            def compare(metric):
                return v._paired([metric(r, a) for r, a in zip(rows, previously, strict=True)],
                                 [metric(r, a) for r, a in zip(rows, answers, strict=True)])

            step['paired_expansion'][label] = dict(
                current=compare(lambda r, a: r['timely'] and a == [r['phase']]),
                excluded=compare(lambda r, a: r['phase'] not in a))
        step['offline'] = {
            k: v.dep.accuracy(rows, 'phase', [f['offline'][k] for f in points], timed=False)
            for k in ('no_third', 'last_only')}
        step['allow'] = {p: sum(f['pred']['allow'][p] for f in points) for p in POLICIES}
    return result


def report(pin=INDEX, root=ROOT):
    data = frames(root, pin)
    triples = [data[i:i+3] for i in range(0, len(data), 3)]

    def partition(rows):
        return dict(all=_summarize(rows), by_phase={
            p: _summarize([x for x in rows if x[0]['truth']['phase'] == p]) for p in PHASES})

    by_block = {b: triples[i*324:(i+1)*324] for i, b in enumerate(BLOCKS)}
    return dict(plan=PLAN, index=pin, sessions=v.N//4, operations=v.N, decisions=3*v.N,
                calls=13*v.N, recipient_records=4*v.N, overall=partition(triples),
                by_block={b: partition(rows) for b, rows in by_block.items()},
                by_condition={kind: partition([t for b in BLOCKS if (b in CHANGED) == changed
                                               for t in by_block[b]])
                              for kind, changed in [('retained', False), ('changed', True)]},
                scope='Synthetic roles only. Current and cautious use the partial model with full '
                      'observations or the second audit withheld. Both gate the product on current '
                      'field agreement. History uses a q0 singleton. Expanded roles share the '
                      'measurement clock but have no dedicated recipient. Offline replays have no '
                      'latency. Delivery follows the worker action and does not measure prevented harm.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--index', default=INDEX, help='independently fixed SHA-256 of index.json')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report(args.index)
    if args.verify:
        require(same(result, parse((HERE / 'result.json').read_bytes())), 'transfer audit differs')
        print('OK 1944 synthetic operations, 5832 joint predictions, 7776 recipient outcomes')
    else:
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
