"""Are the compared policies identical by construction? (article 3)

Evidence kind: a computed model for the enumeration (the audited functions are
called on synthetic inputs built here) and a recount of old journals for the
replay on the recorded inputs of the two series. No experiment is run and no
service is contacted; nothing is written outside this directory.

Scope. The enumeration is a full product over a DECLARED grid of features
(414 720 inputs), not over the whole space of admissible inputs. A second
enumeration with another builder and a wider grid, a mutation search and edge
probes are in crosscheck/ (grid.py, fuzz.py, edges.py).

Pair A (series contrast26): the policy by estimated phase and history
    contrast26.run.estimate(policy='phase')  ->  monitor.estimate + choice.pick('PI_phase')
against the direct rule
    contrast26.run.estimate(policy='observable')  ->  operation_control.direct
Pair B (series reservation): monitor.action('linked') against monitor.action('direct').

Usage (from this directory):
    python -B identity.py            # the whole declared grid, prints a summary
    python -B identity.py --write    # also writes identity.json
"""
import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sys
from uuid import UUID

sys.dont_write_bytecode = True      # never leave caches in the audited folders

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOOP = Path('analyses') / 'article_chain_20261221' / 'closed_loop'

ZONES = ('edge', 'store', 'local', 'other')
FIELDS = (('items',), ('access',), ('channel',), ('content',), ('items', 'access'))
ENTRIES = (None, (), ('entry',), ('sample',))
ACCESS = (None, True, False)
SECONDARY = ('none', 'find', 'retain', 'unused', 'both', 'stored_other')
GRANTS = ('absent', 'same', 'other')
BOXES = ('same', 'other')
HISTORIES = ('es', 'se')
REFRESH = ((), ('s',), ('e',))
SEEDS = (0, 1, 7, 12345, 2**30 - 1)


def uid(n):
    return UUID(int=(n << 64) | 0xA5A5, version=4).hex


WHO = dict(session=uid(1), task=uid(2), operation=uid(3))
TARGET, OTHER, THIRD, CHANNEL = uid(4), uid(5), uid(6), uid(7)
TICK = 7000


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def service_record(src, dst, fields, channel, entries, access, secondary):
    """One application-level record of the kind produced by fixture.service_record."""
    op = WHO['operation']
    ch = CHANNEL if channel else None
    route = dict(id=op, src=src, dst=dst, channel=ch)
    parts = None
    if secondary != 'none':
        key, body = digest('entry'), digest(digest(op + '/sample'))
        use = dict(id=op, part=1, query_digest=None, matches=None, stored_digest=None, object_id=None, used_ns=40)
        if secondary in ('find', 'both'):
            use.update(query_digest=key, matches=[digest(op + '/sample')])
        if secondary in ('retain', 'both'):
            use.update(stored_digest=body, object_id='copy')
        if secondary == 'stored_other':
            use.update(stored_digest=digest('different copy'), object_id='copy')
        parts = [dict(id=op, part=1, returned_ns=30, key_digest=key, body_digest=body), use]
    return dict(request=dict(route, fields=list(fields)),
                reply=dict(route, items=None if entries is None else list(entries), access=access),
                opened=10, start=20, cut=100, secondary=parts)


def records(grant, box, history, refresh, service):
    """The three messages visible at the decision tick, as monitor.view returns them."""
    def row(n, peer, kind, answer):
        ticket = 'ticket-%d' % n
        return dict(sent=1000 * (2 * n - 1), arrived=2000 * n, peer=peer, ticket=ticket,
                    reply=dict(kind=kind, identity=WHO, ticket=ticket, answer=answer))
    wanted = {'absent': None, 'same': TARGET, 'other': OTHER}[grant]
    first = dict(service=service, version=1, latency=1000, target=TARGET,
                 history=[['use', history[0], 200], ['advertise', history[1], 200]],
                 refresh=[[flag, 200] for flag in refresh])
    return [row(1, 'source', 'next', dict(grant=wanted)),
            row(2, 'service', 'prepare', first),
            row(3, 'recorder', 'reserve', dict(count=0, box=TARGET if box == 'same' else THIRD))]


def stored_flag(service):
    parts = service['secondary']
    return bool(parts and parts[1]['stored_digest'] is not None)


def load_audited(root=ROOT):
    """Import the audited modules read-only (no bytecode, nothing executed on a stand)."""
    base = str(Path(root) / LOOP)
    if base not in sys.path:
        sys.path.insert(0, base)
    from contrast26 import run
    from reservation import monitor
    import operation_control
    return run, monitor, operation_control


def call(fn, *args):
    try:
        return fn(*args)
    except Exception as exc:          # the audited rule has no guard of its own
        return 'raises:' + type(exc).__name__


def predicted_phase_action(state, code, history):
    """Closed form read from choice.py and hypotheses_v3.py (six-state activity table)."""
    if state != 'different' or code is None:
        return 'a0'
    used, advertised = history
    dep = {'q1': advertised, 'q2': advertised, 'q3': advertised, 'q4': None, 'q5': used}[code]
    return {'e': 'aE', 's': 'aS', None: 'a0'}[dep]


def predicted_direct_action(state, fields, stored, history):
    """Closed form read from operation_control.direct."""
    if state != 'different' or tuple(fields) == ('channel',):
        return 'a0'
    used, advertised = history
    return {'e': 'aE', 's': 'aS'}[used if stored else advertised]


def describe(monitor, recs):
    """Semantic description of one input through the audited observer."""
    try:
        state, keep, facts, _ = monitor.check_inputs(WHO, recs, TICK)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None
    answer = monitor.estimate(WHO, recs, TICK)
    return dict(state=state, keep=keep, facts=facts, valid=answer['valid'], code=answer['mechanism'],
                phases=answer['phases'], answer=answer)


def enumerate_domain(root=ROOT, seeds=SEEDS, zones=ZONES, fields_grid=FIELDS, entries_grid=ENTRIES,
                     access_grid=ACCESS, secondary_grid=SECONDARY):
    run, monitor, operation_control = load_audited(root)
    services = [service_record(*combo) for combo in
                product(zones, zones, fields_grid, (False, True), entries_grid, access_grid, secondary_grid)]
    total = Counter()
    pair_a = Counter()
    pair_b = Counter()
    differences_a, differences_b = Counter(), Counter()
    conditions = Counter()
    table = {}
    valid_services = Counter()
    for service in services:
        fields = tuple(service['request']['fields'])
        stored = stored_flag(service)
        for grant, box, history, refresh in product(GRANTS, BOXES, HISTORIES, REFRESH):
            recs = records(grant, box, history, refresh, service)
            total['inputs'] += 1
            info = describe(monitor, recs)
            if info is None:
                total['rejected_by_input_check'] += 1
                continue
            total['accepted_by_input_check'] += 1
            phase = call(run.estimate, WHO, ('phase', seeds[0], recs), TICK)
            direct = call(run.estimate, WHO, ('observable', seeds[0], recs), TICK)
            phase = phase if isinstance(phase, str) else phase['selected']
            direct = direct if isinstance(direct, str) else direct['selected']
            linked = call(monitor.action, 'linked', WHO, recs, TICK, info['answer'], seeds[0])
            forecast = call(monitor.action, 'direct', WHO, recs, TICK, info['answer'], seeds[0])
            zone = 'estimator_valid' if info['valid'] else 'estimator_abstains'
            total[zone] += 1
            pair_a[zone, phase == direct] += 1
            pair_b[zone, linked == forecast] += 1
            if phase != direct:
                differences_a[zone, info['state'], '+'.join(fields), service['secondary'] and 'secondary' or 'no_secondary',
                              'stored' if stored else 'not_stored', phase, direct] += 1
            if linked != forecast:
                differences_b[zone, info['state'], str(info['keep']), linked, forecast] += 1
            if info['valid']:
                code = info['code']
                valid_services[code, service['request']['src'], service['request']['dst'], '+'.join(fields)] += 1
                conditions['checked'] += 1
                conditions['channel_iff_q4'] += (fields == ('channel',)) == (code == 'q4')
                conditions['stored_iff_q5'] += stored == (code == 'q5')
                conditions['phase_closed_form'] += phase == predicted_phase_action(info['state'], code, history)
                conditions['direct_closed_form'] += direct == predicted_direct_action(info['state'], fields, stored, history)
                conditions['linked_closed_form'] += linked == (
                    {'e': 'aE', 's': 'aS', None: 'a0'}[info['keep']] if info['state'] == 'different' else 'a0')
                cell = table.setdefault((info['state'], code, history), set())
                cell.add((phase, direct))
                if info['state'] == 'different':
                    # Only the rule with the phase takes a seed (the direct rule has no such argument),
                    # so this check covers that branch only; both rules are probed in crosscheck/fuzz.py.
                    for seed in seeds[1:]:
                        other = run.estimate(WHO, ('phase', seed, recs), TICK)['selected']
                        conditions['seed_checks'] += 1
                        conditions['seed_same'] += other == phase
                    # The mechanism number inside the linked policy: substitute every label.
                    # This count cannot fail: 'linked' reads only "'q0' in phases" and the dependency
                    # (reservation/monitor.py), and the substituted list never contains q0. It follows
                    # from the code and is not an empirical check.
                    for q in monitor.PHASES[1:]:
                        swapped = dict(info['answer'], phases=[q], mechanism=q)
                        conditions['linked_label_checks'] += 1
                        conditions['linked_label_same'] += monitor.action('linked', WHO, recs, TICK, swapped, seeds[0]) == linked
    return dict(
        grid=dict(zones=len(zones) ** 2, fields=len(fields_grid), channel=2, entries=len(entries_grid),
                  access=len(access_grid), secondary=len(secondary_grid), services=len(services),
                  grant=len(GRANTS), box=len(BOXES), history=len(HISTORIES), refresh=len(REFRESH)),
        totals=dict(total),
        pair_phase_vs_direct_rule={'%s/%s' % (z, 'same' if s else 'different'): n for (z, s), n in sorted(pair_a.items())},
        pair_linked_vs_forecast_rule={'%s/%s' % (z, 'same' if s else 'different'): n for (z, s), n in sorted(pair_b.items())},
        differences_phase_vs_direct_rule=[dict(zip(('zone', 'state', 'fields', 'secondary', 'stored', 'phase_policy', 'direct_rule'), k), inputs=n)
                                          for k, n in sorted(differences_a.items())],
        differences_linked_vs_forecast_rule=[dict(zip(('zone', 'state', 'keep', 'linked', 'forecast_rule'), k), inputs=n)
                                             for k, n in sorted(differences_b.items())],
        conditions=dict(conditions),
        decision_table=[dict(state=s, code=c, history=h, actions=sorted(map(list, v)))
                        for (s, c, h), v in sorted(table.items())],
        valid_service_classes=[dict(code=c, src=a, dst=b, fields=f, inputs=n)
                               for (c, a, b, f), n in sorted(valid_services.items())])


def replay(root, series):
    """Both rules on the inputs that the series plan actually produced (all arms)."""
    run, monitor, operation_control = load_audited(root)
    folder = Path(root) / LOOP / series / 'observed'
    with open(folder / 'calls.jsonl', 'rb') as f:
        calls = [json.loads(line) for line in f]
    with open(folder / 'issued.jsonl', 'rb') as f:
        issued = [json.loads(line) for line in f]
    out = Counter()
    cells = set()
    for i in range(len(calls) // 14):
        order, first, receipt = calls[14 * i:14 * i + 3]
        who = order['reply']['identity']
        seed = order['reply']['answer']['seed']
        tick = issued[2 * i]['tick']
        recs = monitor.view(order, first, receipt)
        answer = monitor.estimate(who, recs, tick)
        state, keep, facts, service = monitor.check_inputs(who, recs, tick)
        phase = monitor.action('phase', who, recs, tick, answer, seed)
        direct = operation_control.direct(recs, tick)
        linked = monitor.action('linked', who, recs, tick, answer, seed)
        forecast = monitor.action('direct', who, recs, tick, answer, seed)
        out['inputs'] += 1
        out['estimator_valid'] += answer['valid']
        out['phase_equals_direct_rule'] += phase == direct
        out['linked_equals_forecast_rule'] += linked == forecast
        out['phase_equals_linked'] += phase == linked
        out['phase_changes'] += phase != 'a0'
        out['linked_changes'] += linked != 'a0'
        cells.add((state, answer['mechanism'], facts, str(keep)))
    return dict(out, semantic_cells=len(cells),
                states=sorted({c[0] for c in cells}), codes=sorted({c[1] for c in cells}))


def build(root=ROOT):
    domain = enumerate_domain(root)
    valid_cells = len({(r['state'], r['code'], r['history']) for r in domain['decision_table']}) * len(REFRESH)
    return dict(evidence_kind='code reading and computed model; no measurement',
                domain=domain, valid_semantic_cells=valid_cells,
                replay={name: replay(root, name) for name in ('contrast26', 'reservation')})


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', default=str(ROOT))
    p.add_argument('--write', action='store_true')
    args = p.parse_args(argv)
    result = build(Path(args.root))
    if args.write:
        with open(HERE / 'identity.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    d = result['domain']
    print('grid', d['grid'])
    print('totals', d['totals'])
    print('phase policy vs direct rule', d['pair_phase_vs_direct_rule'])
    print('linked vs forecast rule   ', d['pair_linked_vs_forecast_rule'])
    print('conditions', d['conditions'])
    for row in d['differences_phase_vs_direct_rule']:
        print('  A differs', row)
    for row in d['differences_linked_vs_forecast_rule']:
        print('  B differs', row)
    for row in d['decision_table']:
        if row['state'] == 'different':
            print('  table', row)
    print('valid semantic cells', result['valid_semantic_cells'])
    print('replay', result['replay'])
    return result


if __name__ == '__main__':
    main()
