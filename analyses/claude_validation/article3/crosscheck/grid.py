"""Second enumeration of the inputs of the two pairs of rules on a wider declared grid (article 3).

Evidence kind: code reading and a computed model; no measurement. The audited
functions are called read-only on synthetic inputs (see inputs.py).

Grid: 5 source zones x 5 destination zones x channel 2 x 7 field sets x 4 item
lists x 3 access values x 3 kinds of reply route x 11 variants of the secondary
record = 138 600 service records; each is crossed with 4 states of the
instruction, 2 histories and 3 refresh records: 3 326 400 inputs. It is a full
product over a DECLARED grid of features, not the whole space of admissible
inputs.

For every input the program records
  pair A  contrast26.run.estimate: policy 'phase' against policy 'observable' (direct rule);
  pair B  reservation.monitor.action: 'linked' against 'direct';
  whether the derived coincidence condition (inputs.Audited.in_excluded_set) predicts pair A.

Usage (from the article directory):
    python -B crosscheck/grid.py                   # reduced grid (184 320 inputs), about half a minute
    python -B crosscheck/grid.py --full            # 3 326 400 inputs, about 10-15 minutes
    python -B crosscheck/grid.py --full --write    # also writes crosscheck/grid.json (full and reduced results)
"""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs as I  # noqa: E402

SEED = 12345
FULL = dict(zones=I.ZONES, fields=I.FIELDS, items=I.ITEMS, access=I.ACCESS, routes=I.ROUTES, secondary=I.SECONDARY)
REDUCED = dict(zones=('edge', 'store', 'local', 'other'), fields=(['items'], ['access'], ['channel'], ['content']),
               items=(None, ['entry'], ['sample']), access=(None, True), routes=('same', 'dst'),
               secondary=('null', 'find', 'retain', 'retain-wrongdigest', 'swapped'))


def enumerate_grid(grid, audited=None):
    a = audited or I.Audited()
    c = Counter()
    by_state = Counter()
    by_mechanism = Counter()
    raised = Counter()
    classes = set()
    single_services = set()
    examples = []
    for src, dst, ch, fi, it, ac, ro, se in product(grid['zones'], grid['zones'], (None, I.CH),
                                                     range(len(grid['fields'])), range(len(grid['items'])),
                                                     grid['access'], grid['routes'], grid['secondary']):
        svc = I.service(src, dst, ch, grid['fields'][fi], grid['items'][it], ac, ro, se)
        c['service_records'] += 1
        for st, hi, rf in product(I.STATES, I.HISTORIES, I.REFRESH):
            recs = I.records(st, hi, rf, svc)
            c['inputs'] += 1
            admissible = a.admissible(recs, I.TICK) is not None
            c['admissible'] += admissible
            p = a.arm('phase', recs, I.TICK, SEED)
            o = a.arm('observable', recs, I.TICK, SEED)
            same = p[0] == o[0]
            c['condition_predicts_pair_A'] += (not same) == a.in_excluded_set(recs, I.TICK)
            valid, linked, forecast = a.reservation_pair(recs, I.TICK, SEED)
            if p[1] is True:
                must = valid is True
                c['single'] += 1
                c['single_A_same'] += same
                c['single_A_different'] += not same
                c['single_B_same'] += linked == forecast
                c['single_B_different'] += linked != forecast
                c['single_estimator_agrees_in_both_pairs'] += must
                by_mechanism[p[2]] += 1
                channel, stored = I.features(svc)
                c['channel_iff_q4'] += channel == (p[2] == 'q4')
                c['stored_iff_q5'] += stored == (p[2] == 'q5')
                classes.add((p[2], src, dst))
                single_services.add((src, dst, ch is not None, fi, it, ac, ro, se))
            elif admissible:
                c['abstained'] += 1
                if o[0].startswith('raises:'):
                    c['abstained_A_direct_rule_raised'] += 1
                    raised[o[0][7:] + ' / secondary ' + se] += 1
                elif same:
                    c['abstained_A_same'] += 1
                else:
                    c['abstained_A_different'] += 1
                    by_state['%s: phase %s, direct rule %s' % (st, p[0], o[0])] += 1
                    if len(examples) < 3:
                        examples.append(dict(src=src, dst=dst, channel=ch is not None, fields=grid['fields'][fi],
                                             items=grid['items'][it], access=ac, route=ro, secondary=se,
                                             state=st, history=hi, refresh=rf, phase=p[0], direct_rule=o[0]))
                c['abstained_B_same'] += linked == forecast
                c['abstained_B_different'] += linked != forecast
            else:
                c['rejected_by_input_check'] += 1
                c['rejected_both_keep'] += p[0] == o[0] == 'a0'
    return dict(
        grid=dict(zones=list(grid['zones']), fields=[list(f) for f in grid['fields']],
                  items=[None if i is None else list(i) for i in grid['items']], access=list(grid['access']),
                  routes=list(grid['routes']), secondary=list(grid['secondary']), states=list(I.STATES),
                  histories=list(I.HISTORIES), refresh=list(I.REFRESH), seed=SEED),
        counts=dict(sorted(c.items())),
        abstained_A_different_by_state=dict(sorted(by_state.items())),
        abstained_A_direct_rule_raised=dict(sorted(raised.items())),
        single_inputs_by_mechanism=dict(sorted(by_mechanism.items())),
        single_service_records=len(single_services),
        accepted_classes=[list(k) for k in sorted(classes)], accepted_classes_count=len(classes),
        examples_of_difference=examples)


def build(full=False, audited=None):
    out = dict(evidence_kind='code reading and computed model; no measurement',
               reduced=enumerate_grid(REDUCED, audited))
    if full:
        started = time.time()
        out['full'] = enumerate_grid(FULL, audited)
        out['full_seconds'] = round(time.time() - started)
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--full', action='store_true', help='the whole grid of 3 326 400 inputs')
    p.add_argument('--write', action='store_true', help='write grid.json next to this file (requires --full)')
    args = p.parse_args(argv)
    if args.write and not args.full:
        p.error('--write stores both results and therefore needs --full')
    result = build(args.full)
    if args.write:
        with open(HERE / 'grid.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    for name in ('reduced', 'full'):
        if name in result:
            r = result[name]
            print(name, r['counts'])
            print(' ', r['abstained_A_different_by_state'], r['abstained_A_direct_rule_raised'])
            print('  classes', r['accepted_classes_count'], 'single service records', r['single_service_records'],
                  r['single_inputs_by_mechanism'])
    return result


if __name__ == '__main__':
    main()
