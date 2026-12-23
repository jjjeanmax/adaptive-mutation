"""Edge probes inside the area where the estimator answers, absent from the grid of ../identity.py (article 3).

Evidence kind: code reading and a computed model; no measurement. The audited
functions are called read-only on synthetic inputs (see inputs.py). Adapted copy
of the script of the cross-check (blind verifier, 22 December 2026).

Every probe changes one accepted service record in a way that the estimator
still accepts, and is crossed with 4 states of the instruction, 2 histories and
3 refresh records. For each input the program records whether the estimator
returned one mechanism and whether the two rules of pair A chose the same action.

Usage (from the article directory):
    python -B crosscheck/edges.py            # print a summary, about a second
    python -B crosscheck/edges.py --write    # also writes crosscheck/edges.json
"""
import argparse
from collections import Counter
import copy
from itertools import product
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs as I  # noqa: E402

SEED = 11


def probes():
    """(name, service record, change of the history, change of the refresh record)."""
    out = []
    for code, spec in I.BASE.items():
        base = I.service(*spec)
        if code in ('q1', 'q2', 'q4'):
            for falsy in ([], {}, 0, '', False):
                out.append(('falsy secondary record', dict(base, secondary=falsy), None, None))
        if code == 'q1':
            for items in (['a'], ['entry', 'sample', 'zz'], ['channel'], ['content']):
                svc = copy.deepcopy(base)
                svc['reply']['items'] = items
                out.append(('other lists for q1', svc, None, None))
        if code == 'q2':
            svc = copy.deepcopy(base)
            svc['reply']['access'] = False
            out.append(('access False for q2', svc, None, None))
        if code == 'q4':
            for name in ('channel', 'x', I.OP):
                svc = copy.deepcopy(base)
                svc['request']['channel'] = svc['reply']['channel'] = name
                out.append(('other channel names for q4', svc, None, None))
        out.append(('extra keys in the service record',
                    dict(base, extra=1, fields=['channel'], stored_digest=I.BODY), None, None))
        out.append(('history status 200.0', base, lambda h: [[r[0], r[1], 200.0] for r in h], None))
        out.append(('refresh status 200.0', base, None, lambda r: [[x[0], 200.0] for x in r]))
        if code in ('q3', 'q5'):
            svc = copy.deepcopy(base)
            svc['secondary'][1]['object_id'] = 'channel' if code == 'q5' else None
            out.append(('object named channel', svc, None, None))
            svc = copy.deepcopy(base)
            svc['secondary'][0]['returned_ns'] = 2            # returned == start
            out.append(('returned equals start', svc, None, None))
            svc = copy.deepcopy(base)
            svc['secondary'][1]['used_ns'] = 5                # used == cut
            out.append(('used equals cut', svc, None, None))
    return out


def build(audited=None):
    a = audited or I.Audited()
    c = Counter()
    for name, svc, history, refresh in probes():
        for st, hi, rf in product(I.STATES, I.HISTORIES, I.REFRESH):
            recs = I.records(st, hi, rf, copy.deepcopy(svc))
            answer = recs[1]['reply']['answer']
            if history:
                answer['history'] = history(answer['history'])
            if refresh:
                answer['refresh'] = refresh(answer['refresh'])
            p = a.arm('phase', recs, I.TICK, SEED)
            o = a.arm('observable', recs, I.TICK, SEED)
            single = p[1] is True and p[2] is not None
            c[name, 'inputs'] += 1
            c[name, 'one_mechanism'] += single
            c[name, 'one_mechanism_same_action'] += single and p[0] == o[0]
            c[name, 'one_mechanism_different_action'] += single and p[0] != o[0]
    names = sorted({k[0] for k in c})
    keys = ('inputs', 'one_mechanism', 'one_mechanism_same_action', 'one_mechanism_different_action')
    return dict(evidence_kind='code reading and computed model; no measurement', seed=SEED,
                probes={n: {k: c[n, k] for k in keys} for n in names},
                total={k: sum(c[n, k] for n in names) for k in keys})


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--write', action='store_true', help='write edges.json next to this file')
    args = p.parse_args(argv)
    result = build()
    if args.write:
        with open(HERE / 'edges.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    for name, row in result['probes'].items():
        print('%-34s %s' % (name, row))
    print('total', result['total'])
    return result


if __name__ == '__main__':
    main()
