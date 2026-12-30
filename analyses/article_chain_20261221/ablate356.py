"""Exploratory paired ablation of a scenario contract, pool72 only.

python -I -B ablate356.py --seal   # no outcome, role or plan input
python -I -B ablate356.py          # regenerate and verify the aggregate report

The archive has been analysed before. The digest separates calculation stages,
not discovery and validation. As in 355, the direct journal is hypothetically
co-delivered, and the prepared copy is used as of its local preparation time.
"""
import json
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from forecast355 import charges, check, stream
from stress355 import switch

SEAL = 'de76365c10b7118caf4e6f595e91028e9345136d67f64edbcc1c52368c42aa41'
ARMS = {
    'original': (False, False),
    'without_fixed': (True, False),
    'without_change': (False, True),
    'without_both': (True, True),
}
RULES = ('aggregate', 'exact', 'direct', 'strict', 'veto', 'switch')


def forecasts():
    for data, debit in zip(stream('pool72', 'observed'), stream('pool72', 'order'), strict=True):
        pair, opened, copies, times = data
        start, end, a, b = times['order']
        check(a <= debit.pop('registered') <= b and start < end < times['pair'][0])
        check((times['owner'][1] < start) == (debit['entry']['revision'] == 2))
        check(len(copies) == len(pair) == 2)
        for msg in pair:
            for name in ('pool', 'change'):
                if msg[name] is not None and msg[name][0] >= opened:
                    msg[name] = None
            msg['receipts'] = [x for x in msg['receipts'] if x[0] < opened]
        for i, copy in enumerate(copies):
            p = pair[i]
            answers = {}
            for name, (hide_fixed, hide_change) in ARMS.items():
                # Mask both lanes. Do not use the lane, policy or fault from the plan.
                inputs = [dict(m, fixed=False if hide_fixed else m['fixed'],
                               change=None if hide_change else m['change']) for m in pair]
                result = charges(inputs, i, [opened, debit], copy, opened, copy['at'], exercise=True)
                check(all(not x['automatic_defender_action_authorized']
                          and x['reason'] == 'candidate_only' for x in result.values()))
                y = {k: v['phases'] for k, v in result.items()}
                answers[name] = dict(y, switch=switch(y))
            for full, lost in [('original', 'without_change'), ('without_fixed', 'without_both')]:
                check(answers[full]['no_revision'] == answers[lost]['exact'])
                check(answers[full]['match'] == answers[lost]['veto'])
                if not p['fixed']:
                    check(answers[full] == answers['without_fixed'])
                    check(answers[lost] == answers['without_both'])
            # Diagnostics only. Nothing below participates in the rule selection.
            wrong_keys = (p['pool'] is not None and
                          p['pool'][1]['attempts'] != [m['attempt'] for m in pair])
            yield dict(key=p['attempt'], destination=p['destination'], at=copy['at'],
                       y=answers, bits=copy['bits'], fixed=p['fixed'], tied=p['tied'],
                       no_pool=p['pool'] is None, wrong_keys=wrong_keys)


def seal():
    rows = list(forecasts())
    check(len(rows) == 7680)
    return json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()


def counts(part, arm, rule):
    results = [(r['y'][arm][rule], r['truth']) for r in part]
    return dict(n=len(part), correct=sum(y == [t] for y, t in results),
                excluded=sum(t not in y for y, t in results),
                abstained=sum(len(y) != 1 for y, _ in results))


def summarize(main, pairs, arm, rule):
    def hit(r):
        return r['y'][arm][rule] == [r['truth']]

    def miss(r):
        return r['truth'] not in r['y'][arm][rule]

    groups = {field: {v: counts([r for r in main if r[field] == v], arm, rule)
                      for v in sorted({r[field] for r in main})}
              for field in ('truth', 'case')}
    return dict(total=counts(main, arm, rule), **groups,
                pairs=dict(n=len(pairs), both=sum(hit(l) and hit(r) for l, r in pairs),
                           excluded=sum(miss(l) or miss(r) for l, r in pairs)))


def diagnostics(rows, main):
    # One-way implications do not amount to a direct q label.
    markers = {}
    for field in ('fixed', 'tied', 'no_pool', 'wrong_keys', 'any_except_fixed'):
        if field == 'any_except_fixed':
            part = [r for r in rows if r['tied'] or r['no_pool'] or r['wrong_keys']]
        else:
            part = [r for r in rows if r[field]]
        markers[field] = dict(n=len(part), main=sum(r['chosen'] for r in part),
                              q0=sum(r['truth'] == 'q0' for r in part))
    signatures = [[r for r in main if tuple(r['bits']) == bits]
                  for bits in sorted({tuple(r['bits']) for r in main})]
    check(all(sum(r['truth'] == 'q0' for r in s)*2 == len(s) for s in signatures))
    return dict(all_sides=len(rows), markers=markers, preview_signatures=len(signatures),
                signatures_with_one_nonroutine_kind=sum(
                    len({r['truth'] for r in s} - {'q0'}) == 1 for s in signatures),
                balanced_routine_vs_other_signatures=len(signatures))


def score(data):
    check(sha256(data).hexdigest() == SEAL)
    # Only now open the outcome journals and plan through the sealed archive audit.
    sys.path.insert(0, str(HERE / 'pool72'))
    from audit72 import replay
    import gzip
    rows = json.loads(data)
    actual = replay('full')
    with gzip.open(HERE / 'pool72/full/receiver.jsonl.gz') as f:
        for r, a, line in zip(rows, actual, f, strict=True):
            rec = json.loads(line)
            check(a['copy'] and rec['attempt'] == r['key'] and rec['prepared']['at'] == r['at'])
            check(rec['prepared']['bits'] == r['bits'])
            check(r['fixed'] == (a['chosen'] and a['policy'] == 'fixed'))
            r.update(truth=a['truth'], chosen=a['chosen'], case=a['case'])
    main = [r for r in rows if r['chosen']]
    pairs = [(l, r) for l, r in zip(rows[::2], rows[1::2], strict=True)
             if l['destination'] == r['destination'] and (l['truth'] == 'q0') != (r['truth'] == 'q0')]
    check(len(main) == 3840 and len(pairs) == 1894)
    results = {arm: {rule: summarize(main, pairs, arm, rule) for rule in RULES} for arm in ARMS}
    old = json.loads((HERE / 'stress355.json').read_bytes())
    for arm, prefix in [('original', ''), ('without_change', 'masked_')]:
        for rule in ('exact', 'switch'):
            check(results[arm][rule] == old[prefix + rule])
    return dict(forecast_sha256=SEAL, scope='post_hoc_pool72_only_no_delivery_times',
                diagnostics=diagnostics(rows, main), results=results)


if __name__ == '__main__':
    data = seal()
    print(sha256(data).hexdigest(), len(data), flush=True)
    if sys.argv[1:] == ['--seal']:
        raise SystemExit
    result = score(data)
    file = HERE / 'ablate356.json'
    if sys.argv[1:] == ['--record']:
        with file.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(result, indent=2, sort_keys=True) + '\n')
    else:
        check(not sys.argv[1:] and result == json.loads(file.read_bytes()))
    for k, group in result['results'].items():
        print(k, group['switch']['total'], group['switch']['pairs'])
    print(result['diagnostics'])
