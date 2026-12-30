"""Post-hoc sensitivity only. Do not select by fault case or by side."""
import json
import sys
from pathlib import Path
from hashlib import sha256

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from score355 import adjudicate
from forecast355 import check, stream, charges


def switch(y):
    # Added after examining the previous counts. No flags or labels at input.
    agreed = y['veto']
    out = y['exact']
    check(len(out) != 1 or len(agreed) != 1 or agreed == out)
    return out if len(out) == 1 else agreed


def predict():
    for batch, debit in zip(stream('pool72', 'observed'), stream('pool72', 'order'), strict=True):
        pair, opened, copies, times = batch
        check(times['order'][1] < times['pair'][0])
        debit.pop('registered')
        for p in pair:
            p['change'] = None
            if p['pool'] is not None and p['pool'][0] >= opened:
                p['pool'] = None
            p['receipts'] = [x for x in p['receipts'] if x[0] < opened]
        for i, copy in enumerate(copies):
            z = charges(pair, i, [opened, debit], copy, opened, copy['at'], exercise=True)
            out = {k: v['phases'] for k, v in z.items()}
            check(all(not v['automatic_defender_action_authorized'] for v in z.values()))
            yield out


def evaluate():
    masked = list(predict())
    rows = adjudicate('pool72')
    obs = []
    for r, z in zip(rows, masked, strict=True):
        y = r['y']
        check(z['exact'] == y['no_revision'] and z['match'] == y['match'])
        check(z['match'] == z['veto'])
        preds = [y['exact'], switch(y), z['exact'], switch(z)]
        obs.append(dict(truth=r['truth'], chosen=r['selected'], preds=preds, case=r['case'],
                        target=r['target'], weight=r['weight']))
    main = [x for x in obs if x['chosen']]
    check(len(main) == 3840)
    pairs = [(a, b) for a, b in zip(obs[::2], obs[1::2], strict=True)
             if a['target'] == b['target'] and (a['truth'] == 'q0') != (b['truth'] == 'q0')]
    check(len(pairs) == 1894)

    def groups(j):
        def hit(x):
            return x['preds'][j] == [x['truth']]

        def miss(x):
            return x['truth'] not in x['preds'][j]

        def count(part):
            n = len(part)
            correct = sum(map(hit, part))
            error = sum(map(miss, part))
            return dict(n=n, correct=correct, excluded=error,
                        abstained=n-sum(len(x['preds'][j]) == 1 for x in part))
        parts = {k: {v: count([x for x in main if x[k] == v])
                     for v in sorted({x[k] for x in main})} for k in ('case', 'truth')}
        return dict(total=count(main), pairs=dict(n=len(pairs),
                    both=sum(hit(l) and hit(r) for l, r in pairs),
                    excluded=sum(miss(l) or miss(r) for l, r in pairs)), **parts)

    gains = [r for r in rows if r['selected'] and r['y']['exact'] == [r['truth']]
             and r['y']['aggregate'] != [r['truth']]]
    check(len(gains) == 71 and all(r['case'] == 'dispatch' and r['weight'] == 'equal' for r in gains))
    return dict(masked_digest=sha256(json.dumps(masked, sort_keys=True).encode()).hexdigest(),
                equal_dispatch_gains=len(gains), **{k: groups(i) for i, k in
                enumerate(('exact', 'switch', 'masked_exact', 'masked_switch'))})


if __name__ == '__main__':
    data = evaluate()
    file = HERE / 'stress355.json'
    if sys.argv[1:] == ['--record']:
        with file.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(data, sort_keys=True, indent=2) + '\n')
    else:
        check(not sys.argv[1:] and json.loads(file.read_bytes()) == data)
    for k in ('exact', 'switch', 'masked_exact', 'masked_switch'):
        print(k, data[k]['total'], data[k]['pairs'])
