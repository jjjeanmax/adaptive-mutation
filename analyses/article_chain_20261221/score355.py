"""Adjudicate sealed forecasts with the historic, separately collected ledgers."""
import json
import sys
import gzip
from pathlib import Path
from hashlib import sha256
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from forecast355 import check, payload

SEAL = '66ab45415e6cbf7695c290465161e3e36e1c4137a51a291238f5489711bf5676'


def adjudicate(folder):
    data = payload()
    check(sha256(data).hexdigest() == SEAL)
    f = json.loads(data)[folder]
    pool = folder == 'pool72'
    path = HERE / folder
    sys.path.insert(0, str(path))
    # Each archive must run in a separate interpreter to preserve its producer's imports.
    if pool:
        import audit72 as audit
    else:
        import audit74 as audit
    actual = audit.replay('full')
    with gzip.open(path / 'full/receiver.jsonl.gz') as stream:
        rec = list(map(json.loads, stream))
    if not pool:
        rec = [z for r in rec if r['tag'] == 'measured' for z in r['work']]
    rows = []
    for p, r, a in zip(f, rec, actual, strict=True):
        check(p['k'] == r['attempt'] and p['opened'] == r['opened'] and p['at'] == r['prepared']['at'])
        check(p['opened'] <= p['at'] and p['at'] < p['origin'] + 250_000_000)
        slack = min(r['start'], p['origin'] + 250_000_000) - p['at']
        if pool:
            check(a['copy'])
        else:
            for tag, old in [('bounded', 'bounded'), ('handed', 'slots')]:
                check(set(p['y'][tag]) == a['sets'][old])
        rows.append(dict(y=p['y'], truth=a['truth'], selected=a['chosen' if pool else 'primary'],
                         policy=a['policy' if pool else 'access'], case=a['case'],
                         weight=a.get('weight'), target=p['target'], slack=slack, gap=p['coordinator_gap']))
    return rows


def hit(x, rule):
    return x['y'][rule] == [x['truth']]


def error(x, rule):
    return x['truth'] not in x['y'][rule]


def summary(rows, folder):
    main = [x for x in rows if x['selected']]
    check(len(main)*2 == len(rows))
    pool = folder == 'pool72'
    reference, new = ('aggregate', 'exact') if pool else ('handed', 'source')
    rules = list(main[0]['y'])
    pairs = []
    for l, r in zip(rows[::2], rows[1::2], strict=True):
        check(l['selected'] != r['selected'])
        if l['target'] == r['target'] and (l['truth'] == 'q0') != (r['truth'] == 'q0'):
            pairs.append((l, r))

    def group(part):
        def counts(k):
            return dict(correct=sum(hit(x, k) for x in part), excluded=sum(error(x, k) for x in part),
                        before=sum(hit(x, k) and x['slack'] > 0 for x in part))
        return dict(n=len(part), rules={k: counts(k) for k in rules},
                    gained=sum(hit(x, new) and not hit(x, reference) for x in part),
                    lost=sum(hit(x, reference) and not hit(x, new) for x in part),
                    fixed_errors=sum(error(x, reference) and not error(x, new) for x in part),
                    new_errors=sum(not error(x, reference) and error(x, new) for x in part))

    def split(field):
        return {key: group([x for x in main if x[field] == key]) for key in sorted({x[field] for x in main})}

    result = dict(total=group(main), truth=split('truth'), policy=split('policy'), case=split('case'),
                  pairs=dict(n=len(pairs), rules={k: dict(
                      both=sum(hit(l, k) and hit(r, k) for l, r in pairs),
                      errors=sum(error(l, k) or error(r, k) for l, r in pairs)) for k in rules}),
                  pre_open_gap_us=round(median(x['gap'] for x in main)/1000, 3),
                  buffers_ms={str(b): dict(
                      ready=sum(x['slack'] > b * 10**6 for x in main),
                      coordinator=sum(x['gap'] > b * 10**6 for x in main),
                      correct=sum(x['slack'] > b * 10**6 and hit(x, new) for x in main))
                      for b in (0, 1, 5, 6)})
    if pool:
        result.update(weight=split('weight'))
        check(result['total']['rules']['aggregate']['correct'] == 2169)
        check(result['total']['rules']['aggregate']['excluded'] == 0)
    else:
        check(result['total']['rules']['handed']['correct'] == 800)
    return result


if __name__ == '__main__':
    folder = sys.argv[1]
    check(folder in ('pool72', 'claim74'))
    obj = summary(adjudicate(folder), folder)
    path = HERE / ('score355_' + folder + '.json')
    if sys.argv[2:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(obj, indent=2, sort_keys=True) + '\n')
    else:
        check(not sys.argv[2:] and json.loads(path.read_bytes()) == obj)
    print(obj['total'])
    print(obj['buffers_ms'])
