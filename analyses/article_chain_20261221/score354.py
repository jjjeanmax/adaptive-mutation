"""Join the sealed projections to the four frozen ledgers. No changes to the archive."""
import gzip
import json
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from forecast354 import ARCHIVE, RULES, payload, require
from limits68 import ALL, bound

SEAL = '5fd256c27d5f2d6e7272f3d806cbf2b7716f43243c523ab7576fad8d6dee2e86'


def adjudicate():
    raw = payload()
    require(sha256(raw).hexdigest() == SEAL)
    forecast = json.loads(raw)
    sys.path.insert(0, str(ARCHIVE))
    import audit69
    # The original verifier checks hashes, clocks, attempts, owner and receiver,
    # including the content/size of the committed rows and account counters.
    resolved = audit69.replay('full')
    with gzip.open(ARCHIVE / 'full/receiver.jsonl.gz') as f:
        receiver = list(map(json.loads, f))
    rows = []
    for i, (pred, record, truth) in enumerate(zip(forecast, receiver, resolved, strict=True)):
        require(pred['attempt'] == record['attempt'] and pred['opened'] == record['opened'])
        require(pred['at'] == record['prepared']['at'])
        require(truth['copy'] and pred['y']['joint'] and len(pred['keys']) == 2)
        require(pred['opened'] <= pred['at'])
        lag = pred['at'] - pred['opened']
        slack = min(record['start'], record['opened'] + 250_000_000) - pred['at']
        rows.append(dict(truth=truth['truth'], selected=truth['chosen'], outside=truth['outside'],
                         policy=truth['policy'], state=truth['state'], fault=truth['fault'],
                         lag=lag, slack=slack, due=slack > 0, commit=False, id=i,
                         old=json.dumps(pred['keys'][0]), new=json.dumps(pred['keys'][1]),
                         y=pred['y'], joint=truth['judged']['joint']))
    return rows


def hit(row, r):
    return row['y'][r] == [row['truth']]


def excluded(row, r):
    return row['truth'] not in row['y'][r]


def compare(rows):
    return {r: dict(correct=sum(hit(x, r) for x in rows),
                    before=sum(hit(x, r) and x['due'] for x in rows),
                    excluded=sum(excluded(x, r) for x in rows),
                    n=len(rows)) for r in RULES}


def summarize(rows):
    main = [x for x in rows if x['selected']]
    require(len(main) == 2160 and len(rows) == 4320)
    pairs = []
    for left, right in zip(rows[::2], rows[1::2], strict=True):
        require(left['selected'] != right['selected'])
        if (left['truth'] == 'q0') != (right['truth'] == 'q0'):
            pairs.append((left, right))
    by_pair = {r: dict(n=len(pairs), both=sum(hit(l, r) and hit(u, r) for l, u in pairs),
                       before=sum(hit(l, r) and hit(u, r) and l['due'] and u['due']
                                  for l, u in pairs),
                       excluded=sum(excluded(l, r) or excluded(u, r) for l, u in pairs))
               for r in RULES}
    base = json.loads((HERE / 'recount69.json').read_bytes())['full']['base']
    caps = {}
    for typ in ('old', 'new'):
        for timed in (False, True):
            v = bound(main, typ, 'due' if timed else None)
            if not timed and typ == 'old':
                require(all(base[k] == v[k] for k in ('n', 'groups', 'mixed', 'pure_rows',
                                                        'majority', 'max_routine', 'capped')))
            caps[typ + ('_before' if timed else '')] = {k: v[k] for k in (
                'groups', 'mixed', 'pure_rows', 'majority', 'max_routine', 'minimum_routine',
                'capped', 'minimum_hits')}
    def split(field):
        return {k: compare([x for x in main if x[field] == k]) for k in sorted({x[field] for x in main})}
    old = json.loads((ARCHIVE / 'result.json').read_bytes())['full']['total']['joint']
    total = compare(main)
    require(old['excluded'] == total['joint']['excluded'])
    require(old['timely'] + old['late'] == total['joint']['correct'])
    require(all(x['joint']['correct'] == hit(x, 'joint') and
                x['joint']['excluded'] == excluded(x, 'joint') for x in rows))
    return dict(seal=SEAL, total=total, archived_joint=old, bounds=caps, pairs=by_pair,
                phases=split('truth'), policy=split('policy'), channel=split('state'),
                documents=split('fault'), slack_ms={str(t): sum(x['slack'] > t * 1_000_000
                for x in main) for t in (0, 1, 5, 6)}, truth=Counter(x['truth'] for x in main))


if __name__ == '__main__':
    result = summarize(adjudicate())
    file = HERE / 'result354.json'
    if sys.argv[1:] == ['--record']:
        with file.open('x', encoding='utf8', newline='\n') as fd:
            fd.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
    else:
        require(not sys.argv[1:])
        require(result == json.loads(file.read_bytes()))
    print(result['total'])
    print(result['bounds']['new'])
