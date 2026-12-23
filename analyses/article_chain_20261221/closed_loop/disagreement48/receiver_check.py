"""Cross-check only these two complete series using raw receiver rows.

No imports from the collectors, policy, estimator or main reconciliation.
Counts a complete three-fragment delivery by its bytes and storage slot.
Does not extrapolate to partial runs or turn missing observations into failures.
"""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

HERE = Path(__file__).resolve().parent
PINS = {'ledger48':'847c650a91a7af2eeb9007f1502e7bba9b0b43f4ebd86804e122d174fac26db4',
        'disagreement48':'5d29034de944fd3f28e86815cac9baf549a07c69e50d52fce3023c803d805daa'}


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent receiver evidence')


def raw(folder):
    obs = folder/'observed'
    index = (obs/'index.json').read_bytes()
    require(sha256(index).hexdigest()==PINS[folder.name])
    for key,value in json.loads(index).items():
        require(sha256((obs/key).read_bytes()).hexdigest()==value)
    labels = [json.loads(row) for row in (obs/'truth.jsonl').read_bytes().splitlines()[1:]]
    require(len(labels)==1600)
    # This alternative count applies only with complete observed follow-up.
    exchanges = (json.loads(row) for row in (obs/'calls.jsonl').read_bytes().splitlines())
    tasks = {}
    for label in labels:
        first = next(exchanges)
        op = label['identity']['operation']
        require(first['reply']['identity']==label['identity'] and first['reply']['kind']=='next')
        for _ in range(13):
            end = next(exchanges)
            require(end['reply']['identity']==label['identity'])
        require(end['reply']['kind']=='receipt' and end['reply']['answer']['slot']==4)
        require(0 < end['arrived']-first['sent'] <= 3_000_000_000 and op not in tasks)
        tasks[op]=label
    require(next(exchanges,None) is None)
    pairs = defaultdict(dict)
    uri = (obs/'recipient.sqlite').resolve().as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri,uri=True)) as db:
        records = db.execute("""
            SELECT operation, session, task, box, COUNT(*), SUM(slot),
                   COUNT(DISTINCT fragment), MAX(json_extract(CAST(payload AS TEXT),'$.work.total')),
                   SUM(json_extract(CAST(payload AS TEXT),'$.work.status')=200)
              FROM reservations JOIN receipts USING(box)
             GROUP BY operation, session, task, box
        """).fetchall()
        for op,session,task,box,n,slots,parts,peak,ok in records:
            label = tasks.pop(op)
            require(label['identity']==dict(session=session,task=task,operation=op))
            require(box==label['job']['target'] and n==4 and slots==10 and 0<=parts<=3)
            expected = {sha256(f'{op}/task/{i}'.encode()).hexdigest() for i in range(1,parts+1)}
            actual = {v for v, in db.execute(
                'SELECT fragment FROM receipts WHERE box=? AND fragment IS NOT NULL',(box,))}
            require(actual==expected)
            k = label['block'],label['case'],label['extra']
            group = pairs[label['policy']]
            require(k not in group)
            group[k]=(parts==3, ok==4 and peak<=100_000_000)
    require(not tasks)
    return pairs


def check(folder):
    result = json.loads((folder/'result.json').read_bytes())
    pairs = raw(folder)
    require(set(pairs)==set(result['policies']) and len(pairs)==5)
    counts = {}
    for arm,group in pairs.items():
        keys = {(i,c) for i,c,e in group}
        require(len(group)==320 and len(keys)==160)
        total = Counter()
        for i,c in keys:
            regular,good_a = group[i,c,False]
            extra,good_b = group[i,c,True]
            total.update(routine_not_complete=int(not regular), extra_not_complete=int(not extra),
                         favorable=int(regular and not extra and good_a and good_b),
                         sla_met=int(good_a)+int(good_b))
        require(all(v==result['policies'][arm][k] for k,v in total.items()))
        counts[arm]=dict(total)
    return counts


if __name__=='__main__':
    for name in PINS:
        print(name, check(HERE.parent/name))
