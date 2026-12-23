"""Pair the two ways of choosing actions within each information level.

Only recorded proposals, admission decisions and service applications are compared.
This does not score goal attainment, latency, or independent attack labels.
"""
from pathlib import Path
import json
from collections import Counter

ROOT = Path(__file__).resolve().parent / 'closed_loop'
PAIRS = (('phase','observable'), ('ledger_phase','ledger_direct'))


def require(cond):
    if not cond:
        raise ValueError('incomplete or inconsistent archive')


def paired(series):
    def records(name):
        with (ROOT/series/'observed'/(name+'.jsonl')).open(encoding='utf-8') as f:
            yield from map(json.loads,f)

    def index(rows):
        out = {}
        for row in rows:
            op = row['identity']['operation']
            require(op and op not in out)
            out[op] = row
        return out

    allocation = records('truth')
    require(set(next(allocation)) == {'seed'})
    plan = index(allocation)
    issued = list(records('issued'))
    require(len(issued) == 3200)
    selected = index(r for r in issued if 'answer' in r)
    admitted = index(r for r in issued if 'entry' in r)
    applied = index(r for r in records('service') if r['kind']=='apply')
    require(plan.keys() == selected.keys() == admitted.keys() == applied.keys() and len(plan) == 1600)
    pairs = {}
    for op,r in plan.items():
        proposal, actual = selected[op], applied[op]
        require(r['identity'] == proposal['identity'] == admitted[op]['identity'] == actual['identity'])
        require(admitted[op]['candidate'] == proposal['answer']['selected'])
        label = (r['case'], r['block'], r['extra'])
        bucket = pairs.setdefault(label,{})
        mode = r['policy']
        require(proposal['answer']['policy'] == mode and mode not in bucket)
        bucket[mode] = (proposal['answer']['selected'], admitted[op]['entry']['action'],
                        actual['answer']['applied'])
    require(len(pairs) == 320 and all(len(b)==5 for b in pairs.values()))
    for left,right in PAIRS:
        agree = Counter()
        for b in pairs.values():
            for i,stage in enumerate(('selected','admitted','applied')):
                agree[stage] += int(b[left][i] == b[right][i])
        yield left,right,len(pairs),dict(agree)


if __name__ == '__main__':
    for series in ('ledger48','disagreement48','approval49'):
        for left,right,n,counts in paired(series):
            print(series,left,right,n,counts)
            require(counts == {'selected':n, 'admitted':n, 'applied':n})
