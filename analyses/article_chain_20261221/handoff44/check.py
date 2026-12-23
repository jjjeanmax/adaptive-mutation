"""Only after a run. Recompute the three decisions and the reported elapsed times."""
from collections import Counter
import json
from pathlib import Path
import random
from statistics import median
import sys


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent worker check')


def check(rows):
    states = ('active','reported','gap','silent')
    all_phases = ['q'+str(i) for i in range(6)]
    plan = [(q,s) for q in all_phases for s in states]*6
    random.Random(4401).shuffle(plan)
    require(len(rows)==len(plan))
    for i, (row,(q,state)) in enumerate(zip(rows,plan)):
        require((row['index'],row['phase'],row['state'])==(i,q,state))
        require(all(type(row[k])==int for k in ('ready','issued','finished','received','checked','final')))
        require(row['ready'] < 0 <= row['issued'] <= row['received'] <= row['checked'] <= row['final'])
        if state=='active':
            require(row['final'] < row['finished'])
        else:
            require(row['issued'] < row['finished'] < row['received'])
        require(row['original'] in ([q],all_phases) and row['receipt'] in ([q],all_phases))
        require(type(row['retained'])==bool)
        require(not row['retained'] or row['receipt']==[q])
        require((row['reason']=='retained')==(row['receipt']==[q]))
    summary = {}
    for state in states:
        group = [r for r in rows if r['state']==state]
        times = [r['final'] for r in group]
        summary[state] = dict(n=len(group),original=sum(len(r['original'])==1 for r in group),
                              receipt=sum(len(r['receipt'])==1 for r in group),
                              worker=sum(r['retained'] for r in group),
                              by_deadline=sum(t<=250_000_000 for t in times),
                              ns=[min(times),median(times),max(times)],
                              reasons=dict(Counter(r['reason'] for r in group)))
    return summary


if __name__ == '__main__':
    source = Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).with_name('records.jsonl')
    print(json.dumps(check([json.loads(r) for r in source.read_text(encoding='utf-8').splitlines()]),indent=2))
