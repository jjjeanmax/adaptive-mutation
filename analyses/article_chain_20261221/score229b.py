"""Audit task lifetime from child counters and independent join witnesses."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
LOCK = '5af5ec206b3116264c28b559916174882c962108e81b6553a246b0242c1f6fe4'
SLA = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent exit record')


def load():
    raw = (HERE/'records229b.json').read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==LOCK)
    doc = json.loads(raw)
    paths = (HERE/'PLAN229B.md',HERE/'live229b.py',LAB/'phase_task_exit.py',
             LAB/'phase_task_completion.py',LAB/'phase_request_history.py')
    for p in paths:
        b = p.read_bytes()
        lf = b.replace(b'\r\n',b'\n')
        check(doc['pins'][p.name] in {sha256(x).hexdigest() for x in
                                      (lf,lf.replace(b'\n',b'\r\n'))})
    return doc['rows']


def ordered(*x):
    check(all(type(t) is int and t>=0 for t in x) and list(x)==sorted(x))


def summary(seq):
    a = sorted(seq)
    if not a:
        return None
    n = len(a)
    return dict(n=n,median2=a[n//2]+a[(n-1)//2],p95=a[(95*n-1)//100],maximum=a[-1])


def audit(rows):
    plan = [(i,j) for _ in range(16) for i in range(2) for j in range(2)]
    Random(229).shuffle(plan)
    groups = defaultdict(Counter)
    delays = defaultdict(list)
    for row,(first,early) in zip(rows,plan,strict=True):
        check((row['first'],row['early'])==(first,early))
        bound = row['bound']
        workers = row['workers']
        check(len(workers)==2)
        receipt = {}
        for step,(stage,lane) in enumerate(zip(row['stages'],(first,1-first),strict=True)):
            check(stage['lane']==lane)
            release,got,done = stage['release'],stage['collected'],stage['done']
            ordered(bound,release,got,done)
            start,blocks,total,final,last,joined,code = workers[lane]
            ordered(start,row['bound'],release,last,joined)
            abort = early and step==0
            check(code==(7 if abort else 0))
            check(type(blocks) is int and blocks>=(1 if abort else 2) and total==32896*blocks)
            if abort:
                check(final==0)
            else:
                ordered(release,final,last)
                if step:
                    check(final>bound)
            for i,source,available in stage['received']:
                check(i in (0,1) and i not in receipt)
                ordered(workers[i][4],source,available,got)
                receipt[i] = available
            cursor = got
            for i,fields in enumerate(stage['checks']):
                base,old,before,state,mask,at = fields
                ordered(cursor,before,at,done)
                cursor = at
                check((base,old)==(0,8))
                check((state,mask) in ((0,8),(1,63),(2,63)))
                if state==1:
                    check(i in receipt and receipt[i]<at)
            check(len(stage['checks'])==2)
            if not step:
                other = stage['checks'][1-lane]
                groups['continuing'].update(n=1,withdrawn=int(other[3]==1),
                                            retained=int(other[4]==8))
            primary = stage['checks'][lane]
            at = primary[-1]
            withdrawn = primary[3]==1
            timely = withdrawn and last<receipt[lane]<at<last+SLA
            for g in (('second',) if step else ('first','early' if early else 'normal')):
                groups[g].update(n=1,baseline=int(primary[0]==1),
                                 withdrawn=int(withdrawn),timely=int(timely))
                if withdrawn:
                    delays[g].append(at-last)
            if step:
                groups['after_both'].update(n=1,both=int(all(
                    f[3]==1 for f in stage['checks'])))
            bound = done
    return dict(groups=dict(groups),upper_ns={k:summary(v) for k,v in delays.items()},
                archive=LOCK,corporate=None,phase_accuracy=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    doc = audit(load())
    p = HERE/'score229b.json'
    if sys.argv[1:]:
        with p.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n')
    check(doc==json.loads(p.read_bytes()))
    print(doc)
