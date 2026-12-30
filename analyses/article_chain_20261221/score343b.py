"""Check the first closed prefix by enumerating the deciding group's orders."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import permutations
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import live343b as l
from live343b import check,hashfile,DIR,HERE
OUT=HERE/'scores343b.json'


def oracle(job):
    needs=job['needs']
    prev=set()
    def crossed(items):
        return {s for s,mask,k in needs if sum((mask>>j)&1 for j in items)>=k}
    for group,events in enumerate(job['groups'],1):
        end=crossed(prev.union(events))
        if end:
            possible=set()
            first=None
            for order in permutations(events):
                items=prev.copy()
                for j in order:
                    items.add(j)
                    r=crossed(items)
                    if r:
                        if first is None:
                            first=r
                        possible.update(r)
                        break
            w=next(iter(first)) if len(first)==1 else job['tie']
            check(w in first)
            return w, group, sorted(possible), sorted(end) if len(end)==1 else []
        prev.update(events)
    raise ValueError('unfinished')


def verify(db,i,job,p,docs):
    log=list(db.execute('SELECT k,bucket FROM traces WHERE run=? ORDER BY seq',(i,)))
    check(log==[(ev,b) for b,events in enumerate(job['groups'],1) for ev in events])
    check(len(log)==len({ev for ev,_ in log}))
    won,g,choices,simple=oracle(job)
    who,cost,beg,use=db.execute('SELECT who,cost,beg,applied FROM outcomes WHERE run=?',(i,)).fetchone()
    check(won==who and cost==sum(x*y for _,_,x,y in docs[str(job['block'])]))
    check(p['run']==i and p['start']<p['first']<=p['checked']<=beg==p['begin']<=use==p['use'])
    arm=job['arm']
    observe=arm in ('prefix','simple') and job['tag']!='loss'
    if arm=='queue':
        check(p['raw']==[who] and p['seen']==g and p['first']<=p['registered']<=p['checked'])
    elif observe:
        check(p['seen']==g and p['start']<=p['registered']<=p['first'])
        check(p['raw']==(choices if arm=='prefix' else simple))
    else:
        check(p['seen']==p['registered']==0 and not p['raw'])
    expected=job['scope'][:-1]+[2 if job['tag']=='revise' else 1]
    check(expected==p['active'] and p['checked']-p['start']<=250_000_000)
    check(p['decision']==(p['raw'] if expected==job['scope'] else []))
    return won


def dist(vals):
    xs=sorted(vals)
    return dict(n=len(xs),median_hi=xs[len(xs)//2],p95=xs[(95*len(xs)-1)//100],
        minimum=xs[0],maximum=xs[-1])


def evaluate(pin):
    check(hashfile(DIR/'seal.json')==pin)
    seal=json.loads((DIR/'seal.json').read_bytes())
    check(seal['pins']==l.pins() and seal['n']==5120)
    check(all(hashfile(DIR/k)==h for k,h in seal['files'].items()))
    data,assign=[json.loads(zlib.decompress((DIR/(name+'.z')).read_bytes()))
                 for name in ('predictions','assignments')]
    check(len(data)==5120)
    jobs=assign['jobs']
    pairs=defaultdict(dict)
    with closing(sqlite3.connect((DIR/'actual.sqlite').as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        check(db.execute('SELECT count(*) FROM outcomes').fetchone()==(len(data),))
        check(db.execute('SELECT count(*) FROM details').fetchone()==(0,))
        for i,(job,p) in enumerate(zip(jobs,data,strict=True)):
            won=verify(db,i,job,p,assign['docs'])
            key=(job['arm'],job['member'])
            block=pairs[job['pair']]
            check(key not in block)
            block[key]=job,p,won
    counts=defaultdict(Counter)
    paired=defaultdict(Counter)
    times=defaultdict(list)
    check(len(pairs)==640)
    for batch in pairs.values():
        check(len(batch)==8)
        a,b=[batch['control',i] for i in range(2)]
        check(all(a[0][k]==b[0][k] for k in ('scope','needs','block','tag')))
        tag=a[0]['tag']
        diff=a[2]!=b[2]
        check(diff or tag=='varied')
        for arm in l.ARMS[1:]:
            groups=[tag+'/'+arm]
            if tag=='varied':
                groups.append(tag+('/different/' if diff else '/same/')+arm)
            flags=[]
            for i,(control,ref,who) in enumerate([a,b]):
                op,p,w=batch[arm,i]
                check(w==who and dict(op,arm='control')==control)
                decided=p['decision']
                correct=decided==[w]
                elapsed=p['registered']-p['start']
                read=p['begin']-p['start']
                base=ref['begin']-ref['start']
                select=ref['first']-ref['start']
                timely=correct and 0<=elapsed<=250_000_000 and elapsed<read
                verified=p['checked']-p['start']
                status=dict(exact=correct,excluded=bool(decided) and w not in decided,
                    unknown=len(decided)!=1,raw=p['raw']==[w],timely=timely,
                    strict=timely and elapsed<base,before_choice=timely and elapsed<select,
                    before_own_choice=timely and elapsed<p['first']-p['start'],
                    verified_early=timely and verified<base and verified<read,
                    before_use=timely and elapsed<ref['use']-ref['start'])
                flags.append(status)
                for k in groups:
                    counts[k].update(n=1,**status)
                    counts[k+'/side'+str(i)].update(n=1,**status)
                    for key,v in [('read',read),('baseline',base),('added',read-base),
                                  ('control_choice',select),('checked',verified)]:
                        times[k+'/'+key].append(v)
                    if p['registered']:
                        times[k+'/registration'].append(elapsed)
            for k in groups:
                paired[k].update(n=1,different=diff,**{v:all(row[v] for row in flags) for v in flags[0]})
    check(all(hashfile(DIR/k)==h for k,h in seal['files'].items()))
    return dict(pin=pin,n=len(data),pairs=paired,sides=counts,times_ns={k:dist(v) for k,v in times.items()})


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    raw=(json.dumps(evaluate(sys.argv[1]),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[2:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(sha256(raw).hexdigest())
