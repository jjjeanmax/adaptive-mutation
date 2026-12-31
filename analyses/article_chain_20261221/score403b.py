"""First receipt and executor verification against matched no-observer reads."""
from collections import Counter,defaultdict
from statistics import median
from capture403 import records,require


def evaluate(rows):
    calls = defaultdict(Counter)
    pairs = defaultdict(Counter)
    support = defaultdict(Counter)
    delays = defaultdict(list)
    for (name,key,work),(src,sid,lines) in zip(rows,records(True),strict=True):
        require((name,key)==(src,sid))
        for side,line in enumerate(lines):
            for i,q in enumerate(line):
                switch = i>0 and q!=line[i-1]
                for tag in ('q'+str(q),name,'all','other' if side else 'routine'):
                    support[tag].update(n=1,switch=int(switch))
        for side in range(2):
            require(len({x[side] for x in work})==len(work))
        for i,j,eq,hist,obs,mode,order,times in work:
            truth = (lines[0][i],lines[1][j])
            start = j>0 and lines[1][j-1]!=truth[1]
            tags = ['all',name,mode]
            if eq:
                tags.append('same_code')
            if hist:
                tags.append('same_history')
                require(obs[0]==obs[1])
            if i==j:
                tags.append('same_rank')
            if start:
                tags.append('switch')
            if truth[0]!=truth[1]:
                tags+=['diff','diff_'+name,'diff_'+mode,'diff_q'+str(truth[1])]
                for key2,on in (('same_code',eq),('same_history',hist),('switch',start)):
                    if on:
                        tags.append('diff_'+key2)
            for arm,pos in [('full',1),('loss',3)]:
                both = []
                for side,t in enumerate(times):
                    q = truth[side]
                    target = 1<<q
                    enter0,begin0,read0 = t['control']
                    enter,ready,begin,receipt,read,mask = t[arm]
                    require(mask==obs[side][pos])
                    exact = mask==target
                    prior = obs[side][pos-1]
                    limit = min(read0,read,250_000_000)
                    def before(z):
                        return 0<z<limit and 0<z-enter<read0-enter0
                    ok = before(ready)
                    early = before(receipt)
                    strict = early and 0<receipt-begin<read0-begin0
                    m = dict(n=1,correct=int(exact),excluded=int(not target&mask),
                             prev=int(prior==target),prev_ex=int(not target&prior),
                             union=int((obs[0][pos]|obs[1][pos])==target),
                             dispatch=int(exact and ok),worker=int(exact and early),
                             strict=int(exact and strict),late=int(ready>=read0),
                             tied=int(read==receipt),room=int(enter<limit and read0>enter0),
                             over=int(read>=250_000_000),slower=int(read>read0))
                    both.append(m)
                    for tag in ('all',name,mode,'q'+str(q),'other' if side else 'routine',
                                'order'+str(list(t).index(arm))):
                        calls[arm+'/'+tag].update(m)
                    if start and side:
                        for tag in ('switch','to_q'+str(q)):
                            calls[arm+'/'+tag].update(m)
                    for k,v in (('receipt',ready),('worker',receipt),('elapsed',read),
                                ('delta',read-read0),('original',read0),('handler',read0-begin0),
                                ('inside',ready-enter)):
                        delays[arm+'/'+k].append(v)
                for tag in tags:
                    pairs[arm+'/'+tag].update({
                        k:int(any(d[k] for d in both) if k in ('excluded','prev_ex','over','tied','late','slower')
                              else all(d[k] for d in both)) for k in both[0]})
    require(support['all']['n']==202466)
    require(calls['full/all']['n']==2*pairs['full/all']['n'])
    return dict(pairs=pairs,calls=calls,support=support,
                timing_ns={k:dict(median=median(t),p95=sorted(t)[(95*len(t)-1)//100])
                           for k,t in delays.items()})
