"""Join pre-registered decisions to retained numerical outcomes."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live348 as t
from live348 import check,z

OUT=HERE/'results348.json'
MAP=(1,8,32)


def verified(f):
    b=f.read_bytes()
    check(json.loads((HERE/'seal348.json').read_bytes())['files'][f.name]==sha256(b).hexdigest())
    record=json.loads(zlib.decompress(b))
    check(record['code']==t.pins())
    return record['rows']


def effects(c, doc, rows, used, log, action):
    earlier=Random(892003+c)
    for (at,offers,allowed,k),row in zip(log,rows[:-1],strict=True):
        check(k in allowed)
        prior=earlier.sample(range(100,99999),6)
        _,a,b=offers[k]
        check(row==[sum(prior),prior[:a],prior[3:3+b]])
    check(rows[-1]==[sum(doc),doc[:3],doc[3:]])
    a,b,d,e,f,g=doc
    outcomes=(a+b+d+e+f+g,2*a+3*b+4*d,2*e+3*f+4*g)
    check(len(set(outcomes))==3 and outcomes.index(used)==action)


def main():
    before, after=verified(t.OBS),verified(t.USE)
    metrics, paired, switches = (defaultdict(Counter) for _ in range(3))
    batches=defaultdict(dict)
    hist=defaultdict(dict)
    timing=defaultdict(list)
    for a,b,(args,kind) in zip(before,after,t.study(),strict=True):
        c,source,receiver,mode,goal,action,(doc,rows,end,w)=b
        check((c,doc,source,receiver,mode,goal,action)==
              (args[0],args[2],args[3],args[4],kind,args[5],args[7]))
        check(w==2+c%6 and len(rows)==7)
        log,forecast,begin,cutoff,registered,first,done=a
        check(begin<=cutoff<=registered<=first<=done)
        check(len(log)==6 and begin<=log[0][0] and log[-1][0]<=cutoff)
        check(all(x[0]<=y[0] for x,y in zip(log,log[1:])))
        effects(c,doc,rows,end,log,action)
        scope=args[1]
        entries=tuple(z.Commit(scope,j,at,tuple(z.Option(*x) for x in opts),frozenset(ok),sel)
                      for j,(at,opts,ok,sel) in enumerate(log))
        check(list(t.estimate(entries,scope,cutoff))==forecast)
        # One independent task epoch switch would invalidate the entire history.
        if mode=='switch':
            check(z.infer((),b'new',cutoff).roles==z.TRIPLE)
        outcomes=hist[c,source,receiver,goal]
        check(mode not in outcomes)
        outcomes[mode]=[x[1:] for x in log]
        q=MAP[0 if mode=='audit' else action]
        timely=registered-begin<=250_000_000 and registered<first
        timing['duration'].append(registered-begin)
        timing['gap'].append(first-registered)
        timing['available'].append(sum(x.received<cutoff for x in entries))
        for method,answer in zip(t.METHODS,forecast,strict=True):
            check(0<answer<=z.TRIPLE and not answer & ~z.TRIPLE)
            good=answer==q
            for key in ('all','q'+str(q.bit_length()-1),'sr'+str(source)+str(receiver)):
                metrics['/'.join((mode,method,key))].update(n=1,exact=good,
                    excluded=not answer&q,uncertain=answer.bit_count()>1,
                    timely=timely and good)
            if mode!='audit':
                group=batches[mode,method,c,source,receiver]
                check(q not in group)
                group[q]=good,good and timely,answer

    for _,h in hist.items():
        check(h['stable']==h['switch']==h.get('audit',h['stable']))
    for (mode,method,c,s,r),group in batches.items():
        check(set(group)==set(MAP))
        paired[mode+'/'+method].update(n=1,q03=group[1][0] and group[8][0],
                   q05=group[1][0] and group[32][0],all3=all(v[0] for v in group.values()),
                   timely3=all(v[1] for v in group.values()))
        if mode=='stable':
            for goal,answer in group.items():
                direct=batches[mode,'overpay',c,s,r][goal]
                switches[method].update(n=1,gains=answer[0] and not direct[0],
                    losses=direct[0] and not answer[0],same=direct[2]==answer[2])
    def summary(v):
        a=sorted(v)
        return dict(n=len(a),minimum=a[0],median=a[len(a)//2],
                    p95=a[(95*len(a)-1)//100],maximum=a[-1],zero=a.count(0))
    return dict(observations=len(before),metrics=metrics,paired=paired,
                compared_to_overpay=switches,timing={k:summary(v) for k,v in timing.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(main(),indent=2,sort_keys=True)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(sha256(raw).hexdigest())
