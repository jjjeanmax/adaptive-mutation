"""Only closed pure toy functions. Do not pass plugins, external code or data."""
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter_ns as now
from random import Random
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture414 import fixtures, prepare, projection, apply_result, sensitivity, evidence
from capture413b import require, digest, commit, verify_or_write
from phase_use_catalogue414 import compile_use, HEADERS, ROWS, with_routine


def switching(x):
    # The effect changes even though the value always equals projection 1.
    # This proves that agreement over the entire input cannot certify intent.
    return (3 if x[0]==x[1]==x[4] else 1), (x[0],x[1])


def header(x):
    return sum(v<<i for i,v in enumerate(reversed(x[-4:])))


def capture():
    cache,build,answers = {},[],[]
    order = [(n,b) for n in range(6) for b in range(3)]+[(6,0)]
    Random(4141).shuffle(order)
    for n,b in order:
        use = prepare(n,b) if n<6 else switching
        output = lambda x: use(x)[1]
        a = now()
        obj = compile_use(output)
        build.append(now()-a)
        cache[n,b] = obj
        old = evidence(sensitivity(output,0),sensitivity(output,1))[0]
        for j in range(16):
            for known in range(16):
                fixed = obj.predict(known,j,constant=True)
                free = obj.predict(known,j)
                errors = [obj.predict(known,j^(1<<k),constant=True) for k in range(4)]
                answers.append((n,b,j,known,old,fixed,free,errors))
    rows,labels = [],[]
    for block,_,truth in fixtures():
        labels.append(truth)
        case = []
        for n in block['transform']:
            obj = cache[n,block['branch']]
            # The actual work function is bound to the task at preparation.
            x = block['payload'][:10]
            a = now()
            j = header(x)
            predicted = obj.predict(15,j,constant=True)
            result = with_routine(predicted)
            dt = now()-a
            free = obj.predict(15,j)
            blind = obj.predict(0,0,constant=True)
            case.append((j,predicted,free,blind,result,dt))
        rows.append((block['kind'],case))
    require(digest(labels)==json.loads((HERE/'seal414.json').read_bytes())['label_hash'])
    return [answers,build,rows]


def add(store,key,mask,n,weight=1):
    store[key].update(n=weight,correct=weight*int(mask==1<<n),
                      excluded=weight*int(not mask&(1<<n)))


def spans(a):
    s = sorted(a)
    return dict(n=len(s),median_low=s[(len(s)-1)//2],p95=s[(95*len(s)-1)//100],
                low=s[0],high=s[-1])


def score(data):
    a,build,rows=data
    totals = defaultdict(Counter)
    for n,b,j,k,old,fixed,free,errors in a:
        use = prepare(n,b) if n<6 else switching
        ref = Counter(use(row+HEADERS[j])[0] for row in ROWS)
        section = 'catalogue' if n<6 else 'switch'
        for target,count in ref.items():
            add(totals,section+'_fixed_'+str(k.bit_count()),fixed,target,count)
            add(totals,section+'_free_'+str(k.bit_count()),free,target,count)
            if k==15:
                add(totals,section+'_prior',old,target,count)
                for answer in errors:
                    add(totals,section+'_wrong_bit',answer,target,count)
            require(free & (1<<target))
            if n<6:
                require(fixed & (1<<target))
    stamps=[]
    for (kind,case),(b,_,(side,q)) in zip(rows,fixtures(),strict=True):
        require(kind==b['kind'])
        pairs = defaultdict(list)
        for i,(j,fixed,free,blind,safe,dt) in enumerate(case):
            role = q if side==i else 0
            target = q if side==i or kind=='shared' else 0
            x = b['payload']
            from score414 import oracle
            actual = apply_result(prepare(b['transform'][i],b['branch']),x)
            require(j==header(x[:10]) and actual==[oracle(target,list(x[:10]))])
            for tag,m in [('fixed',fixed),('free',free),('blind',blind)]:
                add(totals,'use_'+tag,m,target)
            for tag,m in [('forced',fixed),('safe',safe),('free',with_routine(free)),
                          ('blind',with_routine(blind))]:
                for group in ('all',kind,'q'+str(role)):
                    add(totals,'phase_'+group+'_'+tag,m,role)
                pairs[tag].append((m==1<<role,not m&(1<<role)))
            stamps.append(dt)
        for tag,z in pairs.items():
            for group in ('all',kind):
                totals['pair_'+group+'_'+tag].update(n=1,correct=int(all(v for v,_ in z)),
                                                       excluded=int(any(v for _,v in z)))
    return dict(seal=digest(data),prepare_ns=spans(build),lookup_ns=spans(stamps),
                totals=totals)


if __name__=='__main__':
    # The first timed run had an oracle bytes vs list mismatch after sealing.
    # No materialized source rows exist for that run. Preserve its seal.
    require((HERE/'seal414b.json').exists() and not (HERE/'seal414b2.json').exists())
    data = capture()
    facts = [data[0],[(kind,[c[:-1] for c in case]) for kind,case in data[2]]]
    commit(data,dict(rules=len(data[1]),cases=len(data[2]),queries=len(data[0]),
                     content=digest(facts)), 'seal414b2.json')
    result = score(data)
    verify_or_write('results414b.json',result)
    print(result['totals']['use_fixed'])
