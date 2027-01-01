"""441D. Exact finite-archive extrema for arbitrary missing completion codes.

Only the observed code is optional. Every operation and its serial lane is
retained. A separate path may attain each bound. No timers or actuation.
"""
from collections import defaultdict
from functools import lru_cache
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture441c import fit, hidden, TYPES, require, PHASES
from capture403 import records

METHODS = ('fixed','coarse','marginal')
STATES = range(8)
KEYS = [s+str(q) for s in ('q','to_q') for q in PHASES]
METRICS = ['n','min_h','max_e','point_h','point_e','all_hidden_h','all_hidden_e']
for tag in TYPES:
    METRICS.extend([tag+'_h',tag+'_e'])


def bounds(rows):
    # State bit zero is the most recently finished call. All eight states
    # are allowed at entry, with dummy bits ignored if history is short.
    h = e = [0]*8
    prev = -3
    for i,correct,excluded in rows:
        gap = i-prev
        require(gap>0)
        if gap>=3:
            h0,e0 = min(h),max(e)
            h = [h0+k for k in correct]
            e = [e0+k for k in excluded]
        else:
            width = 8>>gap
            reachable_h = [min(h[j::width]) for j in range(width)]
            reachable_e = [max(e[j::width]) for j in range(width)]
            h = [correct[j]+reachable_h[j>>gap] for j in STATES]
            e = [excluded[j]+reachable_e[j>>gap] for j in STATES]
        prev = i
    return min(h),max(e)


def self_test():
    from random import Random
    rng = Random(441)
    for length in range(1,11):
        for _ in range(16):
            rows = []
            for i in range(length):
                if rng.randrange(3)==0:
                    continue
                values = [rng.randrange(3) for _ in range(1<<min(3,i))]
                flags = [values[j%len(values)] for j in STATES]
                rows.append((i,[int(x==1) for x in flags],[int(x==2) for x in flags]))
            def replay(code):
                h = e = 0
                for i,correct,excluded in rows:
                    state = sum(code[i-k-1]<<k for k in range(min(i,3)))
                    h += correct[state]
                    e += excluded[state]
                return h,e
            trials = [replay(bits) for bits in product((0,1),repeat=length)]
            require(bounds(rows)==(min(x for x,_ in trials),max(x for _,x in trials)))


def empty():
    return dict.fromkeys(METRICS,0)


@lru_cache(None)
def pattern(i,tag):
    return sum(int(hidden(i-k-1,tag))<<k for k in range(min(i,3)))


def accumulate(dest,rows):
    n = len(rows)
    h,e = bounds(rows)
    values = [n,h,e,sum(min(r) for _,r,_ in rows),sum(max(r) for _,_,r in rows),
              sum(r[7] for _,r,_ in rows),sum(r[7] for _,_,r in rows)]
    for tag in TYPES:
        values.extend(sum(row[j][pattern(row[0],tag)] for row in rows) for j in (1,2))
    require(0<=values[3]<=h<=min(values[5::2])<=n)
    require(0<=max(values[6::2])<=e<=values[4]<=n)
    for k,v in zip(METRICS,values,strict=True):
        dest[k] += v


def evaluate():
    original,expanded,table,_,_ = fit()
    def maximum(p):
        return 1 << max(PHASES,key=p.__getitem__)

    @lru_cache(None)
    def outcomes(history,op):
        states = []
        for mask in STATES:
            past = tuple((a,None if mask & (1<<(len(history)-1-j)) else c)
                         for j,(a,c) in enumerate(history))
            key = past,op
            first = (maximum(table[key][0]) if key in original.table else 63)
            coarse = maximum(table[key][-1]) if key in table else 63
            new = expanded.table.get(key,63)
            require(first==63 or first==coarse==new)
            states.append((first,coarse,new))
        return tuple(zip(*states,strict=True))

    per = {source:{m:{k:empty() for k in KEYS} for m in METHODS}
           for source in ('r04','r05','r06','total')}
    counts = defaultdict(int)
    for (name,k,lines),(name2,k2,labels) in zip(records(),records(True),strict=True):
        require((name,k)==(name2,k2))
        counts[name] += 1
        for line,truth in zip(lines,labels,strict=True):
            history = ()
            last = None
            baskets = defaultdict(list)
            for i,((_,op,code),q) in enumerate(zip(line,truth,strict=True)):
                flag = 1<<q
                for method,possible in zip(METHODS,outcomes(history,op),strict=True):
                    row = (i,tuple(int(a==flag) for a in possible),
                           tuple(int(not a & flag) for a in possible))
                    baskets[method,'q'+str(q)].append(row)
                    if last is not None and last!=q:
                        baskets[method,'to_q'+str(q)].append(row)
                history = (*history,(op,code))[-3:]
                last = q
            for (method,key),rows in baskets.items():
                accumulate(per[name][method][key],rows)

    require(sum(counts.values())==276 and counts['r06']==216)
    ref = json.loads((HERE/'results441c.json').read_bytes())['groups']
    for method in METHODS:
        for key in KEYS:
            combined = per['total'][method][key]
            for metric in METRICS:
                combined[metric] = sum(per[src][method][key][metric] for src in counts)
            for tag in TYPES:
                g = ref[tag+'/'+key]
                expected = g['answers'][method+'_max']
                line = per['r06'][method][key]
                require((line['n'],line[tag+'_h'],line[tag+'_e'])==
                        (g['n'],expected['correct'],expected['excluded']))
        # 424C uses the serial rows, excluding the 2,320 unassigned in 440A.
        require(sum(per['total'][method]['q'+str(q)]['n'] for q in PHASES)==202466)
        require(sum(per['total'][method]['to_q'+str(q)]['n'] for q in PHASES)==3005)
    for methods in per.values():
        for groups in methods.values():
            for row in groups.values():
                n = row['n']
                row['meets'] = None if not n else (5*row['min_h']>=4*n and 20*row['max_e']<=n)
    return dict(records=counts,groups=per)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']))
    self_test()
    doc = evaluate()
    target = HERE/'results441d.json'
    if sys.argv[1]=='--collect':
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    require(json.loads(target.read_bytes())==doc)
    print(doc['records'])
    for src,methods in doc['groups'].items():
        for method,groups in methods.items():
            print(src,method,'failed',[k for k,v in groups.items() if v['meets'] is False])
