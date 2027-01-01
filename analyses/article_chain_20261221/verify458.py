"""Cross-check aggregates, timing splits and assignment extrema on small cases."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture458 import fit,graph,c,require,sequence,load,NAMES,WIDTH
from capture455 import ALL
from capture458c import capture as collect, items
from capture458d import VALUES
from collections import defaultdict
from score440 import render,bounds
from score454 import new_table,record


def verify_small():
    model = fit()
    stats = Counter()
    for k,(_,_,row,_) in enumerate(c.inputs(False)):
        seq = sequence(row)
        links = c.ref.compatibility(c.ref.direct(row),row['clients'])
        calls = [(t,i,e) for t,i,e in seq if i is not None and t<row['observation_end_s']]
        pairs = sum(links[i][0]=='ambiguous' for _,i,_ in calls)//2
        if pairs>5 or stats[pairs]>=2:
            continue
        stats[pairs] += 1
        scored = []
        for order in product((0,1),repeat=pairs):
            lanes = iter(v for j in order for v in (j,1-j))
            history = [(),()]
            out = []
            for t,i,e in calls:
                actor = links[i][0]
                lane = next(lanes) if actor=='ambiguous' else c.ref.ACTORS.index(actor)
                op = c.operation(e)
                values = ((ALL,)*len(NAMES) if (k+len(out))%32<4
                          else model.issue(history[lane],op))
                out.append((lane,values,0,0,0))
                history[lane] = history[lane][1-WIDTH:]+((op,e['status']),)
            require(next(lanes,None) is None)
            v = new_table(NAMES)
            record(v,NAMES,row,out)
            scored.append(v)
        edges,peak,n = graph(row,seq,k,model.issue)
        require(n==len(calls))
        for j,name in enumerate(NAMES):
            parts = [([[a[j],b[j]] for a,b in pred],choices) for pred,choices in edges]
            for tag,v in render(bounds(row,parts)).items():
                if tag=='unresolved':
                    continue
                for field,raw in (('n','n'),('available','available'),('bound','h'),('miss_bound','e')):
                    x = [r[name][tag][raw] for r in scored]
                    require(v[field]==[min(x),max(x)])
        if sum(stats.values())==12:
            break
    require(len(stats)==6 and sum(stats.values())==12)
    return sum(count*2**p for p,count in stats.items())


def conflicts():
    records,pins,_ = collect(False)
    from capture458c import seal_digest
    require(seal_digest(pins)==load('seal458c.json')['observations'])
    truth = dict(items(True,False))
    hist = defaultdict(lambda:defaultdict(Counter))
    for key,mode,h,status,order,answers in records:
        require(status==200 and answers['allow'][2] is not None)
        cat = 'repeat'+key[1] if key[0]=='routine' else 'q'+str(truth[key])
        hist[mode][h][cat]+=1
    for mode,cells in hist.items():
        ambiguous = [v for v in cells.values() if v['q5'] and v['repeat3']]
        # Bound for binary actions depending only on the observed prefix.
        # At most 3 errors can be made on any one group of 64 routine jobs.
        n = sum(v['q5'] for v in cells.values())
        worst = sum(v['q5'] for v in ambiguous)
        require(n==54 and all(v['repeat3']>=4 for v in ambiguous))
        require(sum(v['repeat3'] for v in ambiguous)==64 and worst==51)
        require(n-worst==3)
        print(mode,len(cells),'prefixes, shared',len(ambiguous),'groups, deterministic ceiling',n-worst,n)
        # Fractional relaxation: allow a shared probability of withholding for
        # each history, and spend 5% of the 64 routine trials in expectation.
        from fractions import Fraction
        upper = Fraction(n-worst)
        budget = Fraction(64,20)
        for v in sorted(ambiguous,key=lambda v:Fraction(v['q5'],v['repeat3']),reverse=True):
            used = min(budget,v['repeat3'])
            upper += used*Fraction(v['q5'],v['repeat3'])
            budget -= used
        require(upper<8)
        print('expected ceiling, numerator',str(upper),'of',n)


def guarantee():
    # The mandatory answers themselves can disclose other fields to a reader
    # who already knows one field. Check every possible (snapshot,known field).
    groups = defaultdict(list)
    for x in VALUES:
        for i,v in enumerate(x):
            groups[i,v,sum(x[:3])>=2,sum(x[3:])>=2].append(x)
    leaked = 0
    for (i,v,a,b),rows in groups.items():
        if any(len({r[j] for r in rows})==1 for j in range(6) if j!=i):
            leaked += len(rows)
    require(leaked==96)
    print('mandatory answers alone imply disclosure in',leaked,'of 384')
    data = load('results458d.json')['stats']
    for mode,rules in data.items():
        for key in ('reserved','fixed'):
            m = rules[key]
            require(m['both']==m['n'] and m['extra']==0 and
                    m['informed_leak']*384==leaked*6*m['n'])
        require(rules['per_task']['disclosed']==rules['allow']['disclosed'])


def saved():
    for tag in ('458','458b','458c','458d'):
        require(load('results'+tag+'.json')['seal']==load('seal'+tag+'.json'))
    v = load('results458.json')['scores']
    for name in NAMES:
        for tag,r in v['total'][name].items():
            for field,pair in r.items():
                require(pair==[sum(v[k][name][tag][field][i] for k in ('r04','r05','r06'))
                               for i in range(2)])
    for name in ('either','prior_gap'):
        for archive,m in v.items():
            require(m[name]==load('results455.json')['scores'][archive][name])
    for g in v.values():
        for q in range(6):
            a = g['anchored'][f'q{q}']
            require(5*a['bound'][0]>=4*a['n'][1] and 20*a['miss_bound'][1]<=a['n'][0])
    guarantee()


if __name__=='__main__':
    saved()
    if sys.argv[1:]==['--archives']:
        print('explicit assignments',verify_small())
        conflicts()
    else:
        require(not sys.argv[1:])
