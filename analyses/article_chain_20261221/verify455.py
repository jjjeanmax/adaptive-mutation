"""Cross-check aggregates, timing splits and assignment extrema on small cases."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture455 import fit,graph,c,require,sequence,load,ALL,NAMES,WIDTH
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


def saved():
    for tag in ('455','455b','455c','455d'):
        require(load('results'+tag+'.json')['seal']==load('seal'+tag+'.json'))
    v = load('results455.json')['scores']
    for name in NAMES:
        for tag,r in v['total'][name].items():
            for field,pair in r.items():
                require(pair==[sum(v[k][name][tag][field][i] for k in ('r04','r05','r06'))
                               for i in range(2)])
    for name in ('either','prior_gap'):
        for archive,m in v.items():
            for q in range(6):
                a = m[name][f'q{q}']
                require(5*a['bound'][0]>=4*a['n'][1] and 20*a['miss_bound'][1]<=a['n'][0])
            first = m[name]['first_q0']
            require(first['available']==[0,0])
    b,d = (load('results455'+k+'.json') for k in ('b','d'))
    require(b['seal']['observations']==d['seal']['observations'])
    for name in NAMES:
        for x,y in zip(b['seal']['orders'],d['seal']['arms'],strict=True):
            a,cells = b['metrics'][x],d['metrics'][y]
            for tag in a.keys() & cells.keys():
                require(a[tag]['n']==cells[tag]['n'])
                for field in ('h','e'):
                    require(a[tag][name][field]==cells[tag][name][field])
            require(a['lag_7'][name]['changed']==0)
    for arm in ('read_bad','notice_bad'):
        group = b['metrics'][arm]['affected']
        r,t = group['returns'],group['either']
        require(r['e']>t['e'] and r['h']<=t['h'] and r['timely']<=t['timely'])
    for suffix in ('','_bad'):
        a,z = (d['metrics'][k+suffix]['all'] for k in ('direct','prepared'))
        require(z['before']==0 and z['seen']<a['seen'] and z['either']['timely']>a['either']['timely'])
    s = load('integer455.json')
    require(s['witness']['target_counts']==[7215,964,802])
    require(s['optima']['all']['bounded']['shortfall']==1825)
    print('aggregates passed')


if __name__=='__main__':
    saved()
    print('explicit assignments:',verify_small())
