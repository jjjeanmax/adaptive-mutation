"""An optimistic count, not a learned model or a transfer estimate."""
import gzip
import json
import sys
from pathlib import Path
from collections import Counter,defaultdict
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'attempt62'))
import audit62 as audit
from run62 import check, wire, digest, tags, ALL

def semantic(p, details):
    s=p['scope']
    group, mine=tags(s).values()
    req=p['live']['request']
    account=s['accounts']
    side=account.index(req['destination'])
    shapes=(req['source'],req['field'],req['select'],req['channel'] is not None)
    rows=[]
    table={r['ticket']:account.index(r['destination']) for r in p['routes']}
    check(len(table)==len(p['routes']))
    for r in p['orders']:
        t=r['ticket']
        rows.append((r['attempt']==mine, r['version'], -1 if t is None else table[t]^side))
    movements=[]
    for r in p['postings']:
        change=[v-u for u,v in zip(r['before'],r['after'])]
        check(change in ([0,1],[1,0]))
        movements.append((r['attempt']==mine,change.index(1)^side))
    check(all(r['group']==group for r in p['orders']+p['postings']))
    extra=(side,s['key'][6]) if details else ()
    return (shapes,tuple(sorted(rows)),tuple(sorted(movements)),extra)


def classes(events,rows,details):
    hist=defaultdict(Counter)
    predictions=defaultdict(set)
    for i,r in enumerate(rows):
        p=events[i//2]['input'][i%2]
        x=semantic(p,details)
        hist[x][r['truth']]+=1
        predictions[x].add(tuple(tuple(r['judged'][m]['answer']) for m in audit.ARMS))
    check(all(len(p)==1 for p in predictions.values()))
    return hist


def bound(hist, budget):
    # A singleton wins the modal count and excludes all other rows in the cell.
    # A larger set can avoid all cost but earns no singleton hits. Even wrong-only
    # sets cannot improve either objective. Pooling allowed exclusions relaxes
    # the six constraints. No receipt deadline is charged here.
    options=[(sum(g.values())-max(g.values()), max(g.values())) for g in hist.values()]
    hits=[0]*(budget+1)
    for cost,value in options:
        hits=[max(old,hits[b-cost]+value) if b>=cost else old for b,old in enumerate(hits)]
    # Cross-check by minimizing errors at each requested number of hits.
    # Below each step best[k] is the minimum exclusions for AT LEAST k hits.
    best=[0]
    unreachable=1+sum(c for c,_ in options)
    for cost,value in reversed(options):
        prev=best
        best=[min(prev[k] if k<len(prev) else unreachable, cost+prev[max(0,k-value)])
              for k in range(len(prev)+value)]
    check(hits[-1]==max(i for i,v in enumerate(best) if v<=budget))
    # Independent inequality: H <= 2E + sum(max(0, v-2c)).
    penalty=sum(max(0,v-2*c) for c,v in options)
    check(hits[-1]<=penalty+2*budget)
    return dict(cells=len(hist),ambiguous=sum(len(g)>1 for g in hist.values()),
                rows_in_ambiguous=sum(sum(g.values()) for g in hist.values() if len(g)>1),
                ignoring_error_budget=sum(v for c,v in options),pooled_max=hits[-1],
                weighted_intercept=penalty,weighted_max=penalty+2*budget,
                distribution=[list(pair)+[n] for pair,n in sorted(Counter(options).items())]),best


def main():
    rows=audit.replay('full')
    raw=gzip.decompress((HERE/'attempt62/full/observed.jsonl.gz').read_bytes())
    check(digest(raw)=='2d54c1ad9b787af59f96ab258e8cf94b02c153b428ad15682f0fddc360999ab4')
    events=list(map(json.loads,raw.splitlines()))
    sizes=Counter(r['truth'] for r in rows)
    check(set(sizes)==set(ALL))
    caps={k:n//20 for k,n in sizes.items()}
    minima={k:(4*n+4)//5 for k,n in sizes.items()}
    out=dict(denominators=dict(sizes),caps=caps,minima=minima,allowed=sum(caps.values()),
             required=sum(minima.values()),archive=digest(raw))
    for details,label in ((False,'relative'),(True,'with_position')):
        table,best=bound(classes(events,rows,details),out['allowed'])
        table['min_excluded_at_required']=best[out['required']]
        out[label]=table
    return out


if __name__=='__main__':
    data=main()
    path=HERE/'bound62.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print(data['required'],data['allowed'])
    for k in ('relative','with_position'):
        print(k,{p:q for p,q in data[k].items() if p!='distribution'})
