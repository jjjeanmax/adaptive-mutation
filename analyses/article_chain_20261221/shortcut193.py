"""Descriptive shortcut and endpoint audit after the registered comparison."""
from collections import defaultdict, Counter
from statistics import median
import json
import sys
import score193b as s


def projection(items):
    groups = defaultdict(Counter)
    for features,q in items:
        groups[features][q]+=1
    return dict(n=sum(sum(z.values()) for z in groups.values()),cells=len(groups),
                best_single=sum(max(z.values()) for z in groups.values()),
                mixed=sum(len(z)>1 for z in groups.values()),
                smallest_nonzero=min(min(z.values()) for z in groups.values()))


def evaluate():
    jobs,calls = s.load()
    summary = {}
    for fault in (0,1):
        observations = defaultdict(list)
        counts = defaultdict(Counter)
        pairs = []
        for rid,row in jobs.items():
            sid,lane,pos,n,f,p,q,x,y = row
            if fault != f:
                continue
            s.verify(row,calls[rid])
            _,plain,full,pre = calls[rid]
            first,second = map(tuple,pre[8:10])
            for name,has in [('P',(p,)),('X',first),('Y',second),('PX',(p,*first)),
                             ('PY',(p,*second)),('XY',first+second),
                             ('PXY',(p,*first,*second))]:
                observations[name].append((has,q))
            same = (first[0]^second[0])==(first[1]^second[1])
            counts[q].update(n=1, equal=same)
            if s.in_time(plain,pre,next_page=True) and pre[10][0]==1<<q:
                pairs.append((plain[6]-plain[1],pos))
        controls = [calls[k][1][6]-calls[k][1][1] for k,v in jobs.items() if v[4]==fault]
        early = dict(n=len(pairs),above_median=sum(x>median(controls) for x,_ in pairs),
                     above_4000=sum(x>4000 for x,_ in pairs),first=sum(p==0 for _,p in pairs),
                     shortest_apply=min(v[3][5]-v[3][1] for k,v in calls.items()
                                        if jobs[k][4]==fault))
        summary['error' if fault else 'clean'] = dict(equality=counts,early=early,
            projections={k:projection(v) for k,v in observations.items()})
    return summary


if __name__=='__main__':
    s.check(sys.argv[1:] in ([],['--write']))
    summary = evaluate()
    raw = json.dumps(summary,indent=2,sort_keys=True)+'\n'
    path = s.ROOT/'shortcut193.json'
    if sys.argv[1:]:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    else:
        s.check(raw==path.read_text(encoding='utf8'))
    for tag,data in summary.items():
        print(tag,{k:v['best_single'] for k,v in data['projections'].items()},
              data['equality'],data['early'])
