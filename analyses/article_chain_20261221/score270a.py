"""Compare predictions only after the outcome stream has been fixed."""
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import sys
import outcome270a as f
from predict270a import check, digest, write, read, HERE, pack, freeze, ARMS
OUTCOMES='02b5c1e24fc9e82d5a6a38c795e5dab9869adc44bc78d86dfb83c044453f28a8'


def compare(x,y,left,right):
    if not left or not right:
        return 'unknown'
    if any(not left.intersection(v) for v in x) or any(not right.intersection(v) for v in y):
        return 'wrong'
    if any(right.intersection(v) for v in x) or any(left.intersection(v) for v in y):
        return 'overlap'
    return 'both'


def match(edges):
    """Max number of vertex-disjoint edges, then min/max successes at this size."""
    nodes=sorted({x for i,j,_ in edges for x in (i,j)})
    links={i:{} for i in nodes}
    for i,j,success in edges:
        check(i!=j and j not in links[i])
        links[i][j]=links[j][i]=int(success)
    @lru_cache(None)
    def solve(left):
        if not left:
            return 0,0,0
        i,*rest=left
        options=[solve(tuple(rest))]
        for j in rest:
            if j in links[i]:
                n,low,high=solve(tuple(k for k in rest if k!=j))
                options.append((n+1,low+links[i][j],high+links[i][j]))
        size=max(x[0] for x in options)
        return (size,min(x[1] for x in options if x[0]==size),
                max(x[2] for x in options if x[0]==size))
    return solve(tuple(nodes))


def score():
    check(digest((HERE/'forecasts270a.json').read_bytes())==f.LOCK)
    stamp,pairs=freeze()
    check(pack(stamp)==(HERE/'forecasts270a.json').read_bytes())
    raw=(HERE/'outcomes270a.json').read_bytes()
    check(digest(raw)==OUTCOMES)
    doc=json.loads(raw)
    check(doc['source']==digest(Path(f.__file__).read_bytes()) and doc['seal']==f.LOCK)
    evidence=json.loads((HERE/'worker270a.json').read_bytes())
    results={k:v['observed'] for k,v in doc['rows'].items()}
    assignments=read('allocation196')
    tasks={r['task']:r for r in evidence['rows']}
    check(tasks.keys()==results.keys() and len(tasks)==34)
    stats=Counter()
    before,after=[],[]
    for k,z in tasks.items():
        w=set(z['paths'])
        binding=assignments[z['group']][k]
        x=results[k]
        check(x[0]==binding['observed'] and len(x)==32)
        check(z['issued']<z['first'] and z['issued']>z['done'])
        stats.update(n=1,scoped=int(bool(w)),matched=int(bool(w) and w==set(binding['dispatch'])),
                     assigned=int(bool(binding['scheduler'])),
                     prefix_inside=sum(bool(w.intersection(t)) for t in x),
                     full_inside=int(all(w.intersection(t) for t in x)),
                     recognised=32*bool(w),distinct=len({t[0] for t in x}))
        if w:
            before.append(z['first']-z['issued'])
            after.append(z['issued']-z['done'])
    parts={}
    for length in (1,32):
        methods={}
        for arm,name in enumerate(ARMS):
            summary,subset,complete,reasons=Counter(),Counter(),Counter(),Counter()
            edges={}
            for i,j,a,b in pairs:
                g=tasks[i]['group']
                check(g==tasks[j]['group'])
                left,right=set(a[arm][1]),set(b[arm][1])
                reasons.update([a[arm][0],b[arm][0]])
                result=compare(results[i][:length],results[j][:length],left,right)
                summary[result]+=1
                u,v=(assignments[g][k]['scheduler'] for k in (i,j))
                if u and v:
                    complete[result]+=1
                    if len(u)==len(v):
                        subset[result]+=1
                edges.setdefault(g,[]).append((i,j,result=='both'))
            optimum=[match(s) for s in edges.values()]
            n,low,high=map(sum,zip(*optimum))
            check(sum(summary.values())==43)
            methods[name]=dict(all=summary,equal_known_size=subset,known=complete,reasons=reasons,
                               nonreused=dict(n=n,minimum=low,maximum=high))
        parts[str(length)]=methods
    check(parts['1']['assignment']['all']==dict(both=36,unknown=4,overlap=3))
    return dict(tasks=stats,launch_before_start_ms=[min(before),max(before)],
                launch_after_download_ms=[min(after),max(after)],methods=parts,
                outcomes=OUTCOMES,forecast=f.LOCK,program=digest(Path(__file__).read_bytes()),
                corporate=None,delivery=None,phase=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    write('score270a',score(),len(sys.argv)==2)
