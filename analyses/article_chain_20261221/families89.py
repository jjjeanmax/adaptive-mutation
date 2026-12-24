"""Count heterogeneous families without treating repeated windows as trials."""
from collections import defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cadence85 import HERE,DENSE,check,read,sha,write,runs,PROFILES,timeline,windows
from measure89 import METHODS,PIN,MODES


def diagnostic(archive,mode):
    path = HERE/(mode+'89_trace.json')
    result = read(HERE/(mode+'89_result.json'))
    log = read(path)
    check(result['trace']==sha(path) and log['selection']==PIN and log['methods']==list(METHODS),'input')
    rows = {p:defaultdict(list) for p in PROFILES}
    for r,(rid,obs) in zip(archive,log['runs'][36:],strict=True):
        check(rid==r['run_id'],'unpaired')
        rows[r['profile']][r['family']].append(timeline(r,DENSE,[(v[0],v[3]) for v in obs]))
    report = {}
    for p,by in rows.items():
        check(len(by)==36 and all(len(r)==2 for r in by.values()),'paired runs')
        cells = [[] for _ in range(6)]
        for idx,key in enumerate(sorted(by)):
            w = windows(by[key],stride=4)
            for q,n in enumerate(w['denominators']):
                if n:
                    cells[q].append(dict(index=idx,n=n,timely=w['timely'][q],
                                     wrong=w['excluded'][q],met=q in w['pass_both']))
        for q,cell in enumerate(cells):
            for field,field2 in [('n','denominators'),('timely','timely'),('wrong','excluded')]:
                check(sum(r[field] for r in cell)==result['profiles'][p]['history']['cut'][field2][q],
                      'sum over families')
        report[p] = [dict(q=q,total=len(c),passed=sum(x['met'] for x in c),rows=c)
                     for q,c in enumerate(cells)]
    return dict(trace=sha(path),method='history',profiles=report)


if __name__=='__main__':
    data = runs(Path(sys.argv[1]),'r06')
    dest = HERE/'families89.json'
    result = {mode:diagnostic(data,mode) for mode in MODES}
    if sys.argv[2:]==['--write']:
        write(dest,result)
    else:
        check(result==read(dest),'families')
    print(result['clean']['profiles']['slower_agent'][5])
