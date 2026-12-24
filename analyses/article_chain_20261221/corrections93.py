"""Count genuine changes of a wrong singleton on the anchor grid, after replay."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit91 import anchors, bisect_left, check, rows, runs, read
from audit93 import METHODS
from diagnostic93 import MODES


def mistakes(records,log):
    stats = {m:Counter() for m in METHODS[1:]}
    episodes = {m:set() for m in stats}
    bins = {m:Counter() for m in stats}
    for uid,(p,ts,qs) in records.items():
        for i,(q,_,valid,calls) in enumerate(anchors(log[uid],ts,qs)):
            prior = calls[0]
            if prior in (6,q):
                continue
            t = (i+1)*200000000
            j = bisect_left(ts,t)-1
            check(j>=0 and q==qs[j])
            repeated = j>0 and qs[j-1]==prior
            early = j>0 and t-ts[j]<=200000000
            for m,call in zip(METHODS[1:],calls[1:],strict=True):
                c = stats[m]
                c['previous_errors'] += 1
                c['repeated'] += int(repeated)
                c['repeated_first200'] += int(repeated and early)
                if call==6:
                    c['unknown'] += 1
                elif call!=q:
                    c['still_wrong'] += 1
                elif not valid:
                    c['late'] += 1
                else:
                    c['corrected'] += 1
                    episodes[m].add((uid,j))
                    bins[m][p,prior,q,early] += 1
    out = {}
    for m,c in stats.items():
        out[m] = dict(totals=dict(c),runs=len({u for u,j in episodes[m]}),
                      intervals=len(episodes[m]),
                      corrections=[dict(profile=p,prior=a,truth=b,first200=early,n=n)
                                   for (p,a,b,early),n in sorted(bins[m].items())])
    return out


def compute(root):
    records = runs(root)
    out = {}
    for mode in MODES:
        result = read(mode+'93_result')
        path = HERE/(mode+'93_trace.json')
        check(hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==result['trace'])
        out[mode] = mistakes(records,rows(mode,93,METHODS,records))
        for m,item in out[mode].items():
            c = item['totals']
            true = result['r06'][m]['paired']['cut'][1]
            check([c.get(k,0) for k in ('corrected','still_wrong','unknown','late')]==true)
            check(sum(true)==c['previous_errors'])
    return out


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    result = compute(Path(root))
    if flags:
        with (HERE/'corrections93.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('corrections93'))
    for mode,out in result.items():
        print(mode,[v['totals'].get('corrected',0) for v in out.values()])
