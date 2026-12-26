"""Post hoc upper bound for fixed GUIDE votes. Never select a prediction at runtime."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import sys

import association185 as data
from association185 import TP,BP,HERE,check
from prefix171 import bounds

SCORED='43083d8084cc020fed41d387f54be330515a04157050d0bd457fa9e4afe06ab8'


def exact(edges):
    # Independent exhaustive enumeration over only signatures that occurred.
    states=sorted(set(x for edge in edges for x in edge))
    check(len(states)<=10,'unexpected number of ternary combinations')
    tally=Counter(edges)
    best=0
    for v in product((False,True),repeat=len(states)):
        flag=dict(zip(states,v,strict=True))
        best=max(best,sum(n for (x,y),n in tally.items() if flag[x] and not flag[y]))
    result=bounds(edges)
    check(result['oracle_both']==best,'independent bounds disagree')
    return dict(result,observed_states=len(states))


def analyze(pairs,labels,predictions,j):
    mixed=[(a,b) if labels[a]==TP else (b,a) for a,b in pairs if {labels[a],labels[b]}=={TP,BP}]
    edges=[(predictions[x][j],predictions[y][j]) for x,y in mixed]
    views={}
    for name,p in [('address',lambda x:x[1]),('association',lambda x:x[2]),('joint',lambda x:x)]:
        views[name]=exact([(p(x),p(y)) for x,y in edges])
    views['mixed']=len(mixed)
    return views


def run(path,write):
    raw=data.SCORE.read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==SCORED,'wrong scores')
    table=json.loads(raw)
    lock,pairs,desc,forecasts=data.freeze(path)
    data.save(data.LOCK,lock,False)
    labels=data.grades(path)
    out={}
    for side,group in pairs.items():
        out[side]={}
        for j,(tag,_) in enumerate(data.CUTOFFS):
            fixed=table['groups'][side][tag]
            check(data.comparison(group,desc,forecasts,labels,j,fixed['mixed_sha256'])==fixed,
                  'mixed pairs or votes changed')
            v=analyze(group,labels,forecasts,j)
            check(v['joint']['same']==fixed['links']['same_votes'],'different features')
            out[side][tag]=v
    data.save(HERE/'bound185.json',dict(groups=out,source=SCORED,
              post_hoc=True,phase_validation=None),write)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'bad arguments')
    run(Path(sys.argv[1]),bool(sys.argv[2:]))
