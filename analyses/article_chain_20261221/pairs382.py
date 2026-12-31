"""Post hoc paired outcomes by target phase, kept separate from position counts."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from spacing382 import SEAL, model, forecasts, labelled, require, verify_or_write, digest


def measure(rows):
    expected=json.loads(SEAL.read_bytes())['forecasts']
    require(digest(rows)==expected)
    result=defaultdict(Counter)
    paired=json.loads((HERE/'results382b.json').read_bytes())['pairs']
    for (name,lengths,groups),(src,_,lines) in zip(rows,labelled(),strict=True):
        require((name,lengths)==(src,tuple(map(len,lines))))
        for method,items in groups.items():
            present=set()
            for i,j,base,other,minimum in items:
                x,op,p=lines[0][i]
                y,act,q=lines[1][j]
                if not y or p!=q:
                    continue
                require(x==0 and op==act)
                tag=method+'/q'+str(y)
                present.add(tag)
                ok=base==(1,1<<y)
                close=minimum[2]>=3
                first=j>0 and lines[1][j-1][0]!=y
                result[tag].update(n=1, joint=ok and close, known=ok, first=first,
                                   first_joint=ok and close and first,
                                   first_ever=j==0, distinct_ranks=i!=j)
            for tag in present:
                result[tag]['records']+=1
    for method,key in [('order','order_strict'),('path','path_contrast')]:
        for label,metric in [('n','n'),('joint','spaced'),('known','known')]:
            require(sum(r[label] for t,r in result.items() if t.startswith(method+'/'))
                    ==paired[key][metric])
    return dict(seal=expected,groups=dict(result))


if __name__=='__main__':
    data=measure(list(forecasts(model())))
    verify_or_write('pairs382.json',data)
    print(data['groups'])
