"""Train only on the already examined development corpus, no label from other splits."""
import json
import math
from pathlib import Path
import sys
import sklearn
import numpy as np
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture309 as c
from match309 import matched
from phase_future_access import Risk


def fit(rows):
    train = [(r[4],r[5]) for r in rows if r[0][0][0] in '0123456789ab']
    val = [(r[4],r[5]) for r in rows if r[0][0][0] in 'cdef']
    c.must(len(train)+len(val)==len(rows))
    table = {}
    x,y = zip(*train)
    for name,k in zip(c.ARMS[:4],(0,1,5,38),strict=True):
        if k:
            model = LogisticRegression(solver='lbfgs',max_iter=1000,tol=1e-10,C=1)
            model.fit(np.log1p(np.asarray(x,float)[:,:k]),y)
            c.must(model.n_iter_[0]<1000)
            par = dict(weights=model.coef_[0].tolist(),intercept=float(model.intercept_[0]))
        else:
            par = dict(weights=[0],intercept=math.log(sum(y)/(len(y)-sum(y))))
        par['threshold'] = 1.
        rank = Risk(par)
        pred = [(rank.predict(xi)[0],yi) for xi,yi in val]
        # At most floor(5% * controls) on calibration data, including ties.
        neg = sorted((p for p,t in pred if not t),reverse=True)
        par['threshold'] = math.nextafter(neg[len(neg)//20],math.inf)
        c.must(0 < par['threshold'] <= 1)
        par['fp'] = sum(p>=par['threshold'] and not t for p,t in pred)
        par['tp'] = sum(p>=par['threshold'] and t for p,t in pred)
        c.must(par['fp']*20<=len(neg))
        table[name] = par
    return dict(params=table,train=[len(y),sum(y)],calibration=[len(val),sum(k for _,k in val)])


if __name__=='__main__':
    data,counts = matched(Path(sys.argv[1]),c.NAMES[0])
    with threadpool_limits(limits=1):
        output = fit(data)
    output.update(files=c.pins(),counts=counts,sklearn=sklearn.__version__,
                  numpy=np.__version__,release=c.u.MANIFEST['revision'])
    buf = (json.dumps(output,indent=2,sort_keys=True)+'\n').encode()
    if not c.WEIGHTS.exists():
        with c.WEIGHTS.open('xb') as f:
            f.write(buf)
    c.must(buf == c.WEIGHTS.read_bytes())
    print(output['train'],output['calibration'])
    for k,v in output['params'].items():
        print(k,v['threshold'],v['fp'],v['tp'])
