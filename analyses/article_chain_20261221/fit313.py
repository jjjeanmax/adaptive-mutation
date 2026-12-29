"""Two fixed feature sets, pooled full and matched histories. No test tuning."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs313 as p
from inputs313 import check, x
import fit306 as f
from fit306 import np, threadpool_limits


def samples(root,part):
    check(part in ('train','validation'))
    xx, yy = [[],[]], [[],[]]
    for r in p.rows(root,part):
        for mode in x.MODES:
            for include in (False,True):
                lanes = p.state()
                for e,j in p.wire(r,mode):
                    if e[1] and not (include or e[5]):
                        continue
                    data = p.step(lanes,e)
                    if j is not None:
                        q = r['calls'][j][6]
                        for i,features in enumerate(data[1:3]):
                            if features is not None:
                                xx[i].append(features)
                                yy[i].append(q)
    print(part,list(map(len,xx)),flush=True)
    return [(np.asarray(a,float),np.repeat(np.asarray(b)[:,None],2,axis=1))
            for a,b in zip(xx,yy,strict=True)]


def fit(root):
    train = samples(root,'train')
    val = samples(root,'validation')
    result = {}
    for key,(a,b),(c,d) in zip(('partial','blind'),train,val,strict=True):
        model,stats = f.learn(a,b,c,d,a.shape[1])
        result[key] = dict(weights=model,validation=stats['request'],temp=stats['temperature'],
                           counts=np.bincount(b[:,0]).tolist())
        print(key,stats['request'],flush=True)
    x.save(p.WEIGHTS,dict(models=result,files=p.pins(),
                           sklearn=f.sklearn_version,numpy=np.__version__))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]))
