"""Learn one deterministic lookup per memory depth, using only training data."""
from collections import defaultdict, Counter
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import sys
import numpy as np
from scipy.optimize import LinearConstraint, Bounds, milp

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import c, digest, records, require
from calibrate364 import read_set
from phase_short_memory424 import ShortMemory


def training():
    histograms = [defaultdict(lambda:[0]*12) for _ in range(4)]
    size = 0
    for name,_,_,_,_,lines in read_set('train'):
        require(name in ('r04','r05'))
        for line in lines:
            size+=len(line)
            for shift in range(-1,32):
                hist = ()
                for i,(op,code,q) in enumerate(line):
                    for d,groups in enumerate(histograms):
                        counts = groups[hist[-d:] if d else (),op]
                        counts[q]+=1
                        if i and line[i-1][2]!=q:
                            counts[6+q]+=1
                    status = None if shift>=0 and (i+shift)%32<4 else code
                    hist = (*hist[-2:],(op,status))
    require(size==37936)
    return histograms


def assign(counts):
    return sum(1<<j for j in range(6) if counts[j])


def fit(groups):
    t = np.array(list(groups.values()),dtype=np.int64)
    n = t.sum(axis=0)
    require(min(n)>0 and sum(n[:6])==37936*33)
    union = {k:assign(v) for k,v in groups.items()}
    mode = {k:1<<max(range(6),key=v.__getitem__) for k,v in groups.items()}
    ambiguous = [k for k,m in union.items() if m.bit_count()>1]
    cols = [(j,key,q) for j,key in enumerate(ambiguous) for q in range(6) if groups[key][q]]
    # An unselected group issues its whole set. It incurs no exclusion.
    pure = np.array([groups[k] for k,m in union.items() if m.bit_count()==1]).sum(axis=0)
    pure = np.broadcast_to(pure,(12,)).astype(np.int64)
    a = np.zeros((24+len(ambiguous),len(cols)+1))
    ub = np.ones(a.shape[0])
    ub[:12]=pure/n
    ub[12:24]=n//20
    a[:12,-1]=1.
    price = np.zeros(len(cols)+1)
    for i,(j,key,q) in enumerate(cols):
        f = np.array(groups[key])
        hits = f*(np.arange(12)%6==q)
        excluded = f-hits
        a[:12,i] = -hits/n
        a[12:24,i] = excluded
        a[24+j,i] = 1
        price[i] = sum(excluded[:6]-hits[:6])

    def solve(obj,floor=0.):
        lower = np.zeros(len(obj))
        lower[-1] = floor
        v = milp(obj, integrality=[1]*len(cols)+[0],bounds=Bounds(lower,1),
                 constraints=LinearConstraint(a,-np.inf,ub),
                 options={'mip_rel_gap':0.0,'time_limit':30})
        require(v.status==0)
        chosen = union.copy()
        for i,(_,key,q) in enumerate(cols):
            if v.x[i]>.5:
                require(chosen[key]==union[key])
                chosen[key] = 1<<q
        hit,err = np.zeros(12,dtype=np.int64),np.zeros(12,dtype=np.int64)
        for key,mask in chosen.items():
            for j,count in enumerate(groups[key]):
                bit = 1<<(j%6)
                if mask==bit:
                    hit[j]+=count
                if not mask&bit:
                    err[j]+=count
        require(np.all(20*err<=n))
        rate = min(Fraction(int(x),int(y)) for x,y in zip(hit,n,strict=True))
        return chosen,rate,dict(n=n.tolist(),hit=hit.tolist(),err=err.tolist())
    objective = np.zeros(len(cols)+1)
    objective[-1] = -1
    _,floor,_ = solve(objective)
    best,check,summary = solve(price,float(floor))
    require(floor==check)
    summary.update(floor=str(floor),keys=len(groups),ambiguous=len(ambiguous))
    return dict(constrained=best,mode=mode,union=union),summary


def train():
    models,summary={},{}
    for depth,groups in enumerate(training()):
        tables,info = fit(groups)
        summary[str(depth)] = info
        for arm,t in tables.items():
            models[f'{depth}/{arm}'] = ShortMemory(depth,t)
    key = digest({k:sorted((repr(f),v) for f,v in m.table.items()) for k,m in models.items()})
    return models,summary,key


def forecast():
    models,summary,signature=train()
    data=[]
    for name,key,lines in records():
        shift=sha256(('403/'+key).encode()).digest()[0]
        rows=[]
        for line in lines:
            streams = [[model.cursor() for model in models.values()] for _ in range(2)]
            out = []
            for n,(_,op,code) in enumerate(line):
                item = []
                for loss,group in enumerate(streams):
                    item.append(tuple(cursor.issue(n,op) for cursor in group))
                    status = None if loss and (n+shift)%32<4 else code
                    for cursor in group:
                        cursor.finish(status)
                out.append(tuple(item))
            rows.append(out)
        data.append((name,key,rows))
    require(len(data)==276)
    return list(models),summary,signature,data


def measure(models,data):
    tables = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    for (name,key,rows),(src,sid,lines) in zip(data,records(True),strict=True):
        require((name,key)==(src,sid))
        for side,(line,forecasts) in enumerate(zip(lines,rows,strict=True)):
            for i,(q,values) in enumerate(zip(line,forecasts,strict=True)):
                tags = ['all',name,f'q{q}']
                if not side:
                    tags.append('routine')
                if i and line[i-1]!=q:
                    tags.extend(('switch',f'to_q{q}',name+'_switch'))
                truth=1<<q
                for loss,estimates in zip(('full','loss'),values,strict=True):
                    for m,mask in zip(models,estimates,strict=True):
                        for tag in tags:
                            row = tables[loss][m][tag]
                            row['n']+=1
                            row['correct']+=int(mask==truth)
                            row['excluded']+=int(not mask&truth)
    return tables


def run(reproduce):
    import json
    from importlib.metadata import version
    models,info,signature,data = forecast()
    fingerprints = [digest(row) for row in data]
    params = dict(tables=signature,order=models,scipy=version('scipy'))
    if reproduce:
        seal = json.loads((HERE/'seal424c.json').read_bytes())
        require(seal==dict(program=seal['program'],observations=digest(fingerprints),
                           blocks=len(fingerprints),**params))
    else:
        seal = c.commit(fingerprints,params,'seal424c.json')
    result = measure(models,data)
    require([digest(row) for row in data]==fingerprints)
    c.verify_or_write('results424c.json',dict(seal=seal,training=info,groups=result))
    for loss,arms in result.items():
        for arm,groups in arms.items():
            rows = [groups[f'{pre}q{q}'] for pre in ('','to_') for q in range(6)]
            require(groups['all']['n']==202466 and groups['switch']['n']==3005)
            print(loss,arm,groups['all']['correct'],groups['switch']['correct'],
                  round(min(r['correct']/r['n'] for r in rows),4),
                  round(max(r['excluded']/r['n'] for r in rows),4))


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--reproduce'],['--fit']))
    if sys.argv[1]=='--fit':
        print(train()[2])
    else:
        run(sys.argv[1]=='--reproduce')
