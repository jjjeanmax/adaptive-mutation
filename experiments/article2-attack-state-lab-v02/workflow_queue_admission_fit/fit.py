"""Fit the registered heads using only the three named development splits."""
from collections import Counter
import gzip
import hashlib
import json
import math
from pathlib import Path
import sys

from .model import CODES, NAMES, Sensor, logit, sigmoid


HERE=Path(__file__).resolve().parent
SPLITS=('TRAIN','CALIBRATION','POLICY')
PERIOD=15_000_000
TICKS=range(PERIOD,151*PERIOD,PERIOD)
TEMPS=(0.5,0.75,1,1.25,1.5,2,3,4)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bce(log_odds,label):
    return max(0.,log_odds)-label*log_odds+math.log1p(math.exp(-abs(log_odds)))


def label(intervals,t):
    if any(b<=t<c for a,b,c,d in intervals):
        return 1
    return None if any(a<=t<d for a,b,c,d in intervals) else 0


def examples(raw):
    for actor,(sid,epoch) in enumerate(zip(raw['sid'],raw['epoch'],strict=True)):
        sensor=Sensor(sid,epoch)
        reads=[r for r in raw['reads'] if r[1]==actor]
        intervals={c:[r[4:] for r in raw['calls'] if r[0]==actor and r[1]==c and r[2]==3] for c in CODES}
        idx=0
        for t in TICKS:
            while idx<len(reads) and reads[idx][4]<t:
                _,_,rev,src,ingress,_,items=reads[idx]
                if sensor.receive(sid,epoch,rev,src,ingress,items)!='queued':
                    raise ValueError('invalid own census')
                idx+=1
            xs=sensor.features(t)
            for c in CODES:
                yield actor,t,c,tuple(xs[c]),label(intervals[c],t),not intervals[c]


def solve(matrix,rhs):
    n=len(rhs)
    m=[list(line)+[v] for line,v in zip(matrix,rhs,strict=True)]
    for i in range(n):
        k=max(range(i,n),key=lambda j:abs(m[j][i]))
        m[k],m[i]=m[i],m[k]
        if abs(m[i][i])<1e-14:
            raise ValueError('singular Newton system')
        for j in range(i+1,n):
            ratio=m[j][i]/m[i][i]
            for col in range(i,n+1):
                m[j][col]-=ratio*m[i][col]
    ans=[0.]*n
    for i in reversed(range(n)):
        ans[i]=(m[i][-1]-sum(m[i][j]*ans[j] for j in range(i+1,n)))/m[i][i]
    return ans


def fit_head(rows):
    frequencies=Counter((x,y) for sid,t,x,y,neg in rows if y is not None)
    n=sum(frequencies.values())
    counts=Counter()
    for (_,y),count in frequencies.items():
        counts[y]+=count
    if not counts[0] or not counts[1]:
        raise ValueError('both known classes required')
    mean=[sum(x[j]*count for (x,y),count in frequencies.items())/n for j in range(len(NAMES))]
    scale=[math.sqrt(sum((x[j]-m)**2*count for (x,y),count in frequencies.items())/n) or 1. for j,m in enumerate(mean)]
    data=[([1.]+[(xi-m)/s for xi,m,s in zip(x,mean,scale,strict=True)],y,count/n)
          for (x,y),count in sorted(frequencies.items())]
    dim=len(NAMES)+1
    w=[0.]*dim
    def objective(weights):
        return sum(fr*bce(sum(a*b for a,b in zip(weights,x)),y) for x,y,fr in data)+.001*sum(z*z for z in weights[1:])
    for step in range(80):
        grad=[0.]+[.002*z for z in w[1:]]
        hess=[[.002 if i==j and i>0 else 0. for j in range(dim)] for i in range(dim)]
        for x,y,fr in data:
            p=sigmoid(sum(a*b for a,b in zip(w,x)))
            for i,xi in enumerate(x):
                grad[i]+=fr*(p-y)*xi
                v=fr*p*(1-p)*xi
                for j,xj in enumerate(x):
                    hess[i][j]+=v*xj
        gradmax=max(abs(v) for v in grad)
        if gradmax <= 1e-9:
            break
        move=solve(hess,grad)
        before=objective(w)
        rate=1.
        while rate>1e-11:
            new=[wi-rate*di for wi,di in zip(w,move)]
            if objective(new)<=before:
                w=new
                break
            rate/=2
        else:
            raise ValueError('line search failed')
    else:
        raise ValueError('Newton did not converge')
    return {'mean':mean,'scale':scale,'intercept':w[0],'weights':w[1:],
            'iterations':step,'max_absolute_gradient':gradmax,'train_known_negative':counts[0],
            'train_known_positive':counts[1],'train_objective':objective(w)}


def freeze(root=HERE):
    roster=set()
    hashes={}
    datasets={}
    reg=root/'registration.json'
    contract=json.loads(reg.read_bytes())
    for file,h in contract['files'].items():
        if sha(root/file)!=h:
            raise ValueError('registration source mismatch: '+file)
    for split in SPLITS:
        by_code={c:[] for c in CODES}
        hashes[split]={}
        directory=root/'measured'/split
        for i in range(12):
            path=directory/f'g{i:02d}.json.gz'
            hashes[split][path.name]=sha(path)
            with gzip.open(path,'rb') as f:
                raw=json.load(f)
            if raw['registration_sha256']!=sha(reg) or raw['group']!=i or raw['split']!=split:
                raise ValueError('capture out of registration')
            if len(set(raw['sid']))!=2 or roster.intersection(raw['sid']):
                raise ValueError('non-independent sessions')
            roster.update(raw['sid'])
            for actor,t,c,x,y,negative in examples(raw):
                by_code[c].append((raw['sid'][actor],t,x,y,negative))
        for rows in by_code.values():
            groups={r[0] for r in rows}
            negative={r[0] for r in rows if r[4]}
            if len(rows)!=3600 or len(groups)!=24 or not 0<len(negative)<24:
                raise ValueError('incomplete or unsupported split')
        datasets[split]=by_code
    heads={}
    for c in CODES:
        h=fit_head(datasets['TRAIN'][c])
        ca=[(logit(h,x),y) for _,_,x,y,_ in datasets['CALIBRATION'][c] if y is not None]
        losses=[sum(bce(z/t,y) for z,y in ca)/len(ca) for t in TEMPS]
        h['temperature']=min(zip(TEMPS,losses),key=lambda p:(p[1],abs(p[0]-1),p[0]))[0]
        h['calibration_log_loss_grid']=dict(zip(map(str,TEMPS),losses))
        po=[(sid,sigmoid(logit(h,x)/h['temperature']),y,n) for sid,_,x,y,n in datasets['POLICY'][c]]
        neg_ids={sid for sid,_,_,n in po if n}
        eligible=[]
        for i in range(1,21):
            u=i/20
            alarms={sid for sid,p,y,n in po if p>=u and n}
            tp=sum(p>=u and y==1 for sid,p,y,n in po)
            fp=sum(p>=u and y==0 for sid,p,y,n in po)
            if len(alarms)*20<=len(neg_ids):
                eligible.append(((-tp,fp,abs(i-10),-i),u,tp,fp,len(alarms)))
        if not eligible:
            raise ValueError('no eligible operating policy')
        _,h['threshold'],h['policy_TP'],h['policy_FP'],h['policy_false_session_alarms']=min(eligible)
        h['policy_whole_negative_sessions']=len(neg_ids)
        heads[c]=h
    return {'profile':'W-Q4-L/1','features':NAMES,'heads':heads,'development_input_sha256':hashes,
            'registration_sha256':sha(reg),'implementation_sha256':{k:sha(root/k) for k in ('model.py','fit.py')}}


if __name__=='__main__':
    result=freeze()
    dest=HERE/'frozen.json'
    if sys.argv[1:]==['--save']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    elif json.loads(dest.read_bytes())!=result:
        raise ValueError('fitted model changed')
    print(sha(dest))
