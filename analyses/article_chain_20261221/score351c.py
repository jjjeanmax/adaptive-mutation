"""Only after both event files are fixed. No remeasurement or scenario relabelling."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live351c as h
from live351c import verify
from phase_request_boundary import Boundary

OUT=HERE/'results351c.json'
KEYS=('correct','by_start','by_empty','paired','published','early','bound','bound_paired')


def load():
    seal=json.loads((HERE/'seal351c.json').read_bytes())
    pins=h.pins()
    for path in (h.PRED,h.USED):
        data=path.read_bytes()
        verify(sha256(data).hexdigest()==seal['files'][path.name])
        obj=json.loads(zlib.decompress(data))
        verify(obj['pins']==pins and obj['setup']==seal['setup'])
        yield obj['rows']


def dist(values):
    values.sort()
    n=len(values)
    return dict(n=n,median=values[n//2],p95=values[(95*n-1)//100],maximum=values[-1],
                mean=round(sum(values)/n,1))


def score():
    sent,seen=load()
    plans=list(h.cases())
    fixed={}
    refs={}
    ref=Boundary(*h.t.inputs())
    for (i,arm,mode,group),(j,a,v,lines),(k,b,z,obs) in zip(plans,sent,seen,strict=True):
        verify(i==j==k and arm==a==b and mode==v==z)
        if arm in ('control','empty'):
            for lane,(rows,events) in enumerate(zip(lines,obs,strict=True)):
                for x,y in zip(rows,events,strict=True):
                    key=(arm,i,lane,x[0])
                    verify(key not in fixed)
                    fixed[key]=y[4]-x[1]
    result=defaultdict(Counter)
    clocks=defaultdict(list)
    gates=defaultdict(Counter)
    by_pair={}
    for (i,arm,mode,group),(_,_,_,lines),(_,_,_,obs) in zip(plans,sent,seen,strict=True):
        name=mode+'/'+arm
        local=defaultdict(Counter)
        active=arm in h.ARMS
        for lane,(plan,rows,events) in enumerate(zip(group,lines,obs,strict=True)):
            expected=sum((p+1)*v for p,v in enumerate(h.t.data(i,lane)))
            prev=last=None
            views=h.view(i,lane,mode,[op for op,_,_ in plan])
            st=ref.stream()
            for j,(step,item,x,y) in enumerate(zip(plan,views,rows,events,strict=True)):
                op,status,q=step
                op2,method,visible,drop=item
                n,begin,put,ready,posted,m,w,back,code,number,end=x
                v,arrival,checked,reg,start,done,value,total,reply,tick=y
                verify(op==op2 and n==v==j and number==total==expected and code==reply==status)
                verify(begin<=put<=back<=end and begin<=arrival<=checked<=reg<=start<=done<=back)
                verify(last is None or last<=begin)
                last=end
                control=fixed['control',i,lane,j]
                empty=fixed['empty',i,lane,j]
                for tag,ns in (('begin',start-begin),('service',done-start),('end',end-begin),
                               ('arrive',arrival-begin),('read',reg-checked)):
                    clocks[name+'/'+tag].append(ns)
                if not active:
                    verify(m==w==ready==posted==0)
                    if arm=='copy':
                        verify((value==4095 and begin<=tick<=reg) or value==tick==0)
                        if tick:
                            clocks[name+'/listener'].append(tick-begin)
                    else:
                        verify(value==tick==0)
                    continue
                verify(begin<=ready<=posted<=back)
                verify((arm=='before' and posted<=put) or (arm=='after' and put<=ready))
                verify(value in (0,m|(w<<6)) and 1<=m<=w<=63 and m&w==m)
                if value:
                    verify(ready<=tick<=reg)
                else:
                    verify(tick==0)
                key=(mode,i,lane,j)
                if key not in refs:
                    refs[key]=st.issue(method,visible)
                    st.finish(None if drop else status)
                verify((m,w)==refs[key])
                correct=w==1<<q
                picked=(value>>6) if value else 63
                consumed=picked==1<<q
                in_time=consumed and tick<start and tick-begin<=250000000
                bound=consumed and reg<start and reg-begin<=250000000
                strict=in_time and tick-begin<control
                metrics=dict(n=1,correct=correct,excluded=not w&(1<<q),single=w&(w-1)==0,
                             present=value!=0,used=consumed,missed=not picked&(1<<q),
                             by_start=in_time,paired=strict,by_empty=in_time and tick-begin<empty,
                             bound=bound,bound_paired=bound and reg-begin<control,
                             published=correct and posted-begin<control and posted<start and
                             posted-begin<=250000000,early=consumed and tick<arrival,
                             hidden_op=visible is None,hidden_code=drop,equal=reg==start)
                for part in ('all','initial') if prev!=q else ('all',):
                    for tag in ('any','q'+str(q)):
                        result[name+'/'+part+'/'+tag].update(metrics)
                    local[part,q].update(metrics)
                for key,diff in (('put',put-begin),('posted',posted-begin),('round',end-begin),
                                 ('margin',control-(reg-begin)),('readiness',arrival-posted)):
                    clocks[name+'/'+key].append(diff)
                if tick:
                    clocks[name+'/listener'].append(tick-begin)
                prev=q
        if active:
            for part in ('all','initial'):
                per=[local[part,q] for q in range(6)]
                verify(all(x['n']>0 for x in per))
                counts=dict(n=1)
                for col in KEYS:
                    counts[col]=all(x[col]*5>=4*x['n'] and
                                    x['excluded' if col in ('correct','published','early') else 'missed']*20<=x['n']
                                    for x in per)
                gates[name+'/'+part].update(counts)
            by_pair[name+'/'+str(i)]=[local['all',q]['paired'] for q in range(6)]
    verify(len(by_pair)==16*5 and len(refs)==5*len(fixed)//2)
    return dict(counts=result,gates=gates,by_pair=by_pair,ns={k:dist(v) for k,v in clocks.items()})


if __name__=='__main__':
    verify(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(score(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    verify(raw==OUT.read_bytes())
    print(sha256(raw).hexdigest())
