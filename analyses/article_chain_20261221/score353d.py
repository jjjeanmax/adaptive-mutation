"""Join the four sealed forecasts with scenario labels and OLD timings only."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture353d as c
from capture353d import h,verify,RULES


def score():
    seal=json.loads(c.SEAL.read_bytes())
    raw=c.OUT.read_bytes()
    verify(seal['inputs']==c.pins() and seal['sha256']==c.digest(raw))
    forecasts={(i,mode):lines for i,mode,lines in json.loads(zlib.decompress(raw))}
    verify(len(forecasts)==80)
    sent,seen=c.source.load()
    prior=json.loads((HERE/'results351c.json').read_bytes())
    controls={}
    for (i,arm,mode,lines),(k,b,z,obs) in zip(sent,seen,strict=True):
        verify(i==k and arm==b and mode==z)
        if arm=='control':
            for lane,(rows,events) in enumerate(zip(lines,obs,strict=True)):
                for x,y in zip(rows,events,strict=True):
                    controls[i,lane,x[0]]=y[4]-x[1]
    result=defaultdict(Counter)
    gates=defaultdict(Counter)
    for (i,arm,mode,group),(j,a,v,lines),(k,b,z,obs) in zip(h.cases(),sent,seen,strict=True):
        verify(i==j==k and arm==a==b and mode==v==z)
        if arm!='before':
            continue
        local=defaultdict(Counter)
        predictions=forecasts.pop((i,mode))
        for lane,(plan,rows,events,masks) in enumerate(zip(group,lines,obs,predictions,strict=True)):
            prev=None
            for j,((op,status,q),x,y,variants) in enumerate(zip(plan,rows,events,masks,strict=True)):
                n,begin,put,ready,posted,m,w,back,code,number,end=x
                v,arrival,checked,reg,start,done,value,total,reply,tick=y
                verify(code==reply==status and w==variants[0] and n==v==j)
                if mode in ('full','code'):
                    verify(len(set(variants))==1)
                control=controls[i,lane,j]
                target=1<<q
                for rule,mask in zip(RULES,variants,strict=True):
                    verify(0<mask<=63)
                    received=mask if value else 63
                    def met(at):
                        return (received==target and at<start and at-begin<=250000000
                                and at-begin<control)
                    metrics=dict(n=1,correct=mask==target,excluded=not mask&target,
                                 present=value!=0,missed=not received&target,
                                 paired=met(tick),bound_paired=met(reg),
                                 gain=mask==target and w!=target,loss=mask!=target and w==target)
                    for part in ('all','initial') if prev!=q else ('all',):
                        for tag in ('any','q'+str(q)):
                            result['/'.join((mode,rule,part,tag))].update(metrics)
                        local[rule,part,q].update(metrics)
                prev=q
        for rule in RULES:
            for part in ('all','initial'):
                per=[local[rule,part,q] for q in range(6)]
                verify(all(x['n']>0 for x in per))
                counts=dict(n=1)
                for col in ('correct','paired','bound_paired'):
                    counts[col]=all(x[col]*5>=4*x['n'] and
                        x['excluded' if col=='correct' else 'missed']*20<=x['n'] for x in per)
                gates['/'.join((mode,rule,part))].update(counts)
    verify(not forecasts)
    for key,rows in [('counts',result),('gates',gates)]:
        for name,stats in rows.items():
            if '/base/' in name:
                ref=prior[key][name.replace('/base/','/before/')]
                verify(all(ref[k]==value for k,value in stats.items() if k not in ('gain','loss')))
    return dict(counts=result,gates=gates)


if __name__=='__main__':
    data=score()
    c.save(HERE/'results353d.json',(json.dumps(data,sort_keys=True,indent=2)+'\n').encode())
    for name in h.MODES:
        print(name,[data['counts'][name+'/'+rule+'/all/any']['correct'] for rule in RULES])
