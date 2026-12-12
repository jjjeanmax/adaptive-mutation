"""Causal logistic heads driven by binned, measured properties of current requests."""
from collections import deque
import json
import math
import sys

from workflow_queue_admission.method import inspect_proof
from workflow_queue_lineage.method import CODES, MAX_AGE_NS, natural


NAMES = ['fresh', 'missing_admission'] + [
    f'{field}_{bucket}' for field in ('remaining','initial') for bucket in ('1','2','3','4plus')]


def sigmoid(x):
    p = math.exp(-abs(x))
    return 1/(1+p) if x >= 0 else p/(1+p)


class Sensor:
    def __init__(self,sid,epoch):
        if not all(isinstance(s,str) and s for s in (sid,epoch)):
            raise ValueError('invalid session binding')
        self.sid,self.epoch=sid,epoch
        self.packets=deque()
        self.last_tick=self.last_ingress=self.last_rev=self.last_src=self.bad_rev=-1
        self.view=None
        self.last_rows=None

    def receive(self,sid,epoch,rev,source_ns,ingress_ns,items,*,complete=True):
        if (sid,epoch)!=(self.sid,self.epoch):
            return 'foreign_binding'
        if not natural(ingress_ns) or ingress_ns<max(self.last_tick,self.last_ingress):
            return 'late_or_invalid_ingress'
        self.last_ingress=ingress_ns
        vectors={c:[1,0]+[0]*8 for c in CODES}
        seen={}
        good=complete is True and natural(source_ns) and source_ns<=ingress_ns and natural(rev)
        if good and isinstance(items,(tuple,list)):
            for row in items:
                if not isinstance(row,(tuple,list)) or len(row)!=4:
                    good=False
                    break
                code,token,depth,value=row
                if code not in CODES or not isinstance(token,str) or not token or token in seen or not natural(depth) or depth==0:
                    good=False
                    break
                status,proof=inspect_proof(value,(sid,epoch,code,token),depth,source_ns,rev)
                seen[token]=(code,depth,proof)
                x=vectors[code]
                k=1+min(depth,4)
                x[k]=min(2,x[k]+1)
                if status=='verified':
                    k=5+min(proof[0],4)
                    x[k]=min(2,x[k]+1)
                else:
                    x[1]=1
        else:
            good=False
        self.packets.append((ingress_ns,source_ns,rev,seen,vectors if good else None))
        return 'queued' if good else 'invalid_census'

    def features(self,tick):
        if not natural(tick) or tick<=self.last_tick:
            raise ValueError('ticks must increase strictly')
        self.last_tick=tick
        while self.packets and self.packets[0][0]<tick:
            ingress,src,rev,rows,vectors=self.packets.popleft()
            if vectors is None:
                self.view=None
                continue
            if rev<=self.bad_rev or rev<self.last_rev or src<self.last_src:
                continue
            if rev==self.last_rev and self.last_rows!=rows:
                self.bad_rev=rev
                self.view=None
                continue
            self.last_rows,self.last_src,self.last_rev=rows,src,rev
            self.view=vectors if ingress-src<=MAX_AGE_NS else None
        if self.view is None or tick-self.last_src>MAX_AGE_NS:
            return {c:[0]*len(NAMES) for c in CODES}
        return self.view


def logit(head,values):
    return head['intercept'] + sum(w*(x-m)/s for w,x,m,s in zip(
        head['weights'],values,head['mean'],head['scale'],strict=True))


class Session(Sensor):
    def __init__(self,sid,epoch,frozen):
        super().__init__(sid,epoch)
        if frozen['profile']!='W-Q4-L/1' or frozen['features']!=NAMES:
            raise ValueError('unsupported fitted model')
        self.heads=frozen['heads']

    def decide(self,tick_ns):
        xs=self.features(tick_ns)
        pr={c:sigmoid(logit(self.heads[c],xs[c])/self.heads[c]['temperature']) for c in CODES}
        return {'point':{c:int(pr[c]>=self.heads[c]['threshold']) for c in CODES},
                'probability':pr,'basis':{c:'observed_census' if xs[c][0] else 'no_fresh_census' for c in CODES}}


if __name__=='__main__':
    # One causal stream from stdin. An original scheduled tick emits exactly one result.
    with open(sys.argv[1], encoding='utf-8') as f:
        session=Session(sys.argv[2],sys.argv[3],json.load(f))
    for line in sys.stdin:
        event=json.loads(line)
        if 'tick_ns' in event:
            print(json.dumps(session.decide(event['tick_ns']),allow_nan=False),flush=True)
        else:
            session.receive(**event)
