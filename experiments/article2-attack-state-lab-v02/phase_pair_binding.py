"""Additional task-local checks before early use of a two-service observation."""
from phase_monitor import STEP, require
from phase_service_pair import MS, ServicePair, PairMonitor, PairReceiver
from phase_returns import validate

MODES = ('equal','unique','entry')


def records(batch):
    for e in batch:
        if e['source']=='flow':
            yield (e['occurred_ns'],'flow',None,None,e['bytes'])
        elif e['source']=='http' and 'local_ref' in e and e['method'] in ('GET','POST'):
            if 200<=e['status']<300:
                yield (e['occurred_ns'],e['method'],e['status'],e['local_ref'][0],e['bytes'])


def links(events,clients,end):
    """Report each original candidate, plus progressively stricter, prefix-only tests."""
    for t,verb,status,service,size in events:
        if verb=='flow' or t<end-3*STEP:
            continue
        left=[r for r in events if r[1]==verb and r[3]!=service and 0<t-r[0]<=3*MS]
        if len(left)!=1:
            continue
        a,_,z,source,n=left[0]
        flows=[v for v in events if v[1]=='flow' and a<=v[0]<=t]
        returns=[(u,lane) for u,lane,k in clients if k==status and 0<=u-t<=10*MS]
        if len(flows)!=1 or len(returns)!=1:
            continue
        u,lane=returns[0]
        before=sum(c==lane and 0<u-v<=STEP for v,c,_ in clients)
        if before!=int(verb=='POST'):
            continue
        f=flows[0][0]
        phase=4 if verb=='POST' else 5
        equal=n==size==flows[0][-1] and status==z
        unique=(equal and t+60*MS<end and a<f<t
                and all(sum(v[0]==stamp for v in events)==1 for stamp in (a,f,t))
                and sum(v==u for v,_,_ in clients)==1
                and sum(m==verb and dst!=source and 0<v-a<=3*MS
                        for v,m,_,dst,_ in events)==1
                and sum(dst==service and k==status and 0<=u-v<=10*MS
                        for v,_,k,dst,_ in events)==1)
        yield (phase,a,f,t,u),equal,unique


class BoundPair:
    """Never infer task identity from a match. Keep the primary reply path available."""
    def __init__(self, mode='entry'):
        require(mode in MODES)
        self.mode='bound_'+mode
        self.check=mode
        self.primary=ServicePair()
        self.entries={}

    def apply(self, ids, tick, current, onset, base, events, batch, *, observed, available, up, final):
        validate(batch,tick)
        require(all(type(q) is int and q in range(7) for q in (current,onset))
                and all(type(v) is bool for v in (observed,available,up,final)))
        keep=available and up and not final
        logs,clients,past=self.entries.get(ids,([],[],()))
        end=tick*STEP
        if keep:
            logs=[x for x in logs+list(records(events)) if x[0]>=end-6*STEP]
            clients=[c for c in clients+[(u,j,k) for _,u,j,k in batch] if c[0]>=end-6*STEP]
        choices=set()
        if keep and observed:
            for chain,equal,unique in links(logs,clients,end):
                if equal and (self.check=='equal' or unique):
                    choices.add(chain[0])
        if self.check=='entry':
            for prior in past:
                choices.difference_update(prior)
        # ServicePair still checks *all* original candidates for conflicts.
        out=self.primary.apply(ids,tick,current,onset,base,events,batch,
                               observed=observed and bool(choices & {current,onset}),
                               up=up,available=available,final=final)
        if keep:
            self.entries[ids]=logs,clients,(past+((current,onset),))[-10:]
        else:
            self.entries.pop(ids,None)
        return out


class BoundMonitor(PairMonitor):
    def __init__(self, mode='entry'):
        super().__init__()
        self.linker=BoundPair(mode)


class BoundReceiver(PairReceiver):
    def __init__(self, mode='entry'):
        require(mode in MODES)
        super().__init__()
        self.mode='bound_'+mode
