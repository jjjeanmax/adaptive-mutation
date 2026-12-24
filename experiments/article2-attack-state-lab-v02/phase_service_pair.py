"""Passive task-local two-service observation. Time proximity does not prove causation."""
from phase_linked_return import LinkedMonitor
from phase_monitor import STEP, code, require
from phase_recheck import RecheckMonitor, RecheckReceiver
from phase_returns import validate
from phase_schedule import Estimate, UNKNOWN

MODES = ('pair','only4','only5','no_flow','no_client','no_history','dispute',
         'instant','slow','loss')
MS = 1_000_000


def project(batch):
    """Use only the kind, event time, method, status and local service equivalence."""
    for e in batch:
        t = e['occurred_ns']
        if e['source'] == 'flow':
            yield t,'flow',None,None
        elif e['source'] == 'http' and 'local_ref' in e and e['method'] in ('GET','POST'):
            if 200 <= e['status'] < 300:
                yield t,e['method'],e['status'],e['local_ref'][0]


def support(events, clients, end, mode):
    first = end - (5 if mode == 'slow' else 3)*STEP
    found = set()
    for t,verb,status,service in events:
        if verb == 'flow' or t < first:
            continue
        left = [u for u,m,_,other in events if m == verb and other != service
                and 0 < t-u <= 3*MS]
        if len(left)!=1:
            continue
        if mode!='no_flow' and sum(k=='flow' and left[0]<=u<=t for u,k,_,_ in events)!=1:
            continue
        phase = 4 if verb=='POST' else 5
        if mode!='no_client':
            match = [(u,c) for u,c,z in clients if z==status and 0<=u-t<=10*MS]
            if len(match)!=1:
                continue
            stamp,lane = match[0]
            before = sum(c==lane and 0<stamp-u<=STEP for u,c,_ in clients)
            if mode!='no_history' and before!=int(phase==4):
                continue
        found.add(phase)
    if len(found)!=1:
        return None
    q=found.pop()
    return None if mode==('only5' if q==4 else 'only4') else q


class ServicePair:
    """Only accelerate unanswered current requests. Keep the final scheduler intact."""
    def __init__(self, mode='pair'):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, base, events, batch, *, observed, available, up, final):
        validate(batch,tick)
        require(all(type(v) is bool for v in (observed,available,up,final))
                and all(type(q) is int and q in range(7) for q in (current,onset))
                and (up or not batch))
        last,logs,clients,already = self.entries.get(ids,(tick-1, [], [], set()))
        require(last+1==tick)
        pending = set(already)
        ready = []
        for start,q,why in base:
            if start in pending:
                pending.remove(start)
            else:
                ready.append(Estimate(start,q,why))
        require(all(start>tick-2 for start in pending))
        if not available or final:
            require(not pending)
            self.entries.pop(ids,None)
            return ready
        if not up and self.mode!='no_client':
            logs,clients=[],[]
        else:
            end = tick*STEP
            edge = end-6*STEP
            logs = [x for x in logs+list(project(events)) if x[0]>=edge]
            clients = [x for x in clients+[(t,c,z) for _,t,c,z in batch] if x[0]>=edge]
            if observed:
                tag = support(logs,clients,end,self.mode)
                indicated = {current,onset}-{UNKNOWN}
                if tag and indicated=={tag} and not any(e.request==tick for e in ready):
                    ready.append(Estimate(tick,tag,'observed'))
                    pending.add(tick)
                elif (tag and self.mode=='dispute' and indicated=={tag-1}
                      and UNKNOWN in (current,onset)):
                    ready = [Estimate(tick,UNKNOWN,'competing')
                             if e.request==tick and e[1]==tag-1 else e for e in ready]
        self.entries[ids] = tick,logs,clients,pending
        return ready


class PairMonitor(LinkedMonitor):
    """Reuses strict nanosecond input validation and the confirm model from RecheckMonitor."""
    def __init__(self, mode='pair'):
        super().__init__()
        self.linker = ServicePair(mode)

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = RecheckMonitor.issue(self,row,ids,tick,status,answer,other,confidence,final)
        batch,up = self.incoming
        ready = self.linker.apply(ids,tick,code(answer.possible),code(other),msg['responses'],
                                  row['events'],batch,observed=status=='observed',up=up,
                                  available=all(row['sources'].values()),final=final)
        return dict(msg,mode=self.linker.mode,responses=[list(r) for r in ready])


class PairReceiver(RecheckReceiver):
    def __init__(self, mode='pair'):
        require(mode in MODES)
        super().__init__('confirm')
        self.mode = mode
