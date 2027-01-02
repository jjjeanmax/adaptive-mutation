"""Paired passive collection. Only local observations and aggregate output."""
from contextlib import nullcontext
from pathlib import Path
from time import perf_counter_ns as now
import json
import random
import sys
import threading
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture486c as prior
from capture486c import old, stand, Lane, Dispatcher, symbol, fit, load, require, commit
from phase_pipe487 import Slot, Link
from phase_between487 import Between, Observed
from phase_completed_groups423 import effect

BASE_OBSERVER = old.Observer
NAMES = ('codes','body','use','body3','use3')
LIMIT = 352_000_000


class Mail(prior.Mail):
    def receive(self, token, route):
        result = self.base.receive(token,route)
        require(result is not None)
        with self.lock:
            slot = self.pending.pop(token)
            previous = [p.snapshot() for p in slot.interim] if slot else []
            self.readings[token] = (slot, (slot.snapshot(), previous) if slot else None)
        return result


class Service(prior.SERVICE):
    def __init__(self):
        super().__init__()
        self.inbox = Mail(self.inbox)


class Sender(stand.Observer):
    def __init__(self, service, parameters):
        self.bus, self.link = parameters[1:] if parameters else (None,None)
        super().__init__(service, parameters[0] if parameters else None)

    def entering(self, code, offset):
        super().entering(code,offset)
        loc = self.local
        loc.owner = object()
        loc.job.update(dispatch=[], interim=[], facts=[])
        loc.unread = []
        loc.between = Between(LIMIT) if self.bus else None

    def request(self,url,path='/',method='GET',data=None,headers=None):
        start = now()
        loc = self.local
        job = getattr(loc,'job',None)
        if job is None:
            return super().request(url,path,method,data,headers)
        i = len(job['calls'])
        mail = self.service.inbox.local
        sent = 0
        mail.slot = None
        role = self.ports[old.urlsplit(url).port]
        op = symbol((role,method,path))
        if self.bus:
            visible = (getattr(loc,'count',0)+13)%32 >= 4
            mail.slot = Slot(self.link)
            mail.slot.interim, loc.unread = loc.unread,[]
            mail.main = (self.bus, loc.owner, i, visible)
            sent = now()
            self.bus.submit(loc.owner, Lane.receive, i, 'source', op)
        response = super().request(url,path,method,data,headers)
        call = job['calls'][-1]
        job['calls'][-1] = (*call[:2],start,*call[3:])
        job['dispatch'].append(sent)
        status,body,latency = response
        item = effect(op,body)
        fact = [item,0]
        job['facts'].append(fact)
        between = loc.between
        if self.bus:
            observed = status if visible else None
            self.bus.submit(loc.owner, Lane.finish, i, observed)
            between.complete(i,op,observed,item,status!=0,start,call[4])
        if op=='O' and type(body) is dict:
            def used():
                fact[1] = now()
                if between:
                    require(between.used(i))
            return status,Observed(body,used),latency
        return response

    def suspend(self):
        loc = self.local
        job = getattr(loc,'job',None)
        if job is None or loc.transport:
            return False
        super().suspend()
        rank,entered,signals,_ = job['pauses'][-1]
        slot = None
        if self.bus:
            answers = loc.between.pause(entered)
            slot = Slot(self.link,1)
            slot.published = (0,0,entered,answers+(0,)*5,now())
            loc.unread.append(slot)
        job['interim'].append([rank,slot,0])
        return True

    def awake(self):
        loc = self.local
        at = now()
        loc.job['interim'][-1][2] = at
        if self.bus:
            loc.between.resume(at)

    def __enter__(self):
        BASE_OBSERVER.__enter__(self)
        observer = self
        class Event(threading.Event):
            def wait(self,timeout=None):
                watch = observer.suspend()
                answer = super().wait(timeout)
                if watch:
                    observer.awake()
                return answer
        class Module:
            def __getattr__(self,key):
                return Event if key=='Event' else getattr(threading,key)
        old.lab.threading = Module()
        return self


def packed(slot):
    require(slot.reply is not None)
    return (slot.published,slot.reply,slot.after)


def measure(b,level,seed,models):
    registers = []
    class Watched(Service):
        def __init__(self):
            super().__init__()
            registers.append(self.inbox.readings)
    base_service, base_observer = old.Service,old.Observer
    try:
        # Keep the original CPython observer class available even while the
        # fixture's construction names temporarily point to these subclasses.
        old.Service,old.Observer = Watched,Sender
        with (Link() if models else nullcontext()) as link:
            with (Dispatcher(models) if models else nullcontext()) as bus:
                row = old.measure(b,level,seed,(models[0],bus,link) if models else None)
            if bus:
                require(bus.late == bus.duplicates == 0)
        [readings] = registers
        require(set(readings)==set(row['checked']))
        row['arrival'] = {k:(packed(s),r) if s else None for k,(s,r) in readings.items()}
        for stream in row['jobs']:
            for job in stream:
                job['interim'] = [(i,packed(s) if s else None,t) for i,s,t in job['interim']]
        return row
    finally:
        old.Service,old.Observer = base_service,base_observer


def capture(smoke):
    source, product, method, meta = fit()
    require(meta==load('seal485c.json')['training'])
    params = source,product,method
    order = [(b,q) for b in (0,1) for q in range(6)]
    random.Random(48701).shuffle(order)
    rows = []
    for b,q in ([(0,5)] if smoke else order):
        pair = {}
        for active in ((b+q)%2,1-(b+q)%2):
            pair[str(active)] = measure(b,q,(487900 if smoke else 487100)+10*b+q,
                                        params if active else None)
        rows.append((b,q,pair))
        print('Completed pair',len(rows),flush=True)
    return rows,params,meta


def main():
    from score487a import audit, score
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke']))
    mode = sys.argv[1]
    result = HERE/'results487a.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal487a.json'))
        audit(saved,12)
        return
    smoke = mode=='--smoke'
    if not smoke:
        require(not result.exists() and not (HERE/'seal487a.json').exists())
    rows, params, meta = capture(smoke)
    seal = {} if smoke else commit(rows,dict(training=meta,wait=list(NAMES),
               limit=LIMIT,python=sys.version.split()[0]),'seal487a.json')
    doc = dict(seal=seal,**score(rows,params))
    audit(doc,1 if smoke else 12)
    if smoke:
        print('Technical check finished')
        return
    with result.open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,separators=(',',':'))
        out.write('\n')
    print('487A verified matched clocks, paired decisions and replies')


if __name__=='__main__':
    main()
