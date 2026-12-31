"""Paired loopback measurement of a second, service-side observation."""
from itertools import count, product
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

from capture423 import (
    Service, Receiver, old, Sink, Instrument as Original, SHORT, WIDE, prior,
    fit, digest, commit, require,
)


from capture421 import a
from phase_service_recovery426 import Repair,Receipts,restrict
from phase_partial_history425 import PartialHistory
from queue import SimpleQueue
from threading import Thread
from time import perf_counter_ns as now
from short424c import train


class Registry:
    """One consumer per execution. Never wait for confirmation on issue."""
    def __init__(self):
        self.items = SimpleQueue()
        self.store = Receipts()
        self.worker = Thread(target=self.read)
        self.errors = []
        self.rows = {}

    def read(self):
        try:
            while True:
                item = self.items.get()
                if item is None:
                    return
                ticket,key,rank,op,pushed = item
                t = self.store.arrived(key,rank,op)
                require(ticket not in self.rows)
                self.rows[ticket] = (key,rank,op,pushed,t)
        except BaseException as exc:
            self.errors.append(exc)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self,*args):
        self.items.put(None)
        self.worker.join(5)
        require(not self.worker.is_alive())
        if self.errors:
            raise self.errors[0]


class Bank:
    def __init__(self, source, table, models, partial):
        self.i = 0
        self.parameters = source,table
        self.short = models['3/mode']
        self.partial = partial

    def begin(self):
        self.rank = 0
        self.prior_lost = False
        self.cursors = [([Repair(*self.parameters) for _ in range(3)],
            self.short.cursor(),self.partial.cursor(),self.partial.cursor()) for k in range(2)]

    def issue(self, op, witness, actual, delayed):
        self.skip = self.i%16==9
        result=[]
        for branches,whole,broken,repaired in self.cursors:
            m = whole.issue(self.rank,op)
            if self.skip:
                result.append((None,None,None,m,None,None,None))
                continue
            older = (None, actual, delayed) if self.prior_lost else (None,)*3
            variants = [v.issue(self.rank,op,prior=t,witness=witness)
                        for v,t in zip(branches,older,strict=True)]
            if older[1] is not None:
                repaired.issue(self.rank-1,older[1])
                repaired.finish(None)
            result.append((*variants,m,broken.issue(self.rank,op),repaired.issue(self.rank,op),
                           restrict(variants[0],variants[1])))
        return tuple(result)

    def finish(self, status):
        for k,(branches,whole,broken,repaired) in enumerate(self.cursors):
            code = None if k and (self.i+13)%32<4 else status
            whole.finish(code)
            if not self.skip:
                for v in (*branches,broken,repaired):
                    v.finish(code)
        self.prior_lost = self.skip
        self.rank += 1
        self.i += 1


class Inbox(old.Inbox):
    def __init__(self,reader,registry):
        super().__init__(reader)
        self.registry=registry

    def post(self,route,forecasts):
        ticket = old.base.BoundInbox.post(self,route,forecasts)
        site,method,path = route
        extra=()
        if forecasts:
            job=self.local.job
            rank=len(job['calls'])
            require(rank==self.local.bank.rank)
            cutoff,actual,late = self.registry.store.snapshot(job['key'],rank,(0,120_000_000))
            masks = self.local.bank.issue(a.operation((site,method,None,path)),
                                          self.local.witness,actual,late)
            extra=(cutoff,actual,late,masks)
        with self.lock:
            self.pending[ticket] = payload = (self.pending[ticket], extra)
        self.reader.publish(self.local.job,ticket,payload)
        return ticket

    def receive(self,ticket,route):
        # The handler passed its own parsed route to a one-use binding.
        forecasts,_=super().receive(ticket,route)
        with self.reader.lock:
            lane,generation,rank = self.reader.pending[ticket]
        site,method,path=route
        op=a.operation((site,method,None,path))
        self.registry.items.put((ticket,(lane,generation),rank,op,now()))
        return forecasts,now()


class Instrument(Original):
    def entering(self, code, offset):
        super().entering(code,offset)
        if self.parameters:
            local = self.service.inbox.local
            if not hasattr(local,'bank'):
                local.bank = Bank(*self.parameters,self.models,self.partial)
            local.bank.begin()

    def request(self, url, path='/', method='GET', data=None, headers=None):
        active = self.parameters and getattr(self.local,'job',None) is not None
        response = super().request(url,path,method,data,headers)
        if active:
            self.service.inbox.local.bank.finish(response[0])
        return response


def schedule():
    rng = random.Random(426)
    cells = list(product(range(2), range(2), (3,5), range(2)))
    rng.shuffle(cells)
    return [(*args,''.join(rng.sample('AT',2))) for args in cells]


def measure(b,d,level,change,parameters,smoke,models,partial):
    seed = 42600000 + 100000*int(smoke) + 10000*b + 100*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = Service()
    try:
        reader = Receiver()
        registry = Registry()
        service.inbox = Inbox(reader,registry)
        with registry, reader, Sink() as sink, Sink() as extra, Instrument(service,parameters) as observer:
            observer.models = models
            observer.partial = partial
            observer.tokens = count(1)
            observer.sink = sink
            observer.extra = extra
            observer.version=(SHORT,WIDE)[d]
            result = service.run(level,('static','mutated')[change],seed,duration,'local',
                stage_seconds=(.16,.56)[d],action_interval=(.08,.32)[b],
                repeat_episodes=True,episode_rest=.3,legit_interval=.08)
        origin = round(service.world.origin*prior.old.NS)
        require(service.inbox.empty())
    finally:
        service.close()
    def stamp(e,name='time_s'):
        return origin+round(e[name]*prior.old.NS)
    require(not reader.pending)
    return dict(outer=observer.outer,registry=registry.rows,
                more=sorted((t,i,*v) for (t,i),v in extra.receipts.items()),
                samples=reader.samples,done=reader.done,readings=reader.readings,
                receipts=sorted((t,i,*v) for (t,i),v in sink.receipts.items()),
                origin=origin, stop=origin+duration*prior.old.NS,
                changes=[(stamp(e,'started_s'), stamp(e,'completed_s'),e['to'])
                         for e in result['mutations']], envelopes=service.inbox.used,
                initial=result['initial_target'], truth=[(stamp(e),e['state'],e['reason']) for e in result['truth']],
                clients=[(stamp(c),c['actor'],c['status']) for c in result['clients']],
                service=[(stamp(e,'received_s'),(e['target'],e['method'],e['path']),e['status'])
                         for e in result['events'] if e['source']=='http' and e['target']!='peer'],
                episodes=len(result['episodes']), jobs=observer.jobs, checked=service.checked)


def run(smoke):
    require(sys.version_info[:2]==(3,12))
    require(smoke or not any((HERE / f).exists() for f in ('seal426.json','results426.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    models,_,tables = train()
    require(tables == json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    partial = PartialHistory(models['3/mode'],models['3/union'])
    rows = []
    todo = [(0,0,3,1,'AT')] if smoke else schedule()
    for i,(*args,order) in enumerate(todo):
        runs = {who:measure(*args,(source,table) if who=='T' else None,smoke,models,partial)
                for who in order}
        rows.append((*args,order,runs))
        print('Completed pair',i+1,flush=True)
    if not smoke:
        seal = commit(rows,dict(calibration=signature,tables=tables,version=sys.version.split()[0]),'seal426.json')
    from score426 import score
    doc = score(rows,source,table,models)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results426.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
