"""422. Passive local measurement, caller return, service completion and live delivery."""
import json
from itertools import count
from pathlib import Path
from queue import Empty, SimpleQueue
import random
import sys
import threading
from time import perf_counter_ns as now
from types import CodeType

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

import capture421 as base
from capture421 import prior, Sink, SHORT, WIDE, require, fit, digest, commit
from phase_quiescence422 import Quiescence


class Receiver:
    """One reader handles publications, seal notifications and periodic snapshots.

    Application threads never wait for the registration of an estimate.
    Snapshots share a short critical section with changes of the covered set.
    No clock from the lab's reference timeline enters a decision.
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.lanes = count(1)
        self.current = {}
        self.states = (Quiescence(), Quiescence(), Quiescence())
        self.queue = SimpleQueue()
        self.worker = threading.Thread(target=self.read)
        self.errors = []
        self.pending = {}
        self.readings = {}
        self.done = {}
        self.samples = []

    def begin(self, job, key):
        with self.lock:
            for i,state in enumerate(self.states):
                state.begin(*key,contained=i!=2)
            self.current[key[0]] = key[1]
            job.update(key=key,begun=now())

    def publish(self, job, ticket, envelope):
        key = job['key']
        rank = len(job['calls'])
        with self.lock:
            require(ticket not in self.pending and ticket not in self.done)
            for state in self.states:
                state.submit(*key,rank)
            self.pending[ticket] = (*key,rank)
        self.queue.put(('payload',ticket,envelope,now()))

    def finish(self,ticket):
        with self.lock:
            key = self.pending.pop(ticket)
            for i,state in enumerate(self.states):
                if i!=1:
                    state.done(*key)
            self.done[ticket] = now()

    def returned(self,job):
        with self.lock:
            for state in self.states:
                state.seal(*job['key'],admission_closed=True)
            job['seal'] = now()
        self.queue.put(('direct',*job['key']))

    def observe(self,kind,lane,generation):
        # Caller holds the common lock through acquisition at the consumer.
        seen = tuple(x.idle(lane,generation) for x in self.states)
        self.samples.append((kind,lane,generation,now(),seen))

    def read(self):
        try:
            until = now()+40_000_000
            while True:
                left = until-now()
                if left<=0:
                    with self.lock:
                        for lane,generation in self.current.items():
                            self.observe('poll',lane,generation)
                    until = now()+40_000_000
                    continue
                try:
                    record = self.queue.get(timeout=left/1e9)
                except Empty:
                    continue
                if record is None:
                    return
                if record[0]=='direct':
                    with self.lock:
                        self.observe(*record)
                else:
                    _,ticket,envelope,sent = record
                    require(ticket not in self.readings)
                    self.readings[ticket] = (envelope,sent,now())
        except BaseException as exc:
            self.errors.append(exc)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *exc):
        self.queue.put(None)
        self.worker.join(5)
        require(not self.worker.is_alive())
        if self.errors:
            raise self.errors[0]


class Inbox(base.BoundInbox):
    def __init__(self,reader):
        super().__init__()
        self.reader = reader

    def post(self,route,forecasts):
        ticket = super().post(route,forecasts)
        with self.lock:
            payload = self.pending[ticket]
        self.reader.publish(self.local.job,ticket,payload)
        return ticket


class Service(prior.old.Service):
    def handler(self,role):
        original = super().handler(role)
        if role=='peer':
            return original
        class Measured(original):
            def process(receiver):
                ticket = receiver.headers.get(prior.old.TAG)
                super().process()
                self.inbox.reader.finish(ticket)
        return Measured


class Instrument(base.Instrument):
    def __enter__(self):
        self.reader = self.service.inbox.reader
        names = {c.co_name:c for c in prior.old.lab.Testbed.run.__code__.co_consts
                 if type(c) is CodeType}
        self.callers = (names['guarded'],names['agent'])
        super().__enter__()
        mon = sys.monitoring
        event = mon.events.LINE
        try:
            mon.register_callback(self.tool,event,self.line)
            self.callbacks += ((event,self.line),)
            for code in self.callers:
                mon.set_local_events(self.tool,code,event|mon.events.PY_RETURN)
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*exc):
        for code in self.callers:
            sys.monitoring.set_local_events(self.tool,code,0)
        super().__exit__(*exc)

    def entering(self,code,offset):
        super().entering(code,offset)
        loc = self.local
        require(getattr(loc,'departed',None) is None)
        if not hasattr(loc,'lane'):
            loc.lane = next(self.reader.lanes)
            loc.generation = 0
        loc.generation += 1
        self.reader.begin(loc.job,(loc.lane,loc.generation))
        self.service.inbox.local.job = loc.job

    def closing(self,code,offset,result):
        if code in self.callers:
            self.line(code,0)
            return
        loc = self.local
        loc.departed = loc.job
        super().closing(code,offset,result)
        self.service.inbox.local.job = None

    def line(self,code,lineno):
        job = getattr(self.local,'departed',None)
        if job is not None:
            self.local.departed = None
            self.reader.returned(job)


def schedule():
    work = [(b,d,l,c) for b in range(2) for d in range(2) for l in (3,5) for c in (0,1)]
    random.Random(422).shuffle(work)
    return work


def measure(b,d,level,change,parameters,smoke):
    seed = 422000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = Service()
    try:
        reader = Receiver()
        service.inbox = Inbox(reader)
        with reader, Sink() as sink, Instrument(service,parameters) as observer:
            observer.tokens = count(1)
            observer.sink = sink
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
    return dict(samples=reader.samples,done=reader.done,readings=reader.readings,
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
    require(smoke or not any((HERE / f).exists() for f in ('seal422.json','results422.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rows = []
    todo = [(0,0,3,1)] if smoke else schedule()
    for i, args in enumerate(todo):
        pair = {}
        for active in (i%2,1-i%2):
            pair[str(active)] = measure(*args,(source,table) if active else None,smoke)
        rows.append((*args,pair))
        print("Completed pair",i+1,flush=True)
    if not smoke:
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal422.json')
    from score422 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results422.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
