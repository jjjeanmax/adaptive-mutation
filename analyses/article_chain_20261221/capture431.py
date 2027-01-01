"""431. Bound service-side observer, shadow histories and selective retirement."""
from itertools import count, product
import json
from pathlib import Path
import random
import sys
from time import perf_counter_ns as now
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture428 import old, prior, Sink, Service, Receiver, SHORT, WIDE, require, fit, digest, commit, Schedule
from capture429 import Instrument
from capture421 import a
from phase_service_observer431 import Observer
from phase_request_exclusions import Stream


class Shadows:
    """Five comparisons, independent of the live observer register."""
    def __init__(self,parameters):
        self.arms = [[Stream(*parameters) for _ in range(5)] for _ in range(3)]
        self.gap = None

    def issue(self,rank,method,op,position,live):
        self.skip = position%16==9
        self.call = (rank,method,op)
        result = []
        for clean,hole,typed,prior,carry in self.arms:
            if self.gap:
                old,status = self.gap
                typed.issue(*old)
                typed.finish(None)
                prior.issue(*old)
                prior.finish(status)
            first = clean.issue(*self.call)
            middle = (None,)*3 if self.skip else tuple(
                s.issue(*self.call) for s in (hole,typed,prior))
            result.append((first,*middle,carry.issue(*self.call),live))
        self.gap = None
        return tuple(result)

    def finish(self,position,status):
        for shift,streams in zip((None,13,9),self.arms,strict=True):
            client = None if shift and (position+shift)%32<4 else status
            for n,s in enumerate(streams):
                if not self.skip or n in (0,4):
                    s.finish(status if n==4 and self.skip else client)
        if self.skip:
            self.gap = (self.call,status)


class Tracked(Receiver):
    def __init__(self,parameters):
        super().__init__()
        self.parameters = parameters
        self.live = Observer(*parameters) if parameters else None
        self.banks = {}
        self.positions = {}
        self.monitor = {}
        self.retired = []

    def begin(self,job,key):
        with self.lock:
            for i,state in enumerate(self.states):
                state.begin(*key,contained=i!=2)
            self.current[key[0]] = key[1]
            job.update(key=key,begun=now())
            if self.live:
                self.live.begin(key)
                self.banks[key[0]] = Shadows(self.parameters)
                self.positions.setdefault(key[0],0)

    def observe(self,kind,lane,generation):
        super().observe(kind,lane,generation)
        _,_,_,at,seen = self.samples[-1]
        if self.live and seen[0]:
            before = self.live.snapshot()
            if self.live.retire((lane,generation),drained=seen[0]):
                after = self.live.snapshot()
                self.retired.append((lane,generation,at,before,after,now()))

    def arrive(self,ticket,route):
        with self.lock:
            begin = now()
            lane,version,rank = self.pending[ticket]
            key = lane,version
            site,method,path = route
            op = a.operation((site,method,None,path))
            mask = self.live.issue(key,rank,op) if self.live else None
            issued = now()
            groups = self.banks[lane].issue(rank,method,op,self.positions[lane],mask) if self.live else ()
            require(ticket not in self.monitor)
            self.monitor[ticket] = (key,rank,op,begin,issued,groups)

    def response(self,ticket,code):
        with self.lock:
            key,rank,*_ = self.monitor[ticket]
            if self.live:
                lane = key[0]
                self.live.finish(key,rank,code)
                self.banks[lane].finish(self.positions[lane],code)
                self.positions[lane] += 1
            self.monitor[ticket] += (code,now())


class ObservedInbox(old.Inbox):
    def receive(self,ticket,route):
        forecasts,_ = super().receive(ticket,route)
        self.reader.arrive(ticket,route)
        return forecasts,now()


class Watched(Service):
    def handler(self,role):
        original = super().handler(role)
        if role=='peer':
            return original
        class Measured(original):
            def send_response(receiver,code,message=None):
                self.inbox.reader.response(receiver.headers.get(prior.old.TAG),int(code))
                return super().send_response(code,message)
        return Measured


def schedule():
    cells=list(product((0,1),(0,1),(3,5),(0,1)))
    random.Random(431).shuffle(cells)
    return [(*cell,1,'AT' if i%2 else 'TA') for i,cell in enumerate(cells)]


def measure(b,d,level,change,reset,parameters,smoke):
    seed = 43100000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    plan = Schedule(seed,reset)
    service = Watched()
    try:
        reader = Tracked(parameters)
        service.inbox = ObservedInbox(reader)
        with patch.object(prior.old.lab,'random',plan), reader, Sink() as sink, Sink() as extra, Sink() as reset_in, Instrument(service,parameters) as observer:
            observer.plan = plan
            observer.reset_in = reset_in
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
    return dict(monitor=reader.monitor,retired=reader.retired,
                dispatched=sorted((t,i,*v) for (t,i),v in reset_in.receipts.items()),
                outer=observer.outer,planned=plan.planned,states=plan.states,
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
    require(smoke or not any((HERE / f).exists() for f in ('seal431.json','results431.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rows = []
    todo = [(0,0,3,1,1,'AT')] if smoke else schedule()
    for i, (*args,order) in enumerate(todo):
        pair = {who:measure(*args,(source,table) if who=='T' else None,smoke)
                for who in order}
        rows.append((*args,order,pair))
        print("Completed pair",i+1,flush=True)
    if not smoke:
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal431.json')
    from score431 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results431.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
