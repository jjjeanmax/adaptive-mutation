"""428. Measure carry-over between jobs in the unchanged local service."""
from itertools import count
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import threading
from time import perf_counter_ns as now
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture423 as base
from capture423 import old, prior, Sink, Service, Receiver, SHORT, WIDE, require, fit, digest, commit


class Schedule:
    """Separate the local fixture's random draw stream from the observer."""
    def __init__(self, seed, reset):
        self.target = seed+915
        self.rng = None
        self.reset = reset
        ledger = random.Random(seed+428000000)
        serials = ledger.sample(range(1,2**30),64)
        self.plans = {(s,g):(serials[s*32+g-1],ledger.getrandbits(128))
                      for s in range(2) for g in range(1,33)}
        self.planned = []
        self.states = []

    def Random(self, seed):
        draw = random.Random(seed)
        if seed==self.target:
            require(self.rng is None)
            self.rng = draw
        return draw

    def begin(self,slot,g):
        serial,seed = self.plans[slot,g]
        if slot==1:
            require(self.rng is not None)
            if self.reset and g>1:
                self.rng.seed(seed)
            state = sha256(repr(self.rng.getstate()).encode('ascii')).hexdigest()
            self.states.append((g,state))
        self.planned.append((slot,g,serial,now()))


class Instrument(base.Instrument):
    def entering(self,code,offset):
        slot = self.slots[threading.current_thread()]
        self.plan.begin(slot,getattr(self.local,'audit_index',0)+1)
        super().entering(code,offset)


def schedule():
    # Keep both arms of each matched condition adjacent, alternate the order.
    cells = [(0,d,l,c) for d in (0,1) for l in (3,5) for c in (0,1)]
    rng = random.Random(428)
    rng.shuffle(cells)
    return [(*cell,r,'AT' if (i+r)%2 else 'TA') for i,cell in enumerate(cells)
            for r in (i//2%2,1-i//2%2)]


def measure(b,d,level,change,reset,parameters,smoke):
    seed = 42800000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    plan = Schedule(seed,reset)
    service = Service()
    try:
        reader = Receiver()
        service.inbox = old.Inbox(reader)
        with patch.object(prior.old.lab,'random',plan), reader, Sink() as sink, Sink() as extra, Instrument(service,parameters) as observer:
            observer.plan = plan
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
    return dict(outer=observer.outer,planned=plan.planned,states=plan.states,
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
    require(smoke or not any((HERE / f).exists() for f in ('seal428.json','results428.json')))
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
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal428.json')
    from score428 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results428.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
