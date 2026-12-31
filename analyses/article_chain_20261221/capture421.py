"""Isolated paired observations. Store only a prediction digest and aggregates."""
from pathlib import Path
import json
import random
import sys
import threading
from time import perf_counter_ns as now
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import capture370 as prior
from calibration369 import require, a, fit, digest
from channel368 import commit
from itertools import count
import capture394 as old
from phase_completion_edges import Tail
from phase_attempt_window405 import AttemptWindow, Limit, Once, eligible

EPOCH=object()
WIDE=Limit(EPOCH,616_000_000)
SHORT=Limit(EPOCH,176_000_000)
ARMS=('base','common','version','suffix','stale','open')



import http.client
from urllib.parse import urlsplit
from capture405 import Sink
from phase_group_open421 import Opening, answers
from phase_lease421 import Lease
from phase_request_intake369 import Inbox


class BoundInbox:
    """One local sender and receiver per call. Same arrival stamp for all arms."""
    def __init__(self):
        self.raw = Inbox()
        self.pending = {}
        self.used = {}
        self.local = threading.local()
        self.lock = threading.Lock()

    def post(self, route, forecasts):
        envelope = ()
        if forecasts:
            witness = self.local.witness
            envelope = (witness, tuple(answers(m, witness) for m in forecasts[2:]))
        token = self.raw.post(route, forecasts)
        with self.lock:
            self.pending[token] = envelope
        return token

    def receive(self, token, route):
        output = self.raw.receive(token, route)
        require(output is not None)
        with self.lock:
            self.used[token] = self.pending.pop(token)
            return output[0], now()

    def empty(self):
        return self.raw.empty() and not self.pending


class Instrument(old.Instrument):
    def __enter__(self):
        super().__enter__()
        self.read = http.client.HTTPResponse.read
        local, inner = self.local, self.read

        def observed(response, *args, **kwargs):
            result = inner(response, *args, **kwargs)
            if getattr(local, 'transport', False) and getattr(local, 'job', None) is not None:
                local.delivered = True
            return result
        http.client.HTTPResponse.read = observed
        return self

    def __exit__(self, *exc):
        http.client.HTTPResponse.read = self.read
        super().__exit__(*exc)

    def snapshot(self):
        world = self.service.world
        with world.lock:
            return len(world.mutations), world.active

    def entering(self, code, offset):
        super().entering(code,offset)
        loc = self.local
        loc.job.update(messages=[],proofs=[],augment=[],token=next(self.tokens))
        loc.tails = (Tail(),Tail()) if self.parameters else ()
        if self.parameters:
            loc.group = Opening()
            loc.pairs = [(Lease(EPOCH), Lease(EPOCH)) for _ in range(2)]
            loc.fired = [[Once(), Once()] for _ in range(2)]
            loc.windows = [AttemptWindow(EPOCH) for _ in range(2)]
            loc.once = [[Once() for _ in ARMS] for _ in range(2)]

    def request(self, url, path='/', method='GET', data=None, headers=None):
        loc = self.local
        i = getattr(loc,'count',0)
        if getattr(loc,'job',None) is None:
            return super().request(url,path,method,data,headers)
        job = loc.job
        rank = len(job['calls'])
        site = self.ports[urlsplit(url).port]
        op = a.operation((site,method,None,path))
        if self.parameters:
            self.service.inbox.local.witness = loc.group.issue(rank, op)
        before = self.snapshot()
        loc.delivered = False
        response = super().request(url,path,method,data,headers)
        after = self.snapshot()
        job['proofs'].append((before, after, loc.delivered))
        if loc.tails:
            _,(site,m,p),_,_,back,status,_ = loc.job['calls'][-1]
            op = a.operation((site,m,None,p))
            for k,tail in enumerate(loc.tails):
                code=None if k and (i+13)%32<4 else status
                edge=loc.job['edges'][-1]
                tail.response(op,code,edge,back)
                args = (rank,op,code,edge,back)
                loc.windows[k].completed(*args)
                live, blind = loc.pairs[k]
                live.completed(*args, site, before, after, loc.delivered)
                blind.completed(*args, site, None, None, loc.delivered)
        return response

    def suspend(self):
        super().suspend()
        loc = self.local
        job = loc.job
        current = self.snapshot()
        if not loc.tails:
            return
        loc.group.pause()
        flags, output = [], []
        rank,_,guard,_ = job['pauses'][-1]
        entered,options,_,_ = job['gate'][-1]
        hints = []
        for k,tail in enumerate(loc.tails):
            option = options[k]
            plain = guard[k+1] or (4 if option and option.due else None)
            h = tail.wait(entered)
            baseline=plain or h.bounded
            lower=option.lower if option else None
            extra=loc.windows[k].pause(entered,self.version,EPOCH)
            x,y = loc.pairs[k]
            extra_pair = (x.pause(entered, self.version, EPOCH, current),
                          y.pause(entered, self.version, EPOCH, None))
            flags.append(extra_pair)
            limits=[4 if eligible(lower,u,EPOCH) else None for u in (WIDE,self.version,SHORT)]
            variants=(None,limits[0],limits[1],extra,limits[2],extra)
            out=[p.merge(baseline,m) for p,m in zip(loc.once[k],variants,strict=True)]
            if out[-1]==4 and not baseline:
                out[-1]=5
            hints.append(tuple(out))
            enhanced, blind = (v.merge(baseline, item)
                               for v, item in zip(loc.fired[k], extra_pair, strict=True))
            safe = 5 if enhanced == 4 and out[3] != 4 else enhanced
            output.append((out[3],enhanced,blind,safe))
        job['augment'].append((current,tuple(flags)))
        signals = tuple(hints),tuple(output)
        item = (job['token'],len(job['messages']),rank,signals,now())
        job['messages'].append(item)
        if any(any(z) for part in signals for z in part):
            self.sink.items.put(item)

    def resume(self):
        super().resume()
        if self.parameters:
            self.local.group.resume()
        for k,tail in enumerate(self.local.tails):
            wake=self.local.job['gate'][-1][-1]
            tail.resume(wake)
            self.local.windows[k].resume(wake)
            for v in self.local.pairs[k]:
                v.resume(wake)


def schedule():
    work = [(b,d,l,c) for b in range(2) for d in range(2) for l in (3,5) for c in (0,1)]
    random.Random(421).shuffle(work)
    return work


def measure(b,d,level,change,parameters,smoke):
    seed = 421000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = prior.old.Service()
    try:
        service.inbox = BoundInbox()
        with Sink() as sink, Instrument(service,parameters) as observer:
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
    return dict(receipts=sorted((t,i,*v) for (t,i),v in sink.receipts.items()),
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
    require(smoke or not any((HERE / f).exists() for f in ('seal421.json','results421.json')))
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
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal421.json')
    from score421 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results421.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
