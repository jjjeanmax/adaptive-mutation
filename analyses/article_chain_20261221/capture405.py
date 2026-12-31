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
from queue import SimpleQueue
import capture394 as old
from phase_completion_edges import Tail
from phase_attempt_window405 import AttemptWindow, Limit, Once, eligible

EPOCH=object()
WIDE=Limit(EPOCH,616_000_000)
SHORT=Limit(EPOCH,176_000_000)
ARMS=('base','common','version','suffix','stale','open')



class Sink:
    def __init__(self):
        self.items = SimpleQueue()
        self.stored = {}
        self.receipts = {}
        self.worker = threading.Thread(target=self.receive)

    def receive(self):
        while (item := self.items.get()) is not None:
            token, number, rank, signals, issued = item
            previous = self.stored.get(token)
            if previous is not None:
                require(previous[1] < number and previous[2] <= rank)
            self.stored[token] = item
            key=token,number
            require(key not in self.receipts)
            self.receipts[key] = (rank,signals,issued)
            self.receipts[key] += (now(),)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *exc):
        self.items.put(None)
        self.worker.join()


class Instrument(old.Instrument):
    def entering(self, code, offset):
        super().entering(code,offset)
        loc = self.local
        loc.job.update(messages=[],token=next(self.tokens))
        loc.tails = (Tail(),Tail()) if self.parameters else ()
        if self.parameters:
            loc.windows = [AttemptWindow(EPOCH) for _ in range(2)]
            loc.once = [[Once() for _ in ARMS] for _ in range(2)]

    def request(self, url, path='/', method='GET', data=None, headers=None):
        loc = self.local
        i = getattr(loc,'count',0)
        response = super().request(url,path,method,data,headers)
        if getattr(loc,'job',None) is not None and loc.tails:
            _,(site,m,p),_,_,back,status,_ = loc.job['calls'][-1]
            op = a.operation((site,m,None,p))
            for k,tail in enumerate(loc.tails):
                code=None if k and (i+13)%32<4 else status
                edge=loc.job['edges'][-1]
                tail.response(op,code,edge,back)
                loc.windows[k].completed(len(loc.job['calls'])-1,op,code,edge,back)
        return response

    def suspend(self):
        super().suspend()
        loc = self.local
        job = loc.job
        if not loc.tails:
            return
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
            limits=[4 if eligible(lower,u,EPOCH) else None for u in (WIDE,self.version,SHORT)]
            variants=(None,limits[0],limits[1],extra,limits[2],extra)
            out=[p.merge(baseline,m) for p,m in zip(loc.once[k],variants,strict=True)]
            if out[-1]==4 and not baseline:
                out[-1]=5
            hints.append(tuple(out))
        signals = tuple(hints)
        item = (job['token'],len(job['messages']),rank,signals,now())
        job['messages'].append(item)
        if any(any(z) for z in signals):
            self.sink.items.put(item)

    def resume(self):
        super().resume()
        for k,tail in enumerate(self.local.tails):
            wake=self.local.job['gate'][-1][-1]
            tail.resume(wake)
            self.local.windows[k].resume(wake)


def schedule():
    # Include two shorter paths as negative controls.
    work = [(b,d,l) for b in range(2) for d in range(2) for l in (1,3,5)]
    random.Random(405).shuffle(work)
    return work


def measure(b,d,level,parameters):
    seed = 405700 + 100*b + 10*d + level
    duration = {1:(3,5),3:(5,10),5:(8,16)}[level][b]
    service = prior.old.Service()
    try:
        with Sink() as sink, Instrument(service,parameters) as observer:
            observer.tokens = count(1)
            observer.sink = sink
            observer.version=(SHORT,WIDE)[d]
            result = service.run(level,'static',seed,duration,'local',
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
                truth=[(stamp(e),e['state'],e['reason']) for e in result['truth']],
                clients=[(stamp(c),c['actor'],c['status']) for c in result['clients']],
                service=[(stamp(e,'received_s'),(e['target'],e['method'],e['path']),e['status'])
                         for e in result['events'] if e['source']=='http' and e['target']!='peer'],
                episodes=len(result['episodes']), jobs=observer.jobs, checked=service.checked)


def run():
    require(sys.version_info[:2]==(3,12))
    require(not any((HERE / f).exists() for f in ('seal405.json','results405.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rows = []
    for i, (b,d,level) in enumerate(schedule()):
        pair = {}
        for active in (i%2,1-i%2):
            pair[str(active)] = measure(b,d,level,(source,table) if active else None)
        rows.append((b,d,level,pair))
        print("Completed pair",i+1,flush=True)
    seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal405.json')
    from score405 import score
    doc = score(rows,source,table)
    require(digest(rows)==seal['observations'])
    with (HERE/'results405.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print(doc['totals']['all']['suffix/q2'],flush=True)


if __name__ == '__main__':
    run()
