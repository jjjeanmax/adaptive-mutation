"""423. Observe classes of completed returns, never save their contents."""
from itertools import count
import json
from pathlib import Path
import random
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

import capture422 as old
from capture422 import prior, Sink, Service, Receiver, SHORT, WIDE, require, fit, digest, commit
from capture421 import EPOCH, a
from phase_completed_groups423 import CompletedGroups, effect


class Instrument(old.Instrument):
    def __enter__(self):
        super().__enter__()
        module = prior.old.lab
        original = module.threading
        slots = self.slots = {}
        self.outer = []

        class Worker(threading.Thread):
            def start(worker):
                require(worker not in slots)
                slots[worker] = len(slots)
                return super().start()

        class Tracked:
            def __getattr__(self, key):
                return Worker if key == 'Thread' else getattr(original,key)
        module.threading = Tracked()
        return self

    def entering(self, code, offset):
        super().entering(code,offset)
        loc = self.local
        loc.job.update(effects=[],extra=[])
        loc.completed = [CompletedGroups(EPOCH,self.version,WIDE) for _ in range(2)] if self.parameters else ()
        loc.audit_index = getattr(loc,'audit_index',0) + 1
        loc.audit_rank = 0

    def request(self,url,path='/',method='GET',data=None,headers=None):
        loc = self.local
        if getattr(loc,'job',None) is None:
            return super().request(url,path,method,data,headers)
        i = getattr(loc,'count',0)
        rank = loc.audit_rank
        slot = self.slots[threading.current_thread()]
        order = slot, loc.audit_index, rank
        loc.audit_rank += 1
        response = super().request(url,path,method,data,headers)
        ticket,route,_,_,back,status,_ = loc.job['calls'][-1]
        self.outer.append((*order,ticket))
        site,method,path = route
        op = a.operation((site,method,None,path))
        observed = effect(op,response[1])
        loc.job['effects'].append(observed)
        for k,model in enumerate(loc.completed):
            code = None if k and (i+13)%32<4 else status
            model.completed(rank,op,code,observed,loc.delivered,back)
        return response

    def suspend(self):
        super().suspend()
        loc = self.local
        job = loc.job
        entered = job['gate'][-1][0]
        values = tuple(model.pause(entered) for model in loc.completed)
        rank = len(job['calls'])
        published = now()
        index = len(job['extra'])
        job['extra'].append((rank,published,values))
        if any(any(v) for v in values):
            self.extra.items.put((job['token'],index,rank,values,published))

    def resume(self):
        super().resume()
        for model in self.local.completed:
            model.resume(self.local.job['gate'][-1][-1])


def schedule():
    work = [(b,d,l,c) for b in range(2) for d in range(2) for l in (3,5) for c in (0,1)]
    random.Random(423).shuffle(work)
    return work


def measure(b,d,level,change,parameters,smoke):
    seed = 423000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = Service()
    try:
        reader = Receiver()
        service.inbox = old.Inbox(reader)
        with reader, Sink() as sink, Sink() as extra, Instrument(service,parameters) as observer:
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
    return dict(outer=observer.outer,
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
    require(smoke or not any((HERE / f).exists() for f in ('seal423.json','results423.json')))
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
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal423.json')
    from score423 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results423.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
