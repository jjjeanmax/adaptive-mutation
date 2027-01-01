"""429. Passive pre-request signals in the versioned local fixture."""
from itertools import count, product
import json
from pathlib import Path
import random
import sys
from time import perf_counter_ns as now
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture428 as earlier
from capture428 import old, prior, Sink, Service, Receiver, SHORT, WIDE, require, fit, digest, commit, Schedule
from phase_rebinding429 import Rebinding


class Instrument(earlier.Instrument):
    def entering(self,code,offset):
        super().entering(code,offset)
        self.local.job['reset']=[]
        self.local.rebinding=(Rebinding(),Rebinding()) if self.parameters else ()

    def request(self,url,path='/',method='GET',data=None,headers=None):
        loc=self.local
        i=getattr(loc,'count',0)
        answer=super().request(url,path,method,data,headers)
        if getattr(loc,'job',None) is not None and loc.rebinding:
            job=loc.job
            _,route,_,_,_,code,masks=job['calls'][-1]
            before,after,received=job['proofs'][-1]
            for k,model in enumerate(loc.rebinding):
                status=None if k and (i+13)%32<4 else code
                model.completed(len(job['calls'])-1,route[0],masks[2+k],status,received,before,after)
        return answer

    def suspend(self):
        super().suspend()
        job=self.local.job
        if not self.parameters:
            return
        current=job['augment'][-1][0]
        values=tuple(m.pause(current) for m in self.local.rebinding)
        index=len(job['reset'])
        rank=len(job['calls'])
        issued=now()
        job['reset'].append((rank,values,issued))
        if any(any(x) for x in values):
            self.reset_in.items.put((job['token'],index,rank,values,issued))


def schedule():
    cells=list(product((0,1),(0,1),(3,5),(0,1)))
    random.Random(429).shuffle(cells)
    return [(*cell,1,'AT' if i%2 else 'TA') for i,cell in enumerate(cells)]


def measure(b,d,level,change,reset,parameters,smoke):
    seed = 42900000 + 1000*int(smoke) + 100*b + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    plan = Schedule(seed,reset)
    service = Service()
    try:
        reader = Receiver()
        service.inbox = old.Inbox(reader)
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
    return dict(dispatched=sorted((t,i,*v) for (t,i),v in reset_in.receipts.items()),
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
    require(smoke or not any((HERE / f).exists() for f in ('seal429.json','results429.json')))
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
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal429.json')
    from score429 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results429.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
