"""One-shot local service timing for PLAN369B. Keep requests and labels in memory."""
import json
from pathlib import Path
import random
import sys
import threading
import time
from types import CodeType
from time import perf_counter_ns as now
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from calibration369 import fit, digest, require, a
from phase_request_intake369 import Intake, Inbox
from channel368 import commit
import testbed as lab

NS = 10**9
TAG = 'X-Observation'
original_request = lab.request


class Clock:
    monotonic = staticmethod(time.perf_counter)
    perf_counter = staticmethod(time.perf_counter)
    time = staticmethod(time.time)


class Service(lab.Testbed):
    def __init__(self):
        self.inbox = Inbox()
        self.checked = {}
        self.lock = threading.Lock()
        super().__init__()

    def handler(self, role):
        base = super().handler(role)
        if role=='peer':
            return base
        class Measured(base):
            def process(receiver):
                arrived = now()
                ticket = receiver.headers.get(TAG)
                route = role,receiver.command,urlsplit(receiver.path).path
                delivery = self.inbox.receive(ticket,route)
                process = now()
                super().process()
                with self.lock:
                    require(ticket not in self.checked)
                    self.checked[ticket] = route,arrived,delivery,process
        return Measured


class Observer:
    def __init__(self, service, parameters):
        self.service = service
        self.parameters = parameters
        self.local = threading.local()
        # Output grouping only. Intake sees the identical protocol for both.
        self.jobs = ([],[])
        children = {f.co_name:f for f in lab.Testbed.run.__code__.co_consts if type(f) is CodeType}
        self.roots = children['benign'],children['agent_episode']
        self.ports = {v:k for k,v in service.world.ports.items()}

    def entering(self,code,offset):
        group = self.jobs[self.roots.index(code)]
        row = dict(opened=now(), calls=[])
        if not hasattr(self.local,'intake'):
            self.local.intake = Intake(*self.parameters) if self.parameters else None
        if self.local.intake:
            self.local.intake.begin()
        self.local.job = row
        group.append(row)

    def closing(self,code,offset,result):
        if self.local.intake:
            self.local.intake.close()
        self.local.job['closed'] = now()
        self.local.job = None

    def request(self,url,path='/',method='GET',data=None,headers=None):
        entered = now()
        parsed = urlsplit(url)
        require(parsed.hostname=='127.0.0.1' and parsed.port in self.ports)
        role = self.ports[parsed.port]
        if role=='peer':
            require(not hasattr(self.local,'job'))
            return original_request(url,path,method,data,headers)
        route = role,method,path
        op = a.operation((role,method,None,path))
        require(a.request(op)[0]==method)
        s = self.local.intake
        forecasts = s.issue(method,op) if s else ()
        ticket = self.service.inbox.post(route,forecasts)
        placed = now()
        extra = dict(headers or {})
        require(TAG not in extra)
        extra[TAG] = ticket
        response = original_request(url,path,method,data,extra)
        received = now()
        status = response[0]
        if s:
            s.finish(status)
        self.local.job['calls'].append((ticket,route,entered,placed,received,status,forecasts))
        return response

    def __enter__(self):
        mon = sys.monitoring
        self.tool = next(i for i in (3,4) if mon.get_tool(i) is None)
        mon.use_tool_id(self.tool,'passive_local_boundaries')
        self.callbacks = ((mon.events.PY_START,self.entering),(mon.events.PY_RETURN,self.closing))
        try:
            for event,cb in self.callbacks:
                mon.register_callback(self.tool,event,cb)
            for code in self.roots:
                mon.set_local_events(self.tool,code,mon.events.PY_START|mon.events.PY_RETURN)
            lab.time = Clock
            lab.request = self.request
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self,*exc):
        lab.time = time
        lab.request = original_request
        mon = sys.monitoring
        for code in self.roots:
            mon.set_local_events(self.tool,code,0)
        for event,_ in self.callbacks:
            mon.register_callback(self.tool,event,None)
        mon.free_tool_id(self.tool)


def measure(b,level,seed,parameters):
    duration = [4.25,10][b]
    service = Service()
    try:
        with Observer(service,parameters) as observer:
            result = service.run(level,'static',seed,duration,'local',
                stage_seconds=.32,action_interval=(.08,.32)[b],
                repeat_episodes=True,episode_rest=.5,legit_interval=.08)
        origin = round(service.world.origin*NS)
        require(service.inbox.empty())
    finally:
        service.close()
    # Discard response contents. Keep only the clocks, roles, codes and
    # fixture routes needed to check the assignment after the seal.
    return dict(origin=origin, stop=origin+round(duration*NS),
                truth=[(origin+round(e['time_s']*NS),e['state'],e['reason']) for e in result['truth']],
                clients=[(origin+round(c['time_s']*NS),c['actor'],c['status']) for c in result['clients']],
                service=[(origin+round(e['received_s']*NS),(e['target'],e['method'],e['path']),e['status'])
                         for e in result['events'] if e['source']=='http' and e['target']!='peer'],
                episodes=len(result['episodes']), jobs=observer.jobs, checked=service.checked)


def schedule():
    pairs = [(b,q) for b in (0,1) for q in range(6)]
    random.Random(369).shuffle(pairs)
    return pairs


if __name__=='__main__':
    require(not (HERE/'seal369b.json').exists())
    source,table = fit()
    old = json.loads((HERE/'seal369.json').read_bytes())
    require(old['tables']==digest([sorted((repr(k),m) for k,m in t.items()) for t in table]))
    require(sys.version_info[:2]==(3,12))
    records = []
    for b,level in schedule():
        seed = 369000+10*b+level
        first = (b+level)%2
        pair = {}
        for active in (first,1-first):
            pair[str(active)] = measure(b,level,seed,(source,table) if active else None)
        records.append((b,level,pair))
        print('Completed pair',len(records),flush=True)
    seal = commit(records,{'calibration':old['tables'],'version':sys.version.split()[0]},'seal369b.json')
    from score369b import score
    report = score(records,source,table)
    with (HERE/'results369b.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**report),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print(report['totals'],flush=True)
