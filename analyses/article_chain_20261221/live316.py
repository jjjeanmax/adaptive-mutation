"""Local direct clocks and live predictions. Operates on the fixed loopback fixture only."""
import hashlib
import json
from pathlib import Path
import random
import sys
import threading
import time
import types

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE),str(LAB)]
import testbed as lab
import capture315 as frozen
from phase_job_dispatch import JobDispatch

NS = 10**9
DEST = HERE/'records316.json'
BOUND = 250_000_000


def check(ok, msg='inconsistent dispatch'):
    if not ok:
        raise ValueError(msg)


def pins():
    paths = [HERE/n for n in ('live316.py','PLAN316.md','capture315.py','trained315.json')]
    paths.extend(LAB/n for n in ('phase_job_dispatch.py','phase_task_last_writer.py','testbed.py',
                                 'phase_previous_action.py','phase_client_resolution.py'))
    return {f.name:hashlib.sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in paths}


def schedule():
    rng = random.Random(316)
    for block in range(4):
        order = list(range(6))
        rng.shuffle(order)
        for level in order:
            yield block,level,rng.randrange(10**8)


class Clock:
    monotonic = staticmethod(time.perf_counter)

    def __getattr__(self, key):
        return getattr(time,key)


class Stream:
    def __init__(self, factory):
        self.est = JobDispatch(factory)
        self.token = None
        self.job = self.pending = None
        self.rows = []
        self.after = False

    def begin(self):
        check(self.token is None and not self.after)
        self.token, stamp = self.est.start(contained=True)
        self.job = dict(version=self.token.version, start=stamp, calls=[])
        self.rows.append(self.job)

    def leave(self):
        self.job['leaving'] = self.est.leaving(self.token)
        self.after = True

    def caller(self):
        if self.after:
            now,registered,code = self.est.resumed(self.token)
            self.job.update(resume=now,registered=registered,retired=code)
            self.token = self.job = None
            self.after = False

    def call(self, method):
        check(self.pending is None)
        t,u,pair = self.est.admit(self.token,{'GET':0,'POST':1}[method])
        self.pending = dict(enter=t,ready=u,answer=[v.hex() for v in pair])
        self.job['calls'].append(self.pending)
        # Query type and measured times only. Nothing here observes the response.
        self.pending['verb'] = int(method=='POST')

    def request(self):
        if self.pending is not None:
            check('send' not in self.pending)
            self.pending['send'] = time.perf_counter_ns()

    def returned(self, status):
        c = self.pending
        c['receipt'] = self.est.returned(self.token,c['enter'],status)
        c['status'] = status
        check(c['enter'] <= c['ready'] < c['send'] < c['receipt'])
        self.pending = None


def children(code):
    return {c.co_name:c for c in code.co_consts if type(c) is types.CodeType}


class Probe:
    """Only these synchronous lexical boundaries are enrolled.

    Runtime names assign scopes. No name or return value of the job is sent
    to JobDispatch, and the same setup serves both kinds of workers.
    """
    def __init__(self, weights):
        self.factory = lambda: frozen.Estimate(weights)
        self.streams = {}
        self.local = threading.local()
        c = children(lab.Testbed.run.__code__)
        self.roots = (c['benign'],c['agent_episode'])
        self.callers = (c['guarded'],c['agent'])
        self.client = c['client']
        self.request = lab.request.__code__
        self.errors = 0

    def entering(self, code, offset):
        if code in self.roots:
            if not hasattr(self.local,'s'):
                s = self.local.s = Stream(self.factory)
                self.streams[code] = s
            self.local.s.begin()
        elif code is self.client:
            self.local.s.call(sys._getframe(1).f_locals['method'])
        elif code is self.request and hasattr(self.local,'s'):
            self.local.s.request()

    def returning(self, code, offset, result):
        if code in self.roots:
            self.local.s.leave()
        elif code is self.client:
            self.local.s.returned(result[0])
        else:
            self.line(code,0)

    def line(self, code, lineno):
        if hasattr(self.local,'s'):
            self.local.s.caller()

    def __enter__(self):
        m = sys.monitoring
        ev = m.events
        self.tool = next(i for i in (3,4) if m.get_tool(i) is None)
        m.use_tool_id(self.tool,'local-job-clock')
        self.callbacks = ((ev.PY_START,self.entering),(ev.PY_RETURN,self.returning),(ev.LINE,self.line))
        self.functions = []
        try:
            for event,cb in self.callbacks:
                m.register_callback(self.tool,event,cb)
            for code in (*self.roots,self.client,*self.callers,self.request):
                mask = (ev.LINE|ev.PY_RETURN if code in self.callers else
                        ev.PY_START if code is self.request else ev.PY_START|ev.PY_RETURN)
                m.set_local_events(self.tool,code,mask)
                self.functions.append(code)
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self, *exc):
        m = sys.monitoring
        for code in self.functions:
            m.set_local_events(self.tool,code,0)
        for event,_ in self.callbacks:
            m.register_callback(self.tool,event,None)
        m.free_tool_id(self.tool)

def measure(weights, block, level, seed):
    slow = bool(block%2)
    duration = 10.0 if slow else 4.25
    fixture = lab.Testbed()
    try:
        with Probe(weights) as observer:
            result = fixture.run(level,'static',seed,duration,'local',
                stage_seconds=.32,action_interval=.32 if slow else .08,
                repeat_episodes=True,episode_rest=.5,legit_interval=.08)
        origin = round(fixture.world.origin*NS)
        rows = {}
        for role,code in zip(('background','episodes'),observer.roots,strict=True):
            lane = observer.streams.get(code)
            check(lane is None or lane.token is lane.pending is None)
            rows[role] = [] if lane is None else lane.rows
        check(len(rows['episodes'])==len(result['episodes']))
        check(len(rows['background'])==1)
        check(sum(len(j['calls']) for group in rows.values() for j in group)==len(result['clients']))
        ref = [[origin+round(t['time_s']*NS),t['state']] for t in result['truth']]
        # Sanitize the reference after all predictions in the run have been registered.
        # Save only method-independent actor and time for audit, no body or identifier.
        calls = [[origin+round(e['time_s']*NS),int(e['actor']=='agent'),e['status']]
                 for e in result['clients']]
        return dict(block=block,level=level,seed=seed,origin=origin,
                    stop=origin+round(duration*NS),ref=ref,checks=calls,**rows)
    finally:
        fixture.close()


def collect():
    check(not DEST.exists())
    partial = DEST.with_suffix('.partial')
    check(not partial.exists())
    weights = frozen.models()
    old = lab.time
    try:
        lab.time = Clock()
        rows = []
        with partial.open('x',encoding='utf8',newline='\n') as f:
            for index,args in enumerate(schedule()):
                row = measure(weights,*args)
                rows.append(row)
                f.write(json.dumps(row,separators=(',',':'))+'\n')
                f.flush()
                print('completed',index+1,flush=True)
        doc = dict(pins=pins(),python=sys.version.split()[0],platform=sys.platform,
                   resolution=time.get_clock_info('perf_counter').resolution,rows=rows)
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
        check(json.loads(DEST.read_bytes())==doc)
        partial.unlink()
    finally:
        lab.time = old


if __name__ == '__main__':
    check(sys.argv[1:] == ['--collect'])
    collect()
