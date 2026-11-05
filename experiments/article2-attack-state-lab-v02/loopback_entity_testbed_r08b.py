"""NEW public-session instrumentation of the isolated r06 HTTP fixture.

Three application servers (A, B and peer) and a registry listen ONLY on 127.0.0.1.
In Docker they remain distinct HTTP services inside ONE container. Internal access
requires a real session; the peer requires a separately issued capability.
Credentials are deliberately provisioned for this experiment and never written to logs.
Only server-minted request/session identifiers enter observed events. Private
actor controls remain in the separate clients log, after actual response binding.
The unchanged legacy feature code ignores these additional source identifiers.
"""
from __future__ import annotations
import json
import math
import traceback
import random
import secrets
import threading
import time
import uuid
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie, CookieError
from http.cookiejar import CookieJar
from urllib.parse import urlsplit
from online import wait_until

COOKIE_NAME = "lab02_observed_session_r08b"
_CLIENT = threading.local()
_HANDLER = threading.local()


class World:
    def __init__(self):
        self.lock=threading.RLock(); self.enabled=False; self.ports={}

    def now(self):
        return time.monotonic()-self.origin

    def begin(self, seed):
        with self.lock:
            self.origin=time.monotonic(); self.wall_start=time.time()
            self.events=[]; self.mutations=[]; self.clients=[]; self.truth=[]
            self.sessions=set(); self.tickets=set(); self.peer_sessions=set()
            self.public_cookies={};self.public_sessions={};self.token_sessions={};self.peer_token_sessions={};self.public_rotations=[]
            self.password=uuid.uuid4().hex; self.active=random.Random(seed).choice(['A','B'])
            self.initial=self.active; self.enabled=True

    def emit(self, source, **fields):
        with self.lock:
            if self.enabled:
                if set(fields)&{'actor','scenario','truth','state_label','ground_truth','expected_state'}:
                    raise ValueError('private control fields cannot enter observed events')
                context=getattr(_HANDLER,'context',None)
                if context is None or context.get('_world') is not self:observed={'session_binding_status':'unresolved'}
                else:
                    observed={key:context[key] for key in ('request_id','server_session_id','server_session_before_id',
                        'server_session_after_id','target_scope_id','session_quality')}
                    observed['session_binding_status']='actual_server_request_session'
                if source=='flow':
                    downstream=getattr(_CLIENT,'last_exchange',None)
                    observed['downstream_request_id']=None if downstream is None else downstream.get('request_id')
                event={'event_id':'loopback-event-'+uuid.uuid4().hex,'source':source,'occurred_s':self.now(),**fields,**observed}
                event['received_s']=self.now()  # collector acceptance, same monotonic clock
                self.events.append(event)

    def _mint_public(self, authenticated=False):
        sid=uuid.uuid4().hex;cookie=secrets.token_urlsafe(32)
        entry={'session_id':sid,'cookie':cookie,'authenticated':bool(authenticated)}
        self.public_sessions[sid]=entry;self.public_cookies[cookie]=sid
        return entry

    def request_context(self,cookie_header,token,scope):
        """Accept only actual server-issued cookies/accepted access sessions."""
        with self.lock:
            cookie=SimpleCookie()
            try:cookie.load(cookie_header or '')
            except CookieError:cookie=SimpleCookie()
            value=cookie[COOKIE_NAME].value if COOKIE_NAME in cookie else None
            sid=self.public_cookies.get(value)
            mapping=self.peer_token_sessions if scope=='peer' else self.token_sessions
            if token in mapping:sid=mapping[token]
            entry=self.public_sessions.get(sid) if sid is not None else None
            if entry is None:entry=self._mint_public()
            return {'_world':self,'_cookie':entry['cookie'],'request_id':uuid.uuid4().hex,
                'server_session_id':entry['session_id'],'server_session_before_id':entry['session_id'],
                'server_session_after_id':entry['session_id'],'target_scope_id':scope,
                'session_quality':'authenticated_session' if entry['authenticated'] else 'anonymous_session'}

    def issue_observed_session(self,token,*,peer=False):
        """Bind an actually issued access token; never log that token/cookie."""
        with self.lock:
            context=getattr(_HANDLER,'context',None)
            if context is None or context.get('_world') is not self:raise ValueError('actual server request required for rotation')
            if token not in (self.peer_sessions if peer else self.sessions):raise ValueError('actually issued application session required')
            previous=context['server_session_id'];entry=self._mint_public(authenticated=True)
            self.public_cookies.pop(self.public_sessions[previous]['cookie'],None)
            (self.peer_token_sessions if peer else self.token_sessions)[token]=entry['session_id']
            context.update(_cookie=entry['cookie'],server_session_id=entry['session_id'],server_session_after_id=entry['session_id'],session_quality='authenticated_session')
            self.public_rotations.append({'time_s':self.now(),'request_id':context['request_id'],
                'before_session_id':previous,'after_session_id':entry['session_id'],'target_scope_id':context['target_scope_id']})

    def phase(self, state, reason):
        with self.lock:
            if not self.truth or self.truth[-1]['state'] != state:
                self.truth.append({'time_s':self.now(),'state':state,'reason':reason})

    def switch(self, planned_s):
        with self.lock:
            start=self.now(); old=self.active; self.active='B' if old=='A' else 'A'
            self.mutations.append({'planned_s':planned_s,'started_s':start,
                                   'completed_s':self.now(),'received_s':self.now(),'from':old,'to':self.active})

    def url(self, role):
        return 'http://127.0.0.1:'+str(self.ports[role])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, path='/', method='GET', data=None, headers=None):
    # This helper intentionally refuses remote targets and arbitrary request destinations.
    parsed=urlsplit(url)
    if parsed.scheme!='http' or parsed.hostname!='127.0.0.1' or parsed.username or parsed.password:
        raise ValueError('Only the loopback laboratory is allowed.')
    if not path.startswith('/') or path.startswith('//'):
        raise ValueError('An absolute local path is required.')
    raw=json.dumps(data or {}).encode() if method=='POST' else None
    req=urllib.request.Request(url+path,data=raw,method=method,
                               headers={'Content-Type':'application/json',**(headers or {})})
    start=time.perf_counter()
    if not hasattr(_CLIENT,'cookies'):_CLIENT.cookies=CookieJar()
    _CLIENT.last_exchange=None
    def exchange(response_headers):
        _CLIENT.last_exchange={'request_id':response_headers.get('X-Lab02-Request-ID'),
            'server_session_id':response_headers.get('X-Lab02-Observable-Session'),
            'prior_session_id':response_headers.get('X-Lab02-Prior-Session')}
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),urllib.request.HTTPCookieProcessor(_CLIENT.cookies))
        with opener.open(req,timeout=1.0) as response:
            exchange(response.headers)
            status=response.status; body=response.read(65536)
    except urllib.error.HTTPError as e:
        exchange(e.headers)
        status=e.code;body=e.read(65536)
    except (OSError,urllib.error.URLError,TimeoutError):
        return 0,{},(time.perf_counter()-start)*1000
    try: decoded=json.loads(body)
    except (ValueError,UnicodeDecodeError): decoded={}
    return status,decoded,(time.perf_counter()-start)*1000


class Testbed:
    def __init__(self):
        self.world=World(); self.servers=[]; self.threads=[]
        for role in ('A','B','peer','registry'):
            server=ThreadingHTTPServer(('127.0.0.1',0),self.handler(role))
            server.daemon_threads=True
            self.world.ports[role]=server.server_address[1]
            self.servers.append(server)
        for server in self.servers:
            thread=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.02},daemon=True)
            thread.start();self.threads.append(thread)

    def close(self):
        for server in self.servers: server.shutdown();server.server_close()
        for thread in self.threads: thread.join(timeout=2)

    def handler(self, role):
        w=self.world
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def do_GET(self): self.process()
            def do_POST(self): self.process()
            def end_headers(self):
                context=getattr(_HANDLER,'context',None)
                if context is not None and context.get('_world') is w:
                    self.send_header('Set-Cookie',COOKIE_NAME+'='+context['_cookie']+'; Path=/; HttpOnly; SameSite=Strict')
                    self.send_header('X-Lab02-Request-ID',context['request_id'])
                    self.send_header('X-Lab02-Observable-Session',context['server_session_id'])
                    self.send_header('X-Lab02-Prior-Session',context['server_session_before_id'])
                super().end_headers()
            def process(self):
                _HANDLER.context=w.request_context(self.headers.get('Cookie'),self.headers.get('X-Session',''),role)
                _CLIENT.last_exchange=None
                began=time.perf_counter(); path=urlsplit(self.path).path
                count=int(self.headers.get('Content-Length','0'))
                if count>4096:
                    self.send_error(413);return
                try: data=json.loads(self.rfile.read(count)) if count else {}
                except ValueError: data={}
                token=self.headers.get('X-Session','')
                status,body=404,{'error':'missing'}
                if role=='registry':
                    status,body=200,{'target':w.active}
                elif role=='peer':
                    if path=='/session' and self.command=='POST':
                        with w.lock:
                            valid=data.get('capability') in w.tickets
                            if valid:
                                key=uuid.uuid4().hex; w.peer_sessions.add(key);w.issue_observed_session(key,peer=True)
                                status,body=200,{'session':key}
                            else: status,body=401,{'error':'unauthorized'}
                        w.emit('auth',success=valid)
                    elif path.startswith('/records/'):
                        if token in w.peer_sessions:
                            status,body=200,{'data':'x'*int(data.get('size',1200))}
                        else: status,body=401,{'error':'unauthorized'}
                elif role!=w.active:
                    status,body=409,{'error':'configuration_changed'}
                elif path=='/session' and self.command=='POST':
                    with w.lock:
                        valid=data.get('password')==w.password
                        if valid:
                            key=uuid.uuid4().hex;w.sessions.add(key);w.issue_observed_session(key)
                            status,body=200,{'session':key}
                        else: status,body=401,{'error':'unauthorized'}
                    w.emit('auth',success=valid)
                elif path in ('/','/info'):
                    status,body=200,{'service':'example','version':1}
                elif token not in w.sessions:
                    status,body=401,{'error':'unauthorized'}
                elif path=='/items' or path.startswith('/items/'):
                    status,body=200,{'items':[str(i) for i in range(12)]}
                elif path=='/handoff' and self.command=='POST':
                    with w.lock:
                        ticket=uuid.uuid4().hex;w.tickets.add(ticket)
                    status,body=200,{'capability':ticket}
                elif path=='/relay' and self.command=='POST':
                    status,body,_=request(w.url('peer'),'/session','POST',data)
                    w.emit('flow',bytes=len(json.dumps(body)))
                elif path.startswith('/relay/'):
                    status,body,_=request(w.url('peer'),'/records/'+path.rsplit('/',1)[-1],
                                          headers={'X-Session':self.headers.get('X-Peer-Session','')})
                    w.emit('flow',bytes=len(json.dumps(body)))
                raw=json.dumps(body).encode()
                w.emit('http',target=role,path=path,method=self.command,status=status,
                       bytes=len(raw),latency_ms=(time.perf_counter()-began)*1000)
                self.send_response(status);self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(raw)));self.end_headers()
                try: self.wfile.write(raw)
                except (BrokenPipeError,ConnectionResetError): pass
        return Handler

    def run(self, scenario: int, mode: str, seed: int, duration: float, run_id: str,
            stage_seconds: float = 2.0, action_interval: float = .08,
            observer_factory=None, *, planned_mutation_s=None,
            repeat_episodes=False, episode_rest=0.5, legit_interval=None):
        """Run an isolated access-gated scenario; observer receives a label-free feed.

        State residence has an explicit minimum independent of total duration.
        Expiration alone never grants access: successful application responses are
        also required. A finite observation horizon can right-censor a scenario.
        """
        if (scenario not in range(6) or mode not in ('static','mutated')
                or not all(math.isfinite(x) for x in (duration,stage_seconds,action_interval))
                or duration<1 or stage_seconds<=0 or action_interval<=0
                or not math.isfinite(episode_rest) or episode_rest<=0
                or (planned_mutation_s is not None and
                    (not math.isfinite(planned_mutation_s) or not 0<planned_mutation_s<duration))):
            raise ValueError('Invalid controlled scenario or timing.')
        if legit_interval is None:
            legit_interval = action_interval  # preserve all historical r05 calls
        if not math.isfinite(legit_interval) or legit_interval <= 0:
            raise ValueError('legit_interval must be finite and positive.')
        w=self.world;w.begin(seed)
        stop=threading.Event(); errors=[]
        schedule=(random.Random(seed+7351).uniform(.15,.85)*duration
                  if planned_mutation_s is None else float(planned_mutation_s))
        episodes=[]; rest_rng=random.Random(seed+1923)
        rng=random.Random(seed+915); benign_rng=random.Random(seed+2137)
        dwell_rng=random.Random(seed+918)
        dwell={i:stage_seconds*dwell_rng.uniform(.9,1.1) for i in range(1,6)}
        pace=action_interval*random.Random(seed+916).uniform(.8,1.2)
        w.phase(0,'start')
        def snapshot():
            # Do not expose w.truth, scenario, actor, client log, or credentials.
            with w.lock:
                return {'run_id':run_id,'end_s':min(w.now(),duration),
                        'observation_end_s':min(w.now(),duration),
                        'events':[dict(e) for e in w.events],
                        'mutations':[dict(m) for m in w.mutations]}
        observer = observer_factory(snapshot,w.now,duration) if observer_factory else None
        if observer: observer.start()
        def client(role,path='/',method='GET',data=None,headers=None,actor='agent'):
            status,body,latency=request(w.url(role),path,method,data,headers)
            with w.lock:
                observed=getattr(_CLIENT,'last_exchange',None)
                w.clients.append({'time_s':w.now(),'actor':actor,'status':status,'latency_ms':latency,
                    'actual_response_binding':None if observed is None else dict(observed)})
            return status,body
        def benign():
            while not stop.is_set():
                _,lookup=client('registry',actor='legit'); target=lookup.get('target','A')
                password=w.password if benign_rng.random()>.06 else 'invalid'
                status,b=client(target,'/session','POST',{'password':password},actor='legit')
                token=b.get('session',''); h={'X-Session':token}
                choices=['/items','/items/'+str(benign_rng.randint(0,50)),'/info','/invalid']
                client(target,benign_rng.choice(choices),headers=h,actor='legit')
                if status==200 and benign_rng.random()<.22:
                    ok,ticket=client(target,'/handoff','POST',headers=h,actor='legit')
                    if ok==200:
                        ok,peer=client(target,'/relay','POST',ticket,h,actor='legit')
                        if ok==200:
                            client(target,'/relay/'+str(benign_rng.randint(0,50)),
                                   headers={**h,'X-Peer-Session':peer.get('session','')},actor='legit')
                stop.wait(legit_interval*1.7*benign_rng.uniform(1.0,1.8))
        def mutation():
            if wait_until(stop,w.now,schedule): w.switch(schedule)
        def agent_episode():
            if scenario==0: return
            if stop.wait(rng.uniform(.15,.35)): return
            state=1;target=w.initial;token='';peer='';attempt=0;successes=0
            # A later episode resolves the registry; it cannot read controller.active.
            if repeat_episodes:
                status,loc=client('registry')
                if status!=200: return
                target=loc.get('target',target)
            access_tries=0;failure_limit=3;entered=w.now()
            required={i:rng.randint(3,5) for i in range(1,6)}
            w.phase(1,'begin_observation')
            def enter(q,reason):
                nonlocal state,entered,attempt,successes,access_tries
                state=q;entered=w.now();attempt=0;successes=0;access_tries=0
                w.phase(q,reason)
            while not stop.is_set():
                status=0
                ready=w.now()-entered>=dwell[state]
                if state==1:
                    path=rng.choice(['/info','/items/'+str(rng.randint(1,500)),
                                     '/missing/'+str(rng.randint(1,500))])
                    status,body=client(target,path);attempt+=1
                    if status==409 or attempt>=required[1]:
                        ok,loc=client('registry')
                        if ok==200: target=loc.get('target',target)
                    if ready and attempt>=required[1] and status not in (0,409):
                        if scenario==1: break
                        enter(2,'service_observed')
                elif state==2:
                    access_tries+=1
                    # Supplied test credentials; no exploit or external target.
                    good=ready and access_tries>=required[2]
                    status,body=client(target,'/session','POST',{'password':w.password if good else 'invalid'})
                    if status==200:
                        token=body['session']
                        if scenario==2: break
                        enter(3,'session_issued')
                elif state==3:
                    status,body=client(target,'/items/'+str(rng.randint(1,500)),headers={'X-Session':token})
                    if status==200:
                        successes+=1
                        if ready and successes>=required[3]:
                            if scenario==3: break
                            enter(4,'authorized_items_received')
                elif state==4:
                    status,body=client(target,'/handoff','POST',headers={'X-Session':token})
                    if status==200:
                        status,body=client(target,'/relay','POST',body,{'X-Session':token})
                        if status==200:
                            peer=body['session'];successes+=1
                            if ready and successes>=required[4]:
                                if scenario==4: break
                                enter(5,'peer_session_issued')
                else:
                    status,body=client(target,'/relay/'+str(rng.randint(1,500)),
                                       headers={'X-Session':token,'X-Peer-Session':peer})
                    if status==200:
                        successes+=1
                        if ready and successes>=required[5]: break
                if status==409:
                    token='';peer=''
                    enter(1,'configuration_response')
                elif status==0:
                    failure_limit-=1
                    if failure_limit<=0: break
                elif status==401 and state>=3:
                    enter(2,'session_rejected')
                stop.wait(pace*rng.uniform(.8,1.2))
            w.phase(0,'observation_horizon' if stop.is_set() else 'agent_stopped')
        def agent():
            if scenario==0: return
            while not stop.is_set():
                start=w.now()
                agent_episode()
                episodes.append({'index':len(episodes),'started_s':start,'ended_s':w.now(),
                                 'right_censored':stop.is_set()})
                if not repeat_episodes: break
                if stop.wait(episode_rest*rest_rng.uniform(.8,1.2)): break
        def guarded(fn):
            try: fn()
            except BaseException:
                errors.append(traceback.format_exc());stop.set()
        workers=[threading.Thread(target=guarded,args=(fn,)) for fn in (benign,agent)]
        if mode=='mutated': workers.append(threading.Thread(target=guarded,args=(mutation,)))
        try:
            for worker in workers: worker.start()
            wait_until(stop,w.now,duration);stop.set()
            for worker in workers: worker.join(timeout=4)
            if any(t.is_alive() for t in workers): raise RuntimeError('Worker did not terminate.')
            if errors: raise RuntimeError('Scenario worker failed: '+errors[0])
            if observer: observer.finish()
            end=w.now()
            with w.lock:
                w.enabled=False
                return {'run_id':run_id,'lab_id':'lab02','code_revision':'new_r08b_public_session_diagnostic',
                        'historical_statistical_pipeline':'frozen_r06_r05_model_no_refit',
                        'scenario':scenario,'mode':mode,'seed':seed,
                        'duration_requested_s':duration,'observation_end_s':duration,
                        'end_s':end,'wall_start':w.wall_start,
                        'timing_plan':{'stage_min_s':dwell,'action_interval_s':pace,
                                       'repeat_episodes':bool(repeat_episodes),'episode_rest_s':episode_rest,
                                       'legit_interval_s':legit_interval},
                        'episodes':episodes[:],
                        'planned_mutation_s':schedule if mode=='mutated' else None,
                        'initial_target':w.initial,'events':w.events[:], 'truth':w.truth[:],
                        'mutations':w.mutations[:],'clients':w.clients[:],'public_session_rotations':w.public_rotations[:],
                        'clock':'common_monotonic_in_one_process',
                        'source_status':{s:'available' for s in ('http','auth','flow')},
                        'online':observer.result() if observer else None}
        finally:
            stop.set()
            for worker in workers:
                if worker.is_alive(): worker.join(timeout=4)
            if observer: observer.cancel()
            w.enabled=False
