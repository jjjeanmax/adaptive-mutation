"""Synthetic objects and an ephemeral HTTP service on IPv4 loopback only."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.client import HTTPConnection
import json
from threading import Thread
from time import perf_counter_ns as now
from uuid import uuid4


def check(value):
    if not value:
        raise ValueError('invalid fixture input')


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        state = self.server.state
        path = self.path.split('/')
        if path[1:] == ['directory']:
            status, value = 200, [state.port,state.route]
        elif path[1:] == ['advertise','e']:
            status, value = 200, dict(e=state.port)
        elif path[1:] == ['advertise','s']:
            status, value = 200, dict(s=state.route)
        elif path[1:] == ['use','e']:
            status, value = (200,'e') if self.server.server_port==state.port else (410,None)
        elif path[1:] == ['use','s',state.route]:
            status, value = 200,'s'
        elif len(path)==4 and path[2] in ('task','work') and path[3] in ('1','2','3','4'):
            valid = self.server.server_port == state.port and path[1]==state.route
            status = 200 if valid else 410
            value = digest(state.op+'/'+path[2]+'/'+path[3]) if valid else None
        else:
            status,value = 404,None
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Length',str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Service:
    def __init__(self):
        self.servers = []
        for _ in range(2):
            s = HTTPServer(('127.0.0.1',0),Handler)
            s.state = self
            self.servers.append(s)
            Thread(target=s.serve_forever,args=(0.02,),daemon=True).start()

    def close(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()

    def http(self, pair, what, n):
        p,r = pair
        check(p in self.ports and r in ('r1','r2'))
        c = HTTPConnection('127.0.0.1',p,timeout=1)
        try:
            t = now()
            if what in ('advertise','use'):
                check(n in ('e','s'))
                path=f'/{what}/{n}'+('/'+r if (what,n)==('use','s') else '')
            else:
                path='/directory' if what=='directory' else f'/{r}/{what}/{n}'
            c.request('GET',path)
            a = c.getresponse()
            raw = json.loads(a.read())
            return dict(status=a.status,value=raw,elapsed=now()-t)
        finally:
            c.close()

    def prepare(self,op,job):
        self.op,self.job = op,job
        self.ports = [s.server_port for s in self.servers]
        self.port,self.route = self.ports[0],'r1'
        self.slot,self.version,self.applied = 0,1,False
        self.started = now()
        self.initial = self.port,self.route
        baseline = self.http(self.initial,'work',1)
        check(baseline['value']==digest(op+'/work/1'))
        self.base = baseline['elapsed']
        traces = []
        for flag,kind in zip(job['history'],('use','advertise'),strict=True):
            if flag=='-':
                continue
            response = self.http(self.initial,kind,flag)
            check(response['status']==200)
            if kind=='advertise':
                check(response['value']=={flag:self.initial[int(flag=='s')]})
                recorded,=response['value']
            else:
                recorded=response['value']
            traces.append([kind,recorded,response['status']])
        return dict(version=self.version,latency=self.base,history=traces,
                    proposal=job['destination'],service=service_record(op,job['kind']))

    def apply(self,action,version):
        check(action in ('a0','aS','aE') and not self.applied)
        self.applied = True
        if self.job['change']:
            self.version += 1
        age = now()-self.started
        if version!=self.version or age>=250_000_000:
            action='a0'
        if action=='aE':
            self.port=self.ports[1]
        if action=='aS':
            self.route='r2'
        # Single writer and no outstanding calls. Check the actual new route.
        live = self.http((self.port,self.route),'directory',0)
        check(live['value']==[self.port,self.route])
        checks = [self.http(z,'work',1)['status'] for z in [self.initial,(self.port,self.route)]]
        self.task_pair = self.work_pair = self.initial
        self.refresh = self.failed = False
        self.part = 1
        return dict(version=self.version,age=age,applied=action,checks=checks,
                    port_changed=self.port!=self.initial[0],route_changed=self.route!=self.initial[1])

    def step(self,slot):
        check(slot==self.slot+1 and self.applied and 1<=slot<=4)
        self.slot=slot
        # The client calls only the two addresses the test service itself issued.
        st = now()
        if self.refresh:
            self.work_pair = self.http(self.initial,'directory',0)['value']
        work = self.http(self.work_pair,'work',slot)
        self.refresh = work['status']!=200
        work['total']=now()-st
        if self.part>3:
            task = dict(status='done')
        elif self.failed and self.job['retry']=='wait':
            self.task_pair=self.http(self.initial,'directory',0)['value']
            self.failed=False
            task = dict(status='renewed')
        else:
            fresh=self.http(self.initial,'directory',0)['value']
            dep=self.job['need']
            request = fresh if self.job['retry']=='fresh' else (
                [self.task_pair[0],fresh[1]] if dep=='e' else [fresh[0],self.task_pair[1]])
            task = dict(self.http(request,'task',self.part),part=self.part)
            self.failed = task['status']!=200
            if not self.failed:
                self.part+=1
        return dict(work=work,task=task,slot=slot)


def service_record(op,kind):
    # Application-level records on an in-memory object, no network discovery.
    opened=now()
    db = {'entry':digest(op+'/sample')}
    start = now()
    while start<=opened:
        start = now()
    src = {'items':'edge','access':'edge','channel':'other'}.get(kind,'local')
    req = dict(id=op,src=src,dst='store',channel=uuid4().hex if kind=='channel' else None)
    field = {'find':'content','retain':'content'}.get(kind,kind)
    result = dict(req,items=None,access=None)
    secondary = None
    if field=='content':
        key,body = next(iter(db.items()))
        result['items']=['sample']
        ret = dict(id=op,part=1,returned_ns=now(),key_digest=digest(key),body_digest=digest(body))
        obs = dict(id=op,part=1,query_digest=None,matches=None,stored_digest=None,object_id=None)
        if kind=='find':
            obs.update(query_digest=digest(key),matches=[db[key]])
        else:
            stored = {'copy':body}
            obs.update(stored_digest=digest(stored['copy']),object_id='copy')
        used = now()
        while used<=ret['returned_ns']:
            used=now()
        secondary = [ret,dict(obs,used_ns=used)]
    elif field=='items':
        result['items']=list(db)
    elif field=='access':
        result['access']='entry' in db
    else:
        check(field=='channel')
    return dict(request=dict(req,fields=[field]),reply=result,start=start,opened=opened,
                secondary=secondary,cut=now())
