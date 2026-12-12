"""W-Q1 causal, standard-library inference for ordinary instrumented work queues."""
from collections import deque
from hashlib import sha256
import json
import math
from pathlib import Path
import re


PROFILE = 'W-Q1'
CODES = ('A','B')
FIELDS = ('a','b','a_depth','b_depth')
SCHEDULE = tuple(range(15_000_000,315_000_001,15_000_000))
MAX_AGE_NS = 18_000_000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pinned(path, expected):
    raw = Path(path).read_bytes()
    require(sha256(raw).hexdigest()==expected,'file digest mismatch '+Path(path).name)
    return json.loads(raw)


def positive_probability(measurement, model, code):
    vector = [v for k in FIELDS for v in (measurement[k],1.)]
    head = model['heads'][code]
    z = [((v-m)/s)*w for v,m,s,w in zip(vector,model['mean'],model['scale'],head['coefficients'])]
    logit = (math.fsum(z)+head['intercept'])/head['temperature']
    if logit >= 0:
        return 1/(1+math.exp(-logit))
    exp = math.exp(logit)
    return exp/(1+exp)


class Estimator:
    def __init__(self, model, policy):
        self.model, self.policy = model, policy
        self.sessions, self.workers = set(),set()

    def enroll(self,binding,offsets):
        # Caller verifies the registration and pairs this immutable tuple with
        # the sampler's actual worker generation before admitting receipts.
        binding=tuple(binding)
        require(len(binding)==8,'expected (run, group, sid, boot, clock, pid, pid_start, origin_ns)')
        run,group,sid,boot,clock,pid,start,origin=binding
        require(type(run) is str and run and type(group) is int and group>=0 and
                type(sid) is str and re.fullmatch('[a-f0-9]{32}',sid) and type(boot) is str and boot and
                clock=='CLOCK_MONOTONIC' and type(pid) is int and pid>0 and
                type(start) is int and start>=0 and type(origin) is int and origin>=0 and
                tuple(offsets)==SCHEDULE,'invalid worker identity or original decision schedule')
        session,worker=(run,sid),(boot,pid,start)
        require(session not in self.sessions and worker not in self.workers,'enrollment was already used')
        self.sessions.add(session)
        self.workers.add(worker)
        return Session(self.model,self.policy,binding)


def load_model(model_path, model_sha, policy_path, policy_sha):
    """Load exact frozen model and binary policy. No NumPy/sklearn on the guest."""
    m,p=pinned(model_path,model_sha),pinned(policy_path,policy_sha)
    require(m['profile']==p['profile']==PROFILE and p['model_sha256']==model_sha and
            p['runtime_sha256']==sha256(Path(__file__).read_bytes()).hexdigest() and
            tuple(m['feature_names'])==FIELDS and m['max_age_ns']==MAX_AGE_NS and
            m['registration_sha256']==p['registration_sha256'],'model or runtime binding mismatch')
    return Estimator(m,p)


class Session:
    def __init__(self,model,policy,binding):
        self.model,self.policy,self.binding=model,policy,binding
        self.cursor,self.current,self.last=0,None,None
        self.pending=deque()

    def receive(self,binding,sample):
        require(tuple(binding)==self.binding,'receipt belongs to another enrolled worker')
        t,lo=sample['received_ns'],sample['lower_ns']
        minimum=self.binding[-1] if self.last is None else self.last
        require(type(t) is int and type(lo) is int and minimum<=lo<=t and
                (self.last is None or t>self.last),'invalid sample chronology')
        require(not self.cursor or t>=self.binding[-1]+SCHEDULE[self.cursor-1],
                'sample backdated before an issued decision')
        require(type(sample['ok']) is bool,'missing sampling health')
        if sample['ok']:
            require(all(type(sample[k]) is int and sample[k]>=0 for k in FIELDS)
                    and sample['a_depth']<=sample['a'] and sample['b_depth']<=sample['b'],
                    'invalid actual outstanding queue counts')
        else:
            require(all(sample[k] is None for k in FIELDS),'failed sample supplied values')
        self.pending.append({k:sample[k] for k in (*FIELDS,'ok','received_ns')})
        self.last=t

    def decide(self,tick_ns):
        require(type(tick_ns) is int and self.cursor<len(SCHEDULE) and
                tick_ns==self.binding[-1]+SCHEDULE[self.cursor],'expected next original decision tick')
        while self.pending and self.pending[0]['received_ns']<tick_ns:
            self.current=self.pending.popleft()
        self.cursor+=1
        age=None if self.current is None else tick_ns-self.current['received_ns']
        if self.current is None:
            reason='no_received_sample'
        elif not self.current['ok']:
            reason='queue_sample_failed'
        else:
            reason='stale_sample' if age>MAX_AGE_NS else None
        prob={c:positive_probability(self.current,self.model,c) if reason is None else None for c in CODES}
        score=self.model['train_prevalence'] if reason else prob
        return {'tick_id':f'g{self.binding[1]:03d}/{self.binding[2]}/{tick_ns}',
                'point':{c:int(score[c]>=self.policy['thresholds'][c]) for c in CODES},
                'measured_probability':prob,'reason':reason,'age_ns':age,
                'decision_basis':'train_prevalence' if reason else 'fresh_queue',
                'assumed_prevalence':dict(score) if reason else None}
