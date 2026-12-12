"""W-Q2 current and causal peak queue depths; standard-library guest implementation."""
from collections import deque
from hashlib import sha256
from pathlib import Path
import importlib.util
import math


HERE=Path(__file__).resolve().parent
BASE_SHA='352003f9d95ec8892dfd84f369a93ed4c42a1928dcf5cd724d5e7dc605d58214'
base_path=HERE/'queue_base_runtime.py'
if not base_path.is_file():
    base_path=HERE.parent/'workflow_queue_v1'/'runtime.py'
if sha256(base_path.read_bytes()).hexdigest()!=BASE_SHA:
    raise ValueError('W-Q2 requires the pinned standard-library W-Q1 binding and sensor runtime')
_spec=importlib.util.spec_from_file_location('queue_base_runtime',base_path)
base=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
PROFILE='W-Q2'
CODES=base.CODES
FIELDS=(*base.FIELDS,'a_peak','b_peak')
SCHEDULE=base.SCHEDULE
MAX_AGE_NS=base.MAX_AGE_NS
require=base.require


class CausalHistory:
    """Track only received samples. A late clear may never rewrite a past decision."""
    def __init__(self):
        self.sample=None
        self.pending=deque()
        self.peak=[0,0]

    def receive(self,sample):
        self.pending.append({k:sample[k] for k in ('ok','slot','received_ns',*base.FIELDS)})

    def at(self,tick):
        while self.pending and self.pending[0]['received_ns']<tick:
            s=self.pending.popleft()
            old=self.sample
            if old is None or s['slot']!=old['slot']+1 or s['received_ns']-old['received_ns']>MAX_AGE_NS:
                self.peak=[0,0]
            for j,k in enumerate(('a','b')):
                self.peak[j]=max(self.peak[j],s[k+'_depth']) if s['ok'] and s[k]>0 else 0
            self.sample=s
        s=self.sample
        age=None if s is None else tick-s['received_ns']
        if s is None or not s['ok'] or age>MAX_AGE_NS:
            self.peak=[0,0]
            return None
        return {**{k:s[k] for k in base.FIELDS},'a_peak':self.peak[0],'b_peak':self.peak[1]}


def positive_probability(measurement,model,code):
    head=model['heads'][code]
    vector=[v for k in FIELDS for v in (measurement[k],1.)]
    logit=(math.fsum((v-m)/s*w for v,m,s,w in zip(vector,model['mean'],model['scale'],head['coefficients']))
           +head['intercept'])/head['temperature']
    if logit>=0:
        return 1/(1+math.exp(-logit))
    exp=math.exp(logit)
    return exp/(1+exp)


def load_model(model_path,model_sha,policy_path,policy_sha):
    m,p=base.pinned(model_path,model_sha),base.pinned(policy_path,policy_sha)
    require(m['profile']==p['profile']==PROFILE and p['model_sha256']==model_sha and
            p['runtime_sha256']==sha256(Path(__file__).read_bytes()).hexdigest() and
            m['max_age_ns']==MAX_AGE_NS and tuple(m['feature_names'])==FIELDS and
            m['registration_sha256']==p['registration_sha256'],'W-Q2 artifact binding')
    return Estimator(m,p)


class Estimator(base.Estimator):
    def enroll(self,binding,offsets):
        authorized=super().enroll(binding,offsets)
        return Session(authorized,self.model,self.policy)


class Session:
    def __init__(self,authorized,model,policy):
        self.authorized=authorized
        self.model,self.policy=model,policy
        self.history=CausalHistory()
        self.last_slot=None

    def receive(self,binding,sample):
        require(type(sample['slot']) is int and sample['slot']>=0 and
                (self.last_slot is None or sample['slot']>self.last_slot),'invalid poll slot sequence')
        self.authorized.receive(binding,sample)
        self.history.receive(sample)
        self.last_slot=sample['slot']

    def decide(self,tick_ns):
        auth=self.authorized
        require(type(tick_ns) is int and auth.cursor<len(SCHEDULE) and
                tick_ns==auth.binding[-1]+SCHEDULE[auth.cursor],'expected registered tick')
        # Standard-library W-Q1 authorization already validated all raw receipts.
        # Maintain cursor and drain its validation buffer without evaluating its
        # four-feature head on the distinct six-feature model.
        while auth.pending and auth.pending[0]['received_ns']<tick_ns:
            auth.current=auth.pending.popleft()
        auth.cursor+=1
        features=self.history.at(tick_ns)
        sample=auth.current
        age=None if sample is None else tick_ns-sample['received_ns']
        reason=('no_received_sample' if sample is None else 'queue_sample_failed'
                if not sample['ok'] else 'stale_sample' if age>MAX_AGE_NS else None)
        require((features is None)==(reason is not None),'history/observation availability mismatch')
        prob={c:(None if reason else positive_probability(features,self.model,c)) for c in CODES}
        score=self.model['train_prevalence'] if reason else prob
        return {'tick_id':f'g{auth.binding[1]:03d}/{auth.binding[2]}/{tick_ns}',
                'point':{c:int(score[c]>=self.policy['thresholds'][c]) for c in CODES},
                'measured_probability':prob,'reason':reason,'age_ns':age,
                'decision_basis':'train_prevalence' if reason else 'fresh_queue',
                'assumed_prevalence':dict(score) if reason else None,
                'history_peak':None if reason else {c:features[k] for c,k in zip(CODES,('a_peak','b_peak'))}}
