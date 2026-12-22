"""Only an issued simulated work order and a matched service result enter the estimator."""
import sys
from pathlib import Path
import random

import choice
import admission

LAB = Path(__file__).resolve().parents[3] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from workflow_phase_review import task_service as svc
from workflow_phase_review.task_secondary import mechanism, RETURN_FIELDS, SECONDARY_RESULTS
from workflow_phase_review.evaluate import PHASES, natural, require
sys.path.pop(0)

ZONES = {'edge':('outside',True),'store':('internal',False),
         'local':('internal',False),'other':('offsite',False)}
MS = 1_000_000


def classify(op,service):
    r = service
    def parse(kind,item):
        f = svc.Frame.parse(dict(items=[item],asof_ns=r['cut'],kind=kind,
                                 complete=True,operation_id=op,operation_version=1))
        return dict(f.rows)
    require(all(natural(r[k]) for k in ('start','cut','opened')) and
            r['opened']<r['start']<=r['cut'], 'invalid clock')
    calls,returns = parse(svc.REQUEST,r['request']),parse(svc.RESULT,r['reply'])
    require(set(calls)==set(returns)=={op},'wrong transaction')
    src,dst,ch,fields = calls[op]
    if fields==('content',):
        require((src,dst,ch)==('local','store',None)
                and returns[op]==('local','store',None,('sample',),None),'invalid secondary use')
        a,b = r['secondary']
        return mechanism(parse(RETURN_FIELDS,a),parse(SECONDARY_RESULTS,b),op,r['start'],1,
                         r['opened'],r['opened'])
    require(not r['secondary'],'unexpected use')
    return svc.match(calls,returns,ZONES)


def estimate(identity,order,initial,tick):
    unknown = dict(phases=list(PHASES),mechanism=[],reason='unusable',facts='none',valid=False)
    try:
        require(natural(tick) and all(natural(e[t]) for e in (order,initial) for t in ('sent','arrived'))
                and order['peer']=='source' and initial['peer']=='service' and order['ticket']!=initial['ticket']
                and order['sent']<=order['arrived']<=initial['sent']<=initial['arrived']<tick
                and tick-order['sent']<250*MS, 'bad time')
        for item,kind in ((order,'next'),(initial,'prepare')):
            r=item['reply']
            require(r['kind']==kind and r['identity']==identity and
                    item['ticket']==r['ticket'], 'wrong binding')
        op=identity['operation']
        require(len(set(identity.values()))==3 and set(identity)=={'session','operation','task'}
                and all(isinstance(s,str) and s.strip() for s in identity.values()),
                'wrong identity')
        data = initial['reply']['answer']
        require(data['version']==1 and type(data['version']) is int,'wrong generation')
        codes = classify(op,data['service'])
        require(len(codes)==1,'incomplete mechanism')
        history = {}
        for role,dep,status in data['history']:
            require(status==200 and role in ('use','advertise') and role not in history
                    and dep in ('e','s'), 'history mismatch')
            history[role]=dep
        features = (history.get('use'),history.get('advertise'))
        fact, = [name for name,parts in choice.FACTS.items() if parts==features]
        expected = order['reply']['answer']['mandate']
        proposal = data['proposal']
        require(proposal in ('left','right') and expected in (None,'left','right'),'bad order')
        if expected is None:
            phases,reason=['q0',*codes],'absent'
        elif proposal==expected:
            phases,reason=['q0'],'consistent'
        else:
            phases,reason=codes,'outside'
        return dict(phases=phases,mechanism=codes,reason=reason,facts=fact,valid=True)
    except (ValueError,TypeError,KeyError,IndexError):
        return unknown


def select(policy,result,seed,oracle=None):
    require((oracle is None)==(policy!='oracle'),'unexpected reference')
    if not result['valid'] or policy=='P0':
        return 'a0'
    if policy=='periodic':
        return 'aE'
    if policy=='random':
        return random.Random(seed).choice(['aE','aS'])
    if policy=='oracle':
        return choice.pick('PI_phase',[oracle],result['facts'],seed)
    return choice.pick(policy,result['phases'] if policy in ('PI_phase','Pstate') else None,
                       result['facts'],seed)


def authorize(action,initial,fresh,issued,at,valid):
    a=initial['reply']['answer']
    b=fresh['reply']['answer']
    def state(row,when):
        return dict(active=row.get('active',True),latency_ns=row['latency'],valid=valid,
                    version=row['version'],spent=0,remaining=1,age_ns=when-initial['sent'])
    return admission.decide(action,state(a,issued),state(b,at))
