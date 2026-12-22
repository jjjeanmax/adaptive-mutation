"""Paired online views of the same observations. No private scheduler arguments."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))

from observe import AGE, LAB, PHASES, wire, digest, KINDS, SOURCES, register_unclassified
from workflow_phase_review.task_delivery_order import applicable
from workflow_phase_review.task_cohort import Cohort, events
from workflow_phase_review.task_enrollment import links

FAULTS = ('correct','missing','swapped','stale','wrong','common')
RULES = ('bound','plain','no_context','no_case')


def key(frame, task):
    return ('node',frame['sid'],frame['epoch'],'resource','monotonic',task)


def scope(frame,r):
    return [frame['sid'],frame['epoch'],r['task'],r['tx'],frame['v'],r['root'],r['actor']]


def sources(f,r,rule,at):
    tx,start = r['tx'],r['start']
    identity = dict(binding=list(key(f,r['task'])[:5]),task_id=r['task'])
    op = dict(operation_id=tx,operation_version=f['v'])
    regular,bound,end = applicable(r['order'],scope(f,r),r['target'],r['sent'],at)
    orders = regular if rule=='plain' else [] if rule=='no_context' else bound
    anchors = r['cases'] if rule not in ('no_context','no_case') else []
    call = dict(id=tx,src=r['src'],dst='store',channel=r['channel'])
    items = dict(client=[dict(call,fields=[r['field']])],
                 service=[dict(call,items=r['items'],access=r['access'])],
                 map=[dict(endpoint=n,zone=z,external=external) for n,z,external in
                      [('inside','data',False),('store','data',False),('peer','other',False),
                       ('outside','edge',True)]],
                 history=[dict(endpoint='store',scope='resource',access_ns=f['begin'],target_ns=f['begin'])],
                 returned=[],sink=[],audit=[],orders=orders,anchors=anchors,
                 dispatch=[dict(root=r['root'],job=r['job'],sent_ns=r['sent'],exclusive=True)],
                 process=[dict(root=r['root'],process=r['actor'],started_ns=r['started'],isolated=True)],
                 queue=[])
    if r['field']=='content':
        k,b = r['page']
        part = dict(id=tx,part=1)
        items['queue']=[dict(operation_id=tx,resource_kind='file',
                             admitted_units=r['admitted'],remaining_units=r['left'])]
        items['returned']=[dict(part,returned_ns=r['returned'],key_digest=digest(k),body_digest=digest(b))]
        items['sink']=[dict(part,used_ns=r['used'],query_digest=digest(r['arg']) if r['hits'] else None,
                            matches=r['hits'],stored_digest=digest(r['arg']) if r['saved'] else None,
                            object_id=r['saved'])]
        arg,found,stored = r['readback']
        items['audit']=[dict(part,observed_ns=r['audited'],input_digest=digest(arg),
                             found_ids=found,write_id=stored)]
    yield register_unclassified(identity,tx,f['v'],start)
    for src in ['runtime',*items]:
        body = dict(identity,kind='task_'+KINDS[src],source_id=src,asof_ns=f['cut'])
        if src!='runtime':
            body.update(items=items[src], complete=True)
        if src!='queue':
            body.update(op)
        yield dict(evidence_id=tx+'-'+src,source_id=src,body=body)


class Trial:
    def __init__(self,f):
        self.keys = [key(f,t) for t in f['tasks']]
        self.guards = {rule:Cohort(self.keys,SOURCES) for rule in RULES}

    def run(self,f,tick):
        if not (f['cut']<tick and [key(f,t) for t in f['tasks']]==self.keys):
            raise ValueError('bad cut')
        out = {t:{} for t in f['tasks']}
        for rule,guard in self.guards.items():
            batch = [(f['cut'],wire(e)) for r in f['rows'] for e in sources(f,r,rule,tick)]
            rows = guard.cut(tick,self.keys,events(batch,SOURCES))
            for r,row in zip(f['rows'],rows):
                assert row['task_id']==r['task']
                expiry = row['valid_until_ns']
                if expiry is not None:
                    expiry = min(expiry,f['begin']+AGE)
                    if row['phases']==['q0']:
                        expiry = min(expiry,r['order']['end'])
                out[r['task']][rule]=[row['phases'],row['reason'],expiry]
        return out


def consume(packet,identity,target,begin,clock):
    """Late or unbound decisions carry the full set and cannot backfill a past tick."""
    out = {k:list(PHASES) for k in RULES}
    checked = clock()
    if (identity!=packet['identity'] or packet['target']!=target or
            not begin<packet['tick']<=packet['issued']<=checked<begin+AGE):
        return out
    for rule,(phases,_,expiry) in packet['answers'].items():
        if len(phases)>1 or (expiry is not None and checked<expiry):
            out[rule] = phases
    return out
