"""Enrolled observations only. No private worker journals or trial conditions."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = (HERE if (HERE/'workflow_phase_review').is_dir() else
       HERE.parents[3]/'experiments'/'article2-attack-state-lab-v02')
sys.path.insert(0,str(LAB))
from workflow_phase_review import task_command as c, task_delegation as d, task_sender
from workflow_phase_review.task_assignment import register_unclassified
from workflow_phase_review.relation import PHASES

AGE = 250_000_000
KINDS = dict(client='client_calls', service='service_returns', map='endpoint_boundaries',
             runtime='current_execution', owner='operation_registration', terminal='completion_recorded',
             queue='queue_snapshot', history='asset_history', returned='return_fields',
             sink='secondary_results', orders='order_ledger', anchors='incident_anchors',
             dispatch='dispatch_edge', process='runtime_edge', audit='use_audit')
SOURCES = {k:dict(kinds=['task_'+v], max_age_ns=AGE) for k,v in KINDS.items()}
SOURCES['owner']['without_purpose'] = True
POLICY = d.Policy('acl','inventory',AGE)
ARMS = ('dispatch','swapped','sender','missing','registry_error')


def wire(x):
    return (json.dumps(x, sort_keys=True, separators=(',',':'), allow_nan=False)+'\n').encode()


def digest(x):
    return sha256(x.encode()).hexdigest()


def key(frame, task):
    return ('node',frame['session'],frame['epoch'],'resource','monotonic',task)


def events(f, tx, task):
    """One unit returned, two more scheduled on this call. One receipt per source."""
    session = f['session']
    who = f['launch'][task]
    identity = dict(binding=list(key(f, task)[:5]), task_id=task)
    op = dict(operation_id=tx,operation_version=1)
    cut = f['cut']
    row = f['work'][tx]
    start = row['read']
    root, job, proc = who['root'],who['job'],who['instance']
    yield register_unclassified(identity, tx, 1, start)
    call = dict(id=tx,src='inside',dst='store',channel=None)
    k, v = row['page']
    part = dict(id=tx,part=1)
    saved = row['saved']
    target = row['target']
    report = dict(part, used_ns=row['used'],query_digest=None if saved else digest(row['input']),
                  matches=row['hits'],stored_digest=digest(row['input']) if saved else None,
                  object_id=target)
    audit = row['audit']
    proof = dict(part,observed_ns=audit['stamp'],input_digest=digest(audit['argument']),
                 found_ids=audit['found'],write_id=audit['write'])
    approved = f['approved']
    orders = [dict(root=who['root'],ticket=who['ticket'],approved_ns=approved)] if who['ticket'] else []
    items = dict(client=[dict(call,fields=['content'])],service=[dict(call,items=['resource'],access=None)],
                 map=[dict(endpoint=n,zone='data',external=False) for n in ('inside','store')],
                 history=[dict(endpoint='store',scope='resource',access_ns=approved,target_ns=approved)],
                 returned=[dict(part,returned_ns=row['returned'],key_digest=digest(k),body_digest=digest(v))],
                 sink=[report],audit=[proof],orders=orders,anchors=[],
                 dispatch=[dict(root=root,job=job,sent_ns=who['sent'],exclusive=True)],
                 process=[dict(root=root,process=proc,started_ns=who['started'],isolated=True)],
                 queue=[dict(operation_id=tx,resource_kind='file',admitted_units=3,remaining_units=2)])
    def emit(source, body):
        return dict(evidence_id=tx+'-'+source,source_id=source,body=body)
    for src in ['runtime',*items]:
        body = dict(identity,kind='task_'+KINDS[src],source_id=src,asof_ns=cut)
        if src!='runtime':
            body.update(items=items[src], complete=True)
        if src!='queue':
            body.update(op)
        yield emit(src,body)
    common = dict(identity,**op,root=root,asof_ns=cut)
    yield emit('serving',dict(common,kind='service_command',job=job,process=proc,tx=tx,
                              observed_ns=start,active=True))
    if orders:
        allowed = who['allowed']
        control = dict(common,owner='owner', ticket=who['ticket'],generation=session,
                       principal='reader', endpoint='store',leaf=who['ticket'])
        edge = dict(id=who['ticket'],issuer='owner',holder='reader',parent=None,
                    uses=[allowed],object_id='saved' if allowed=='retain' else None,
                    start_ns=approved,end_ns=approved+AGE)
        yield emit('acl',dict(control,kind=d.GRANT,chain=[edge]))
        yield emit('inventory',dict(control,kind=d.USE,observed_ns=start,
                                   process=proc, tx=tx, client='inside'))


def view(frame, arm):
    """Explicitly create a counterfactual input, before evaluating any estimates."""
    tasks = list(frame['launch'])
    a,b = tasks
    other = {a:b,b:a}
    registered = {v['instance']:k for k,v in frame['launch'].items()}
    if arm in ('dispatch','swapped'):
        public = {tx:r['declared'] for tx,r in frame['work'].items()}
        return {tx:(other[t] if arm=='swapped' else t, 'claimed') for tx,t in public.items()}
    if arm=='registry_error':
        registered = {k:other[t] for k,t in registered.items()}
    if arm not in ARMS:
        raise ValueError('unknown arm')
    msgs = [task_sender.Message(**m) for m in frame['messages']
            if m['step']=='read' or arm!='missing']
    return registered, msgs


def estimate(frame, arm, tick):
    if not frame['cut'] < tick:
        raise ValueError('incomplete prefix')
    links = view(frame,arm)
    if isinstance(links,tuple):
        links = task_sender.bind(frame['work'], *links, tick)
    tasks = list(frame['launch'])
    keys = [key(frame,k) for k in tasks]
    guard = c.CommandCohort(keys, SOURCES, POLICY, 'serving', AGE)
    batch = []
    for tx,(task,_) in links.items():
        if task is not None:
            batch.extend((frame['cut'], d.signature(e)) for e in events(frame,tx,task))
    decisions = {r['task_id']:r for r in guard.cut(tick,keys,guard.events(batch))}
    out = {}
    for tx,(owner,reason) in links.items():
        if owner is None:
            phases,why,expires = list(PHASES),reason,None
        else:
            result = decisions[owner]
            phases,why,expires = result['phases'],result['reason'],result['valid_until_ns']
        out[tx] = dict(task=owner,identity=reason,phases=phases,reason=why,expires=expires,
                       order_only=bool(owner and frame['launch'][owner]['ticket']))
    return out
