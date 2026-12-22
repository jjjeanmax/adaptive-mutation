"""Passive control check. Only pre-tick service replies are inputs."""
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from workflow_phase_review import task_delegation as d
from workflow_phase_review.task_assignment import register_unclassified
from guest import check, digest, values


DEADLINE = 250_000_000
KINDS = dict(client='client_calls', service='service_returns', map='endpoint_boundaries',
             runtime='current_execution', owner='operation_registration', terminal='completion_recorded',
             queue='queue_snapshot', history='asset_history', returned='return_fields',
             sink='secondary_results', orders='order_ledger', anchors='incident_anchors',
             dispatch='dispatch_edge', process='runtime_edge', audit='use_audit')
SOURCES = {k:dict(kinds=['task_'+v],max_age_ns=DEADLINE) for k,v in KINDS.items()}
SOURCES['owner']['without_purpose'] = True
POLICY = d.Policy('acl','inventory',DEADLINE)
ROLES = ['authority','executor','audit']


def batch(records, tick):
    grant, work, audit = records
    op = grant['request']['op']
    previous = -1
    for role, r in zip(ROLES,records,strict=True):
        check(previous < r['sent'] < r['received'] < tick and r['role']==role)
        check(r['request']['op']==op and set(r['request'])=={'op','nonce'}
              and r['reply']==dict(r['request'],result=r['reply']['result']))
        previous = r['received']
    allowed = grant['reply']['result']
    check(allowed in ('lookup','retain'))
    # Relative order in SQLite is known. Internal timestamps are logical
    # positions inside the RPC interval. They are never used as measurements.
    approved = grant['received']
    start = work['sent']
    cut = audit['received']
    check(start+6 < work['received'])
    key = ('node',op,'boot','resource','controller',op)
    identity = dict(binding=list(key[:5]), task_id=op)
    control = dict(identity, root=op, owner='owner', ticket='order-'+op, generation='generation',
                   principal='reader', endpoint='store', operation_id=op, operation_version=1,
                   leaf=op, asof_ns=cut)
    parent = dict(id='team', issuer='owner', holder='group', parent=None, uses=['lookup','retain'],
                  object_id='saved',start_ns=0,end_ns=2**63-1)
    child = dict(id=op, issuer='group', holder='reader', parent='team', uses=[allowed],
                 object_id='saved' if allowed=='retain' else None,start_ns=approved,end_ns=2**63-1)
    controls = [
        dict(source_id='acl',evidence_id='rights',body=dict(control,kind=d.GRANT,chain=[parent,child])),
        dict(source_id='inventory',evidence_id='use',body=dict(control,kind=d.USE,observed_ns=start,
              process='process', tx=op, client='inside'))]
    raw = work['reply']['result']
    inspected = audit['reply']['result']
    check(len(raw)==len(inspected)==2)
    returns, results, log = [], [], []
    for i, ((k,v,data,hit,target),(x,y,z)) in enumerate(zip(raw,inspected,strict=True),1):
        check((k,v)==values(i))
        returned = start+2*i
        returns.append(dict(id=op,part=i,returned_ns=returned,key_digest=digest(k.encode()),
                            body_digest=digest(v.encode())))
        results.append(dict(id=op,part=i,used_ns=returned+1,query_digest=digest(data.encode()) if hit else None,
                            matches=[hit] if hit else None,stored_digest=digest(data.encode()) if target else None,
                            object_id=target))
        log.append(dict(id=op,part=i,observed_ns=cut,input_digest=digest(x.encode()),
                        found_ids=[y] if y else None,write_id=z))
    call = dict(id=op,src='inside',dst='store',channel=None)
    w = dict(operation_id=op,operation_version=1)
    items = dict(client=[dict(call,fields=['content'])],service=[dict(call,items=['resource'],access=None)],
                 map=[dict(endpoint=n,zone='data',external=False) for n in ('inside','store')],
                 history=[dict(endpoint='store',scope='resource',access_ns=approved,target_ns=approved)],
                 returned=returns,sink=results,audit=log,
                 orders=[dict(root=op,ticket='order-'+op,approved_ns=approved)],anchors=[],
                 dispatch=[dict(root=op,job='job',sent_ns=start,exclusive=True)],
                 process=[dict(root=op,process='process',started_ns=start,isolated=True)],
                 queue=[dict(operation_id=op,resource_kind='file',admitted_units=3,remaining_units=1)])
    obs = [register_unclassified(identity,op,1,start)]
    for src in ['runtime',*items]:
        body = dict(identity,kind='task_'+KINDS[src],source_id=src,asof_ns=cut)
        if src!='runtime':
            body.update(items=items[src], complete=True)
        if src!='queue':
            body.update(w)
        obs.append(dict(evidence_id=src,source_id=src,body=body))
    return key,obs,controls


def decide(records,tick,mode='observed'):
    key,obs,c = batch(records,tick)
    if mode=='reverse':
        child = c[0]['body']['chain'][1]
        if child['uses']==['lookup']:
            child.update(uses=['retain'],object_id='saved')
        else:
            child.update(uses=['lookup'],object_id=None)
    elif mode=='withdraw':
        c.append(dict(source_id='acl',evidence_id='cancel',body=dict(
            binding=list(key[:5]),task_id=key[5],kind='revoke',id=key[5],asof_ns=records[-1]['received'])))
    elif mode=='missing':
        c = c[1:]
    else:
        check(mode=='observed')
    at = records[-1]['received']
    def frames(rows):
        return [(at,json.dumps(e)) for e in rows]
    base = d.joint.Cohort([key],SOURCES)
    guard = d.DelegatedCohort([key],SOURCES,POLICY)
    common, = base.cut(tick,[key],d.joint.events(frames(obs),SOURCES))
    checked, = guard.cut(tick,[key],guard.events(frames(obs+c)))
    return dict(common=common,checked=checked)
