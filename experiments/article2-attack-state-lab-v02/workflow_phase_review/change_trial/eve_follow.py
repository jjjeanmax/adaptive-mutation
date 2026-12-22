"""Two synthetic services. Passive live resolution without any source of purpose."""
from contextlib import ExitStack
from copy import deepcopy
import os
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_output_policy as output, eve_serial as s, run
from ..evaluate import require
from ..task_assignment import register_unclassified, OPERATION, EXECUTION
from ..task_replay import TaskPhaseObserver, QUEUE
from ..task_service import REQUEST, RESULT, MAP, RESOURCE
from ..task_secondary import RETURN_FIELDS, SECONDARY_RESULTS

PLAN = 'fab497811582f73d62e7c9ca895bf2e28281ef3c'
KINDS = dict(owner=OPERATION, execution=EXECUTION, queue=QUEUE, requests=REQUEST, responses=RESULT,
             endpoints=MAP, assets=RESOURCE, returned=RETURN_FIELDS, consumer=SECONDARY_RESULTS)
SOURCES = {k:dict(kinds=[v],max_age_ns=s.TTL) for k,v in KINDS.items()}
SOURCES['owner']['without_purpose'] = True
CONTROLS = ('request','missing','changed')


class Receiver(blind.Consumer):
    sessions = 256
    script_name = 'eve_follow_peer.py'


def frames(identity, current, prefix):
    r = current['reply']
    token, version, cut = r['operation'], r['version'], current['arrived_ns']
    require(r['parts']==len(prefix) and r['resource']=='file' and r['op']=='current','bad current proof')
    operation = dict(operation_id=token,operation_version=version)
    outputs, used = [], []
    for i,(page,audit) in enumerate(prefix,1):
        a,b = page['reply'],audit['reply']
        require(all(p['operation']==token and p['version']==version and p['session']==identity['binding'][1]
                    and p['task']==identity['task_id'] for p in (a,b,r)) and a['parts']==b['part']==i
                and page['arrived_ns']<=audit['sent_ns']<=audit['arrived_ns']<=current['sent_ns'],
                'unbound transfer')
        raw = bytes.fromhex(a['data'])
        require(len(raw)==64 and run.digest(raw)==a['sha256'],'page mismatch')
        outputs.append(dict(id=token, part=i, returned_ns=page['arrived_ns'],
                            key_digest=run.digest(raw[:4]),body_digest=run.digest(raw[12:16])))
        used.append(dict(id=token,part=i,used_ns=audit['arrived_ns'],query_digest=b['query_digest'],
                         matches=b['matches'],stored_digest=b['stored_digest'],object_id=b['object_id']))
    tx = dict(id=token,src='client',dst='source',channel=None)
    evidence = dict(
        requests=[dict(tx, fields=['content'])],
        responses=[dict(tx, items=['file'],access=None)],
        endpoints=[dict(endpoint=n,zone='test',external=False) for n in ('client','source')],
        assets=[dict(endpoint='source',scope='file',access_ns=0,target_ns=0)],
        returned=outputs, consumer=used)
    result = {k:dict(operation, complete=True, items=v) for k,v in evidence.items()}
    result['execution'] = operation
    result['queue'] = dict(complete=True,items=[dict(operation_id=token, resource_kind='file',
                                                   admitted_units=3,remaining_units=3-r['parts'])])
    return {k:dict(identity,kind=KINDS[k],source_id=k,asof_ns=cut,**v) for k,v in result.items()}


def register(observers, identity, opened):
    r = opened['reply']
    t = opened['arrived_ns']
    item = register_unclassified(identity,r['operation'],r['version'],t)
    for observer in observers.values():
        observer.receive(item['evidence_id'],'owner',item['body'],t)


def assess(observers, identity, current, prefix, now):
    stamp = current['arrived_ns']
    evidence = frames(identity,current,prefix)
    for mode, observer in observers.items():
        for source, body in evidence.items():
            if ((mode=='request' and source in ('consumer','returned'))
                    or (mode=='missing' and source=='consumer')):
                continue
            if mode=='changed' and source=='consumer':
                body = deepcopy(body)
                for use in body['items']:
                    field = 'query_digest' if use['query_digest'] else 'stored_digest'
                    use[field] = '0'*64
            observer.receive(current['reply']['nonce']+'-'+source,source,body,stamp)
    tick = now()
    primary = observers['live'].decide(tick)
    control = {m:observers[m].decide(tick)['phases'] for m in CONTROLS}
    control['presence'] = 'q3' if evidence['consumer']['items'][-1]['matches'] else 'q5'
    wire = run.encode(dict(estimate=primary,control=control))
    issued = now()
    decoded = run.parse(wire)
    return dict(decoded,tick_ns=tick,issued_ns=issued,received_ns=now())


def perform(jobs, domain, call, now, save):
    blind.enroll(jobs,256)
    for job in jobs:
        keys = [dict(session=job['session'],task=t) for t in job['tasks']]
        identities = [dict(binding=['fixture',job['session'],'single','file',domain],task_id=t)
                      for t in job['tasks']]
        arms = [{name:TaskPhaseObserver((*k['binding'],k['task_id']),SOURCES,measured_work=True)
                 for name in ('live',*CONTROLS)} for k in identities]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            prefixes = [[],[]]
            for i,op in enumerate(opened):
                require(op['reply']['version']==version and op['reply']['parts']==0,'bad start')
                register(arms[i],identities[i],op)
            for part in (1,2,3):
                for i,key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    token = opened[i]['reply']['operation']
                    require(r['operation']==token and r['parts']==part and r['version']==version,'changed job')
                    common = dict(key,version=version,operation=token,part=part)
                    audit = call('consumer',dict(common,data=r['data']))
                    prefixes[i].append((read,audit))
                    if part!=3:
                        current = call('reader',dict(key,op='current'))
                        result = assess(arms[i],identities[i],current,prefixes[i],now)
                        save(dict(common,start_ns=opened[i]['sent_ns'],**result))
        for key in keys:
            call('reader',dict(key,op='close'))


def execute(dest, internal, receiver):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (internal,receiver)})==2,'guests must differ')
    dest.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = dict(reader=s.Peer(stack,internal),consumer=Receiver(stack,receiver))
        jobs, pin = peers['consumer'].public()
        (dest/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=PLAN,domain=domain)))
        print('committed',pin[:12],flush=True)
        with (dest/'calls.jsonl').open('xb') as calls, (dest/'predictions.jsonl').open('xb') as rows:
            def call(peer,req):
                req = dict(req,nonce=uuid4().hex)
                sent = now()
                answer = peers[peer].call(req)
                row = dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=now())
                require(all(answer[k]==v for k,v in req.items() if k!='data'), 'bad echo')
                calls.write(run.encode(row))
                return row

            perform(jobs,domain,call,now,lambda row:rows.write(run.encode(row)))
            for stream in (calls,rows):
                stream.flush()
                os.fsync(stream.fileno())
        pins = {k:run.digest((dest/(k+'.jsonl')).read_bytes()) for k in ('calls','predictions')}
        (dest/'frozen.json').write_bytes(run.encode(dict(pins=pins,frozen_ns=now())))
        print('frozen',pins['predictions'][:12],flush=True)
        for name, peer in peers.items():
            peer.archive(dest/(name+'.jsonl'))
        output.copy(peers['consumer'],'final',dest/'consumer_final.jsonl')
        output.copy(peers['consumer'],'truth',dest/'truth.jsonl')
        require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'changed assignments')
