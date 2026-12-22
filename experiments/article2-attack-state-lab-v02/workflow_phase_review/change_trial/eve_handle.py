"""Online diagnostic of a two-directory synthetic service. No controller actions."""
from contextlib import ExitStack
from copy import deepcopy
import os
from pathlib import Path
import sys
from uuid import uuid4

from . import eve_origin as o, eve_store as t, eve_follow as f, run
from ..evaluate import require
from ..task_destination import observe
from ..task_replay import TaskPhaseObserver
from ..task_support import WORK_VERSION, support_blocks

PLAN = '5f6383ebdba32e706982973dcf930c3ff6b6f65f'
PEERS = ('reader','worker','ledger','service','sink','handle_audit')
ARMS = ('joined','mechanism','inverted')
ZONES = [dict(endpoint=k, zone=z, external=out)
         for k,z,out in [('rim','a',True), ('inside','b',False), ('source','b',False), ('store','c',False)]]


class Service(f.blind.m.Ledger):
    script_name = 'eve_handle_service.py'


class Sink(f.blind.m.Ledger):
    script_name = 'eve_handle_sink.py'


class Audit:
    """A second process reads metadata only. It never needs a plan or the requested path."""
    call = f.s.Peer.call

    def __init__(self,stack,client,owner):
        self.folder, self.sftp = owner.folder, owner.sftp
        name = 'eve_handle_audit.py'
        path = self.folder+'/'+name
        data = Path(__file__).with_name(name).read_bytes().replace(b'\r\n',b'\n')
        with self.sftp.file(path,'wx') as script:
            script.write(data)
        with self.sftp.file(path,'rb') as script:
            require(script.read()==data,'changed observer')
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u {name}',timeout=18)
        stack.callback(self.pipe.close)

    def archive(self,path):
        self.pipe.close()
        require(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0,
                'incomplete observation')
        f.output.copy(self,'handle_audit',path)


def frames(identity,current,prefix):
    """The queue counts only actual file-use jobs. A transport page is not a file-use job."""
    r, stamp = current['reply'], current['arrived_ns']
    token, version = r['operation'],r['version']
    req,ret = (prefix[0][1]['reply'][k] for k in ('request','result'))
    operation = dict(operation_id=token,operation_version=version)
    require(r['parts']==len(prefix) and r['op']=='current','no active batch')
    files = req['fields']==['content']
    items = dict(requests=[req], responses=[ret], endpoints=ZONES, assets=[], returned=[], consumer=[])
    for source in t.EXTRA:
        items[source] = []
    for part,(page,use) in enumerate(prefix,1):
        a,b = page['reply'],use['reply']
        require(b['request']==req and b['result']==ret and req['id']==ret['id']==token
                and all(x['session']==identity['binding'][1] and x['task']==identity['task_id']
                        and x['operation']==token and x['version']==version for x in (a,b,r))
                and a['parts']==b['part']==part and page['arrived_ns']<=use['sent_ns']
                and use['arrived_ns']<=current['sent_ns'],'changed service binding')
        raw = bytes.fromhex(a['data'])
        require(len(raw)==64 and run.digest(raw)==a['sha256'],'unverified page')
        if files:
            common = dict(id=token,part=part)
            items['returned'].append(dict(common, returned_ns=page['arrived_ns'],
                                         key_digest=run.digest(raw[:4]),body_digest=run.digest(raw[12:16])))
            items['consumer'].append(dict(common,used_ns=use['arrived_ns'],**b['use']))
            items['audit'].append(dict(common,observed_ns=use['arrived_ns'],**b['audit']))
        else:
            require(b['use'] is b['audit'] is None,'unexpected SQL observations')
    queue = []
    if files:
        # The same public test file is accessible and eligible for both treatments throughout.
        items['assets'] = [dict(endpoint='source',scope='file',access_ns=0,target_ns=0)]
        queue = [dict(operation_id=token,resource_kind='file',admitted_units=3,remaining_units=3-r['parts'])]
    bodies = {k:dict(operation,complete=True,items=v) for k,v in items.items()}
    bodies.update(execution=operation, queue=dict(complete=True,items=queue))
    return {k:dict(identity,kind=t.SOURCES[k]['kinds'][0],source_id=k,asof_ns=stamp,**v)
            for k,v in bodies.items()}


def assess(observers,identity,current,prefix,origins,proof,opened,audit,neighbor,now,watch=None):
    base = frames(identity,current,prefix)
    stamp = current['arrived_ns']
    require(proof['reply']['sha256']==prefix[-1][0]['reply']['sha256'],'worker did not see this page')
    for arm,observer in observers.items():
        view = deepcopy(base)
        o.parents(arm,view,origins,proof,None,len(prefix))
        if arm=='mechanism':
            for k in ('orders','anchors'):
                view[k]['items'] = []
        for source,body in view.items():
            observer.receive(current['reply']['nonce']+'-'+source,source,body,stamp)
    tick = now()
    rows = {k:dict(obs.decide(tick),type='decision',observer_profile=WORK_VERSION)
            for k,obs in observers.items()}
    results = {}
    for arm,row in rows.items():
        phases = row['phases']
        results[arm] = dict(phases=phases,reason=row['reason'],valid_until_ns=row['valid_until_ns'],
                            blockers=support_blocks(row) if len(phases)==1 else [])
    results['context'] = dict(phases=rows['joined']['context_only_phases'])

    def apply(report, reg='joined', consensus=False):
        return observe(rows['mechanism'],rows[reg],opened,report,proof,
                       max_age_ns=f.s.TTL,require_agreement=consensus)

    false_dir = 'review' if audit['reply']['directory']=='local' else 'local'
    false_report = dict(audit,reply=dict(audit['reply'],directory=false_dir))
    results.update(observed=apply(audit), consensus=apply(audit,consensus=True),
                   missing=apply(None), crossed=apply(neighbor),
                   delayed=apply(None if len(prefix)==1 else audit),
                   wrong_observer=apply(false_report), wrong_order=apply(audit,'inverted'),
                   wrong_order_consensus=apply(audit,'inverted',True),
                   wrong_observer_consensus=apply(false_report,consensus=True))
    if watch is not None:
        watch.assess(results, proof, tick)
    wire = run.encode(results)
    issued = now()
    decoded = run.parse(wire)
    return dict(results=decoded,current_ns=stamp,tick_ns=tick,issued_ns=issued,received_ns=now())


def perform(jobs,domain,call,now,save,*,watch=None):
    f.blind.enroll(jobs,256)
    for index,job in enumerate(jobs):
        keys = [dict(session=job['session'],task=k) for k in job['tasks']]
        ids = [dict(binding=['fixture',job['session'],'single','file',domain],task_id=k) for k in job['tasks']]
        observers = [{name:TaskPhaseObserver((*k['binding'],k['task_id']),t.SOURCES,measured_work=True)
                      for name in ARMS} for k in ids]
        for version in (1,2):
            pos = (version-1)*2
            origins = [o.launch(call,index,pos+i,dict(k,version=version)) for i,k in enumerate(keys)]
            starts = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            prefixes = [[],[]]
            handles,coords = [],[]
            for i,op in enumerate(starts):
                require(op['reply']['version']==version and op['reply']['parts']==0,'bad start')
                f.register(observers[i],ids[i],op)
                order = origins[i][0]['reply']
                coord = dict(keys[i],index=index,slot=pos+i,version=version,operation=op['reply']['operation'])
                coords.append(dict(coord,root=order['root']))
                handles.append(call('sink',dict(coords[i],op='open',
                                                 expected='local' if order['ticket'] else 'review')))
            if watch is not None:
                watch.begin(call, handles)
            audits = [call('handle_audit',dict(c,op='audit')) for c in coords]
            for part in (1,2,3):
                if part==2 and watch is not None:
                    watch.advance(call, coords)
                    audits = [call('handle_audit',dict(c,op='audit')) for c in coords]
                for i,key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    token = starts[i]['reply']['operation']
                    require(r['operation']==token and r['parts']==part and r['version']==version,'changed job')
                    common = dict(key,version=version,operation=token,part=part)
                    proof = call('worker',dict(common,op='page',data=r['data']))
                    require(proof['reply']['sha256']==r['sha256'],'unconfirmed page')
                    header = dict(common,index=index,slot=pos+i)
                    service = call('service',dict(header,data=r['data']))
                    prefixes[i].append((read,service))
                    if part!=3:
                        current = call('reader',dict(key,op='current'))
                        result = assess(observers[i],ids[i],current,prefixes[i],origins[i],proof,
                                        handles[i],audits[i],audits[1-i],now,watch)
                        save(dict(header,order_ns=origins[i][0]['sent_ns'],start_ns=starts[i]['sent_ns'],
                                  **result))
            for i,coord in enumerate(coords):
                payload = ''.join(v['reply']['fragment'] for _,v in prefixes[i])
                result = call('sink',dict(coord,op='finish',payload=payload))
                require(result['reply']['sha256']==run.digest(bytes.fromhex(payload)),'wrong product')
            if watch is not None:
                call('events',dict(op='drain'))
        for key in keys:
            call('reader',dict(key,op='close'))


def execute(dest, internal, receiver, dispatcher, sink, *, watch=None):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (internal,receiver,dispatcher,sink)})==4,'guests must differ')
    dest.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = dict(reader=f.s.Peer(stack,internal),service=Service(stack,receiver),
                     worker=o.Worker(stack,dispatcher),ledger=o.Ledger(stack,dispatcher),
                     sink=Sink(stack,sink) if watch is None else watch.sink(stack,sink))
        jobs = [dict(session=uuid4().hex,tasks=[uuid4().hex,uuid4().hex],resource='file') for _ in range(256)]
        service = o.pin_from(peers['service'],'service_sha256')
        orders = o.pin_from(peers['ledger'],'orders_sha256')
        switches = o.pin_from(peers['sink'],'switches_sha256')
        if watch is None:
            peers['handle_audit'] = Audit(stack,sink,peers['sink'])
        else:
            peers.update(watch.monitors(stack,sink,peers['sink']))
        plan = PLAN if watch is None else watch.plan
        (dest/'public.json').write_bytes(run.encode(dict(jobs=jobs,service_sha256=service,plan=plan,
                                            domain=domain,orders_sha256=orders,switches_sha256=switches)))
        print('committed',service[:12],flush=True)
        with (dest/'calls.jsonl').open('xb') as calls, (dest/'predictions.jsonl').open('xb') as rows:
            def call(peer,req):
                req = dict(req,nonce=uuid4().hex)
                sent = now()
                answer = peers[peer].call(req)
                row = dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=now())
                require(o.echo(req,answer),'bad echo')
                calls.write(run.encode(row))
                return row

            perform(jobs,domain,call,now,lambda row:rows.write(run.encode(row)),watch=watch)
            for stream in (calls,rows):
                stream.flush()
                os.fsync(stream.fileno())
        pins = {k:run.digest((dest/(k+'.jsonl')).read_bytes()) for k in ('calls','predictions')}
        (dest/'frozen.json').write_bytes(run.encode(dict(pins=pins,frozen_ns=now())))
        print('frozen',pins['predictions'][:12],flush=True)
        if watch is not None:
            peers['events'].archive(dest/'events.jsonl')
        for name in ('handle_audit','service','reader','worker','ledger','sink'):
            peers[name].archive(dest/(name+'.jsonl'))
        if watch is not None:
            f.output.copy(peers['sink'],'custody',dest/'custody.jsonl')
        for peer,kind in [('ledger','orders'),('sink','switches'),('sink','outcomes'),
                          ('service','service_plan'),('service','service_final')]:
            f.output.copy(peers[peer],kind,dest/(kind+'.jsonl'))
        for kind,pin in [('orders',orders),('switches',switches),('service_plan',service)]:
            require(run.digest((dest/(kind+'.jsonl')).read_bytes())==pin,'changed initial plan')
    index = {p.name:run.digest(p.read_bytes()) for p in sorted(dest.iterdir())}
    (dest/'index.json').write_bytes(run.encode(index))
    print('index',run.digest((dest/'index.json').read_bytes()),flush=True)
