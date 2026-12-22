"""Passive experiment with an independent order schedule and separately held endpoint changes."""
from contextlib import ExitStack
from copy import deepcopy
import os
import sys
from uuid import uuid4

from . import eve_store as t, eve_follow as f, run
from ..evaluate import require
from ..task_replay import TaskPhaseObserver
from ..task_support import WORK_VERSION, support_blocks

PLAN = '340114b8a6e3016c468132b02cd576870a790dce'
ARMS = ('joined','no_roots','crossed','late','conflict','inverted')
PEERS = ('reader','worker','consumer','audit','ledger','sink')


class Worker(f.blind.m.Ledger):
    script_name = 'eve_origin_worker.py'


class Ledger(f.blind.m.Ledger):
    script_name = 'eve_origin_orders.py'


class Sink(f.blind.m.Ledger):
    script_name = 'eve_origin_sink.py'


def pin_from(peer, field):
    line = peer.out.readline(512)
    data = run.parse(line.encode())
    require(line.endswith('\n') and set(data)=={field} and len(data[field])==64,'missing plan seal')
    return data[field]


def launch(call,index,slot,coord):
    issued = call('ledger',dict(coord,op='issue',index=index,slot=slot))
    order = issued['reply']
    lineage = dict(root=order['root'],job=order['job'])
    running = call('worker',dict(coord,op='launch',**lineage))
    confirm = call('ledger',dict(coord,op='confirm',index=index,slot=slot,**lineage,
                                 process=running['reply']['process']))
    require((order['ticket'] is None)!=(confirm['reply']['case_ref'] is None),'expected unique mandate')
    return issued,running,confirm


def parents(mode,frames,origins,proof,other,part):
    issued,running,confirm = origins
    order,started,anchor = issued['reply'],running['reply'],confirm['reply']
    edge = proof['reply']
    require(all(edge[k]==started[k] for k in ('session','task','version','root','job','process'))
            and edge['operation']==frames['execution']['operation_id'] and edge['part']==part
            and proof['arrived_ns']<=frames['execution']['asof_ns'],'worker binding changed')
    if mode=='no_roots':
        return
    root = order['root']
    proc = other[1]['reply'] if mode=='crossed' else edge
    frames['dispatch']['items'] = [dict(root=root,job=order['job'],sent_ns=running['sent_ns'],exclusive=True)]
    frames['process']['items'] = [dict(root=proc['root'],process=proc['process'],isolated=True,
                                        started_ns=(other[1] if mode=='crossed' else running)['arrived_ns'])]
    if mode=='late' and part==1:
        # A channel that has not caught up cannot assert a complete empty history.
        for k in ('orders','anchors'):
            frames[k]['complete'] = False
        return
    ticket,case = order['ticket'],anchor['case_ref']
    if mode=='inverted':
        ticket,case = case,ticket
    elif mode=='conflict':
        ticket,case = ticket or 'extra-'+case,case or 'extra-'+ticket
    if ticket:
        frames['orders']['items'] = [dict(root=root,ticket=ticket,approved_ns=issued['arrived_ns'])]
    if case:
        frames['anchors']['items'] = [dict(root=root,case_ref=case,confirmed_ns=confirm['arrived_ns'])]


def assess(observers,identity,current,prefix,audits,origins,proof,other,now):
    base = f.frames(identity,current,prefix)
    base.update(t.extra(base,audits,current))
    stamp = current['arrived_ns']
    require(proof['reply']['sha256']==prefix[-1][0]['reply']['sha256'],'worker did not see this page')
    for mode,observer in observers.items():
        view = deepcopy(base)
        parents(mode,view,origins,proof,other,len(prefix))
        for source,body in view.items():
            observer.receive(current['reply']['nonce']+'-'+source,source,body,stamp)
    tick = now()
    results = {}
    for mode,observer in observers.items():
        row = dict(observer.decide(tick),type='decision',observer_profile=WORK_VERSION)
        blockers = support_blocks(row) if len(row['phases'])==1 else []
        results[mode] = dict(phases=row['phases'],lineage=row.get('lineage_status'),
                             reason=row['reason'],valid_until_ns=row['valid_until_ns'],blockers=blockers)
        if mode=='joined':
            results['context'] = dict(phases=row['context_only_phases'])
    wire = run.encode(results)
    issued = now()
    decoded = run.parse(wire)
    return dict(results=decoded,current_ns=stamp,tick_ns=tick,issued_ns=issued,received_ns=now())


def endpoint(prefix):
    payload = bytearray()
    for page,use in prefix:
        raw = bytes.fromhex(page['reply']['data'])
        b = use['reply']
        value = raw[:4] if b['matches'] else raw[12:16]
        require(run.digest(value)==(b['query_digest'] or b['stored_digest']),'invalid operand')
        payload.extend(value)
    require(len(payload)==12,'incomplete product')
    return payload.hex()


def perform(jobs,domain,call,now,save):
    f.blind.enroll(jobs,256)
    for index,job in enumerate(jobs):
        keys = [dict(session=job['session'],task=k) for k in job['tasks']]
        ids = [dict(binding=['fixture',job['session'],'single','file',domain],task_id=k) for k in job['tasks']]
        observers = [{name:TaskPhaseObserver((*k['binding'],k['task_id']),t.SOURCES,measured_work=True)
                      for name in ARMS} for k in ids]
        for version in (1,2):
            pos = (version-1)*2
            origins = [launch(call,index,pos+i,dict(k,version=version)) for i,k in enumerate(keys)]
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            prefixes,audits = [[],[]],[[],[]]
            for i,op in enumerate(opened):
                require(op['reply']['version']==version and op['reply']['parts']==0,'bad start')
                f.register(observers[i],ids[i],op)
            for part in (1,2,3):
                for i,key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    token = opened[i]['reply']['operation']
                    require(r['operation']==token and r['parts']==part and r['version']==version,'changed job')
                    common = dict(key,version=version,operation=token,part=part)
                    proof = call('worker',dict(common,op='page',data=r['data']))
                    require(proof['reply']['sha256']==r['sha256'],'unconfirmed page')
                    consumer = call('consumer',dict(common,data=r['data']))
                    prefixes[i].append((read,consumer))
                    audits[i].append(call('audit',common))
                    if part!=3:
                        current = call('reader',dict(key,op='current'))
                        result = assess(observers[i],ids[i],current,prefixes[i],audits[i],
                                        origins[i],proof,origins[1-i],now)
                        save(dict(common,index=index,slot=pos+i,order_ns=origins[i][0]['sent_ns'],
                                  start_ns=opened[i]['sent_ns'],**result))
            for i,key in enumerate(keys):
                order = origins[i][0]['reply']
                payload = endpoint(prefixes[i])
                result = call('sink',dict(key,version=version,index=index,slot=pos+i,
                              operation=opened[i]['reply']['operation'],root=order['root'],payload=payload,
                              expected='local' if order['ticket'] else 'review'))
                require(result['reply']['sha256']==run.digest(bytes.fromhex(payload)),'wrong product')
        for key in keys:
            call('reader',dict(key,op='close'))


def echo(req,answer):
    hidden = {'data','payload','expected'}
    return all(answer[k]==v for k,v in req.items() if k not in hidden)


def execute(dest, internal, receiver, dispatcher, sink):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (internal,receiver,dispatcher,sink)})==4,'guests must differ')
    dest.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = dict(reader=f.s.Peer(stack,internal),consumer=t.Store(stack,receiver),
                     worker=Worker(stack,dispatcher),ledger=Ledger(stack,dispatcher),sink=Sink(stack,sink))
        jobs, pin = peers['consumer'].public()
        peers['audit'] = t.Store(stack,receiver,peers['consumer'])
        orders = pin_from(peers['ledger'],'orders_sha256')
        switches = pin_from(peers['sink'],'switches_sha256')
        (dest/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=PLAN,domain=domain,
                                                 orders_sha256=orders,switches_sha256=switches)))
        print('committed',pin[:12],flush=True)
        with (dest/'calls.jsonl').open('xb') as calls, (dest/'predictions.jsonl').open('xb') as rows:
            def call(peer,req):
                req = dict(req,nonce=uuid4().hex)
                sent = now()
                answer = peers[peer].call(req)
                row = dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=now())
                require(echo(req,answer), 'bad echo')
                calls.write(run.encode(row))
                return row

            perform(jobs,domain,call,now,lambda row:rows.write(run.encode(row)))
            for stream in (calls,rows):
                stream.flush()
                os.fsync(stream.fileno())
        pins = {k:run.digest((dest/(k+'.jsonl')).read_bytes()) for k in ('calls','predictions')}
        (dest/'frozen.json').write_bytes(run.encode(dict(pins=pins,frozen_ns=now())))
        print('frozen',pins['predictions'][:12],flush=True)
        peers['audit'].finish_audit(dest)
        for name in ('consumer','reader','worker','ledger','sink'):
            peers[name].archive(dest/(name+'.jsonl'))
        f.output.copy(peers['consumer'],'final',dest/'consumer_final.jsonl')
        f.output.copy(peers['consumer'],'truth',dest/'truth.jsonl')
        for peer,kind in [('ledger','orders'),('sink','switches'),('sink','outcomes')]:
            f.output.copy(peers[peer],kind,dest/(kind+'.jsonl'))
        require(run.digest((dest/'orders.jsonl').read_bytes())==orders and
                run.digest((dest/'switches.jsonl').read_bytes())==switches,'changed routes')
        require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'changed assignments')
    index = {p.name:run.digest(p.read_bytes()) for p in sorted(dest.iterdir())}
    (dest/'index.json').write_bytes(run.encode(index))
    print('index',run.digest((dest/'index.json').read_bytes()),flush=True)
