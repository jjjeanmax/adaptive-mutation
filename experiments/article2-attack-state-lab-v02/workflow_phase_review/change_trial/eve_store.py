"""Paired passive observation of a synthetic consumer and a separate read-only process."""
from contextlib import ExitStack
from copy import deepcopy
import os
from pathlib import Path
import sys
from uuid import uuid4

from . import eve_follow as f, run
from .. import task_lineage as link
from ..evaluate import require
from ..task_replay import TaskPhaseObserver

PLAN = 'bc3fee4d38a2b33228c74833933fc1d20ba6e345'
EXTRA = dict(orders=link.ORDERS, anchors=link.ANCHORS, dispatch=link.DISPATCH,
             process=link.RUNTIME, audit=link.AUDIT)
SOURCES = dict(f.SOURCES, **{k:dict(kinds=[v],max_age_ns=f.s.TTL) for k,v in EXTRA.items()})
SINGLE = ('single','single_wrong')
PAIRED = ('paired','wrong_consumer','wrong_audit','no_audit','common')
ARMS = SINGLE + PAIRED


def change(use, fields):
    """Report the other operation on bytes already returned, without altering the store."""
    if use['matches']:
        return dict(use,query_digest=None,matches=None,stored_digest=fields['body_digest'],
                    object_id='other-object-'+use['id']+'-'+str(use['part']))
    return dict(use,query_digest=fields['key_digest'],matches=['other-hit-'+str(use['part'])],
                stored_digest=None,object_id=None)


def extra(frames, audits, current):
    header = frames['consumer']
    result = {k:dict(header,source_id=k,kind=v,items=[]) for k,v in EXTRA.items()}
    for part,event in enumerate(audits,1):
        a,b = event['reply'],current['reply']
        require(all(a[k]==b[k] for k in ('session','task','operation','version')) and a['part']==part
                and header['items'][part-1]['used_ns']<=event['sent_ns']
                and event['arrived_ns']<=current['sent_ns'], 'unbound second observation')
        result['audit']['items'].append(dict(id=a['operation'],part=part,observed_ns=event['arrived_ns'],
                                              input_digest=a['input_digest'],found_ids=a['found_ids'],
                                              write_id=a['write_id']))
    return result


def variant(mode, original):
    require(mode in ARMS,'unknown variant')
    view = deepcopy(original)
    if mode in SINGLE:
        for name in EXTRA:
            del view[name]
    if mode=='no_audit':
        del view['audit']
    if mode in ('single_wrong','wrong_consumer','wrong_audit','common'):
        rows = view['consumer']['items']
        for i,item in enumerate(rows):
            altered = change(item,view['returned']['items'][i])
            if mode!='wrong_audit':
                rows[i] = altered
            if mode in ('wrong_audit','common'):
                view['audit']['items'][i].update(input_digest=altered['query_digest'] or altered['stored_digest'],
                                               found_ids=altered['matches'],write_id=altered['object_id'])
    return view


def assess(observers, identity, current, prefix, audits, now):
    frames = f.frames(identity,current,prefix)
    frames.update(extra(frames,audits,current))
    stamp = current['arrived_ns']
    for mode,observer in observers.items():
        for source,body in variant(mode,frames).items():
            observer.receive(current['reply']['nonce']+'-'+source,source,body,stamp)
    tick = now()
    results = {}
    for mode,observer in observers.items():
        row = observer.decide(tick)
        require(row['valid_until_ns'] is None,'unexpected unconditional grant')
        results[mode] = {k:row[k] for k in ('phases','reason','service_status')}
    wire = run.encode(results)
    issued = now()
    decoded = run.parse(wire)
    return dict(results=decoded,current_ns=stamp,tick_ns=tick,issued_ns=issued,received_ns=now())


def perform(jobs, domain, call, now, save):
    f.blind.enroll(jobs,256)
    for job in jobs:
        keys = [dict(session=job['session'],task=t) for t in job['tasks']]
        identities = [dict(binding=['fixture',job['session'],'single','file',domain],task_id=t)
                      for t in job['tasks']]
        arms = [{name:TaskPhaseObserver((*k['binding'],k['task_id']),f.SOURCES if name in SINGLE else SOURCES,
                                       measured_work=True) for name in ARMS} for k in identities]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            prefixes, audits = [[],[]], [[],[]]
            for i,op in enumerate(opened):
                require(op['reply']['version']==version and op['reply']['parts']==0,'bad start')
                f.register(arms[i],identities[i],op)
            for part in (1,2,3):
                for i,key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    token = opened[i]['reply']['operation']
                    require(r['operation']==token and r['parts']==part and r['version']==version,'changed job')
                    common = dict(key,version=version,operation=token,part=part)
                    consumer = call('consumer',dict(common,data=r['data']))
                    prefixes[i].append((read,consumer))
                    audits[i].append(call('audit',common))
                    if part!=3:
                        current = call('reader',dict(key,op='current'))
                        result = assess(arms[i],identities[i],current,prefixes[i],audits[i],now)
                        save(dict(common,start_ns=opened[i]['sent_ns'],**result))
        for key in keys:
            call('reader',dict(key,op='close'))


class Store(f.Receiver):
    def __init__(self,stack,client,owner=None):
        if owner is None:
            self.folder = '.lab02-store-' + uuid4().hex
            self.sftp = stack.enter_context(client.open_sftp())
            self.sftp.get_channel().settimeout(12)
            self.sftp.mkdir(self.folder,mode=0o700)
            for name in ('eve_follow_peer.py','eve_store_audit.py'):
                data = Path(__file__).with_name(name).read_bytes().replace(b'\r\n',b'\n')
                path = self.folder+'/'+name
                with self.sftp.file(path,'wx') as script:
                    script.write(data)
                with self.sftp.file(path,'rb') as script:
                    require(script.read()==data,'changed guest code')
            arg = 'consumer'
        else:
            self.folder, self.sftp, arg = owner.folder, owner.sftp, 'audit'
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u eve_store_audit.py {arg}',timeout=18)
        stack.callback(self.pipe.close)

    def finish_audit(self,dest):
        self.pipe.close()
        require(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0,
                'incomplete store audit')
        f.output.copy(self,'audit',dest/'audit.jsonl')


def execute(dest, internal, receiver):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (internal,receiver)})==2,'guests must differ')
    dest.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = dict(reader=f.s.Peer(stack,internal),consumer=Store(stack,receiver))
        jobs, pin = peers['consumer'].public()
        peers['audit'] = Store(stack,receiver,peers['consumer'])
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
        peers['audit'].finish_audit(dest)
        for name in ('consumer','reader'):
            peers[name].archive(dest/(name+'.jsonl'))
        f.output.copy(peers['consumer'],'final',dest/'consumer_final.jsonl')
        f.output.copy(peers['consumer'],'truth',dest/'truth.jsonl')
        require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'changed assignments')
    index = {p.name:run.digest(p.read_bytes()) for p in sorted(dest.iterdir())}
    (dest/'index.json').write_bytes(run.encode(index))
    print('index',run.digest((dest/'index.json').read_bytes()),flush=True)
