"""Release-time attribution under a randomized pair of work orders. Fixture only."""
from contextlib import ExitStack
import os
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_mandate as m, eve_output_policy as output, eve_serial as s, run
from ..evaluate import require
from ..task_pairs import observe, release


PLAN = '220f7dc860e557a7c68ebb53c7d1ce5d8e6aa12b'
MODES = ('early','deferred','shared','benign_fault')
ARMS = ('open','whole','select')


class Executor(blind.Consumer):
    sessions = 81
    script_name = 'eve_pairs_executor.py'


class Grant(m.Ledger):
    script_name = 'eve_pairs_grant.py'


class Store(m.Ledger):
    script_name = 'eve_rows_store.py'


def visible(row):
    return {k: row[k] for k in ('peer','reply','sent_ns','arrived_ns')}


def assess(identity, part, grants, lane, read, prepared, tick):
    source = visible(grants[lane])
    other = visible(grants[1-lane])
    blind_order = dict(source,reply={k:v for k,v in source['reply'].items() if k!='active'})
    inverted = dict(source,reply=dict(source['reply'],active=1-source['reply']['active']))
    return {name:observe(identity,part,grant,visible(read),visible(prepared),tick,s.TTL)
            for name,grant in [('scoped',source),('foreign',other),('missing',blind_order),('wrong',inverted)]}


def perform(jobs, mode, call, now, save):
    blind.enroll(jobs,81)
    for job in jobs:
        keys = [dict(session=job['session'], task=t) for t in job['tasks']]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            ids = [dict(k,version=version,operation=r['reply']['operation']) for r,k in zip(opened,keys)]
            grants = [call('grant',k) for k in ids]
            for part in (1,2,3):
                for lane, key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    identity = ids[lane]
                    require(all(r[k]==v for k,v in identity.items()) and r['parts']==part,'bad read')
                    grant = grants[lane]['reply']
                    common = dict(identity,part=part)
                    job_input = dict(common,pairs=grant['pairs'],active=grant['active'],mode=mode,data=r['data'])
                    prepared = call('executor',job_input)
                    tick = now()
                    wire = run.encode(assess(identity,part,grants,lane,read,prepared,tick))
                    issued = now()
                    result = run.parse(wire)
                    received = now()
                    products = prepared['reply']['products']
                    outputs = dict(open=products,**release(bytes.fromhex(r['data']),products,result['scoped']))
                    offset = (part+version+lane)%len(ARMS)
                    for arm in ARMS[offset:]+ARMS[:offset]:
                        dest = call(arm,dict(common,products=outputs[arm]))
                        require(dest['reply']['stored']==outputs[arm],'incorrect delivery')
                    save(dict(common,estimate=result,start_ns=opened[lane]['sent_ns'],
                              tick_ns=tick,issued_ns=issued,received_ns=received))
        for key in keys:
            call('reader',dict(key,op='close'))


def execute(folder, dmz, internal, receiver):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (dmz,internal,receiver)})==3, 'guests must differ')
    folder.mkdir(exist_ok=False)
    for mode in MODES:
        dest = folder/mode
        dest.mkdir()
        boot = uuid4().hex
        domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
        now = run.local_clock(domain,boot).now_ns
        with ExitStack() as stack:
            peers = dict(reader=s.Peer(stack,internal),grant=Grant(stack,internal),executor=Executor(stack,dmz))
            peers.update({arm:Store(stack,receiver) for arm in ARMS})
            jobs, pin = peers['executor'].public()
            (dest/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=PLAN,
                                                          domain=domain,mode=mode)))
            print(mode,'committed',pin[:12],flush=True)
            with (dest/'calls.jsonl').open('xb') as calls, (dest/'predictions.jsonl').open('xb') as rows:
                def call(peer,req):
                    req = dict(req,nonce=uuid4().hex)
                    sent = now()
                    answer = peers[peer].call(req)
                    row = dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=now())
                    require(all(answer[k]==v for k,v in req.items()
                                if k not in ('pairs','active','mode','data','products')), 'bad echo')
                    calls.write(run.encode(row))
                    return row

                perform(jobs,mode,call,now,lambda row:rows.write(run.encode(row)))
                for stream in (calls,rows):
                    stream.flush()
                    os.fsync(stream.fileno())
            pins = {k:run.digest((dest/(k+'.jsonl')).read_bytes()) for k in ('calls','predictions')}
            (dest/'frozen.json').write_bytes(run.encode(dict(pins=pins,frozen_ns=now())))
            print(mode,'frozen',pins['predictions'][:12],flush=True)
            for name, peer in peers.items():
                peer.archive(dest/(name+'.jsonl'))
                if name in ARMS:
                    output.copy(peer,'final',dest/(name+'_final.jsonl'))
            output.copy(peers['executor'],'truth',dest/'truth.jsonl')
            output.copy(peers['executor'],'choices',dest/'choices.jsonl')
            require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'changed assignments')
