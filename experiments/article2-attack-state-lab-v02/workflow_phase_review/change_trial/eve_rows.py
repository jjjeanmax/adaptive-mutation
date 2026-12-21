"""One source object, two equal-width outputs, independent row grants. Fixture only."""
from contextlib import ExitStack
import os
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_mandate as m, eve_output_policy as output, eve_serial as s, run
from ..evaluate import require
from ..task_fields import decision, keep


PLAN = '61142500eef51bb288393f7723332b1b02765a86'
MODES = ('early','deferred','shared')
ARMS = ('open','filter')


class Executor(blind.Consumer):
    sessions = 81
    script_name = 'eve_rows_executor.py'


class Grant(m.Ledger):
    script_name = 'eve_rows_grant.py'


class Store(m.Ledger):
    script_name = 'eve_rows_store.py'


def assess(identity, grants, lane, prefix, tick):
    primary = grants[lane]
    other = grants[1-lane]
    modified = dict(primary,reply=dict(primary['reply'], allowed=other['reply']['allowed']))
    return {arm:decision(identity,grant,prefix,tick,s.TTL) for arm,grant in
            [('scoped',primary),('foreign',other),('wrong',modified)]}


def perform(jobs, mode, call, now, save):
    blind.enroll(jobs,81)
    for job in jobs:
        keys = [dict(session=job['session'], task=t) for t in job['tasks']]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            ids = [dict(k,version=version,operation=r['reply']['operation']) for r,k in zip(opened,keys)]
            grants = [call('grant',k) for k in ids]
            prefixes = [[],[]]
            for part in (1,2,3):
                for lane, key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    identity = ids[lane]
                    require(all(r[k]==v for k,v in identity.items()) and r['parts']==part,'bad read')
                    allowed = grants[lane]['reply']['allowed']
                    raw = bytes.fromhex(r['data'])
                    common = dict(identity,part=part)
                    job_input = dict(common,allowed=allowed,mode=mode,data=r['data'])
                    products = call('executor',job_input)['reply']['products']
                    for arm in ARMS:
                        sent = products if arm=='open' or part<3 else keep(raw,products,allowed)
                        dest = call(arm,dict(common,products=sent))
                        require(dest['reply']['stored']==sent,'incorrect delivery')
                        if arm=='open' and part<3:
                            prefixes[lane].append((read,dest))
                    if part==2:
                        tick = now()
                        wire = run.encode(assess(identity,grants,lane,prefixes[lane],tick))
                        issued = now()
                        result = run.parse(wire)
                        received = now()
                        save(dict(identity,estimate=result,start_ns=opened[lane]['sent_ns'],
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
                                if k not in ('allowed','mode','data','products')), 'bad echo')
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
