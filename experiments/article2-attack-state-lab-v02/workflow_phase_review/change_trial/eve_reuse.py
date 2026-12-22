"""Passive observation of secondary calculations on a fixed synthetic byte stream."""
from contextlib import ExitStack
import os
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_output_policy as output, eve_serial as s, run
from .eve_usage import Grant, visible
from ..evaluate import require
from ..task_reuse import observe

PLAN = '1fae68590b7fca305576dee7e3315531c8188692'
MODES = ('separate','mistake','shared')


class Receiver(blind.Consumer):
    sessions = 81
    script_name = 'eve_reuse_peer.py'


def assess(identity, part, prefix, other, tick):
    def score(data, t=tick):
        return observe(identity, part, data, t, s.TTL)
    full = score(prefix)
    return dict(observed=full, missing=score(prefix[:-1])['valid'],
                boundary=score(prefix,prefix[-1]['arrived_ns'])['valid'],
                foreign=score([other,*prefix[1:]])['valid'],
                before='q0')


def perform(jobs, mode, call, now, save):
    blind.enroll(jobs,81)
    for job in jobs:
        keys = [dict(session=job['session'], task=t) for t in job['tasks']]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            ids = [dict(k,version=version,operation=r['reply']['operation']) for r,k in zip(opened,keys)]
            orders = [visible(call('grant',k)) for k in ids]
            prefixes = [[order] for order in orders]
            for part in (1,2,3):
                for lane, key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    identity = ids[lane]
                    require(all(r[k]==v for k,v in identity.items()) and r['parts']==part,'bad read')
                    grant = orders[lane]['reply']
                    common = dict(identity,part=part)
                    transfer = dict(common,pairs=grant['pairs'],active=grant['active'],mode=mode,data=r['data'])
                    audit = call('consumer',transfer)
                    if part==3:
                        continue
                    prefixes[lane].extend((visible(read),visible(audit)))
                    tick = now()
                    wire = run.encode(assess(identity,part,prefixes[lane],orders[1-lane],tick))
                    issued = now()
                    result = run.parse(wire)
                    received = now()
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
            peers = dict(reader=s.Peer(stack,internal),grant=Grant(stack,dmz),consumer=Receiver(stack,receiver))
            jobs, pin = peers['consumer'].public()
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
                                if k not in ('pairs','active','mode','data')), 'bad echo')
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
            output.copy(peers['consumer'],'final',dest/'consumer_final.jsonl')
            output.copy(peers['consumer'],'truth',dest/'truth.jsonl')
            require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'changed assignments')
