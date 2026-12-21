"""Evaluate observable product use. Only the fixture's third delivery is controlled."""
from contextlib import ExitStack
from itertools import product
from string import ascii_lowercase
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_serial as s, run
from ..evaluate import require
from ..task_recipient import decide, last_part


PLAN = 'd3af5e578f830e4255b931a5ec7af046bffadef5'
ARMS = ('open','count','deviation','filter')
BLOCKS = dict(zip(ascii_lowercase,product((4,16),(False,True),('early','deferred','reused'))))


class Source(blind.Consumer):
    sessions = 81
    script_name = 'eve_use_source.py'


class Sink(blind.m.Ledger):
    script_name = 'eve_use_sink.py'


def perform(jobs, config, call, register, now, save):
    width, mirror, mode = config
    blind.enroll(jobs,81)
    for job in jobs:
        keys = [dict(session=job['session'],task=t) for t in job['tasks']]
        for version in (1,2):
            opened = [call('reader',dict(k,op='begin',resource='file')) for k in keys]
            ids = [dict(k,version=version,operation=r['reply']['operation'],resource='file')
                   for r,k in zip(opened,keys)]
            grants = [register(i,width,mirror) for i in ids]
            estimates, prefixes = [], [[],[]]
            for part in (1,2,3):
                for lane, key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    identity, grant = ids[lane], grants[lane]
                    require(all(r[k]==v for k,v in identity.items()) and r['parts']==part, 'crossed reads')
                    raw = bytes.fromhex(r['data'])
                    require(raw==bytes(range((part-1)*64,part*64)) and r['sha256']==run.digest(raw),
                            'source bytes differ')
                    common = dict(identity,slot=grant['slot'],part=part)
                    order = dict(common,primary=grant['primary'],second=grant['second'],
                                 data=r['data'],width=width,mirror=mirror,mode=mode)
                    pairs = call('source',order)['reply']['products']
                    for arm in ARMS:
                        sent = pairs if part<3 else last_part(arm,estimates[lane],raw,pairs,grant)
                        receipt = call(arm,dict(common,products=sent))
                        if arm=='open' and part<3:
                            prefixes[lane].append((read,receipt))
                    if part==2:
                        tick = now()
                        wire = run.encode(decide(identity,grant,prefixes[lane],tick,s.TTL))
                        issued = now()
                        answer = run.parse(wire)
                        received = now()
                        estimates.append(answer)
                        save(dict(identity,estimate=answer,start_ns=opened[lane]['sent_ns'],
                                  tick_ns=tick,issued_ns=issued,received_ns=received))
        for key in keys:
            call('reader',dict(key,op='close'))


def echo(peer,req,answer):
    private = ('data','mode','primary','second','width','mirror') if peer=='source' else ()
    return all(answer[k]==v for k,v in req.items() if k not in private)


def copy(peer, name, dest):
    with peer.sftp.file(peer.folder+'/'+name+'.jsonl','rb') as raw:
        dest.write_bytes(raw.read())


def execute(folder, dmz, internal, receiver):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in
                 (dmz,internal,receiver)})==3, 'guests must differ')
    folder.mkdir(exist_ok=False)
    for letter, config in BLOCKS.items():
        dest = folder/letter
        dest.mkdir()
        begin = uuid4().hex
        domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+begin
        timer = run.local_clock(domain,begin).now_ns
        with ExitStack() as stack:
            peers = dict(reader=s.Peer(stack,internal),source=Source(stack,dmz))
            peers.update({arm:Sink(stack,receiver) for arm in ARMS})
            jobs, pin = peers['source'].public()
            (dest/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=PLAN,
                                                          domain=domain,config=list(config))))
            print(letter,'committed',pin[:12],flush=True)
            files = ('calls','grants','predictions')
            with ExitStack() as output:
                logs = {k:output.enter_context((dest/(k+'.jsonl')).open('xb')) for k in files}

                def register(identity, width, mirror):
                    row = dict(identity,width=width,mirror=mirror,primary=uuid4().hex,second=uuid4().hex,
                               slot=uuid4().hex,registered_ns=timer())
                    logs['grants'].write(run.encode(row))
                    return row

                def call(peer,req):
                    req = dict(req,nonce=uuid4().hex)
                    sent = timer()
                    answer = peers[peer].call(req)
                    row = dict(peer=peer,request=req,reply=answer,sent_ns=sent,arrived_ns=timer())
                    require(echo(peer,req,answer),'request mismatch')
                    logs['calls'].write(run.encode(row))
                    return row

                def save(p):
                    logs['predictions'].write(run.encode(p))
                    logs['predictions'].flush()

                perform(jobs,config,call,register,timer,save)
            pins = {k:run.digest((dest/(k+'.jsonl')).read_bytes()) for k in files}
            (dest/'frozen.json').write_bytes(run.encode(dict(frozen_ns=timer(),pins=pins)))
            print(letter,'frozen',pins['predictions'][:12],flush=True)
            for name, peer in peers.items():
                peer.archive(dest/(name+'.jsonl'))
                if name in ARMS:
                    copy(peer,'final',dest/(name+'_final.jsonl'))
            copy(peers['source'],'truth',dest/'truth.jsonl')
            require(run.digest((dest/'truth.jsonl').read_bytes())==pin,'assignment changed')
