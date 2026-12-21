"""One local decision clock, three isolated fixture processes. No control actions."""
from contextlib import ExitStack
import os
import sys
from uuid import uuid4

from . import eve_blind as blind, eve_mandate as m, eve_output_policy as output, eve_serial as s, run
from ..evaluate import require
from ..task_assignment import EXECUTION, OPERATION, make_registration
from ..task_replay import TaskPhaseObserver
from ..task_service import CONTEXTS, REQUEST, RESULT, MAP


PLAN = 'bb8e8d75078738589667c4a376fbcba384bbabbe'
ARMS = ('paired', 'unattributed', 'missing', 'neighbor', 'inverted')
SOURCES = {name:dict(kinds=kinds, max_age_ns=s.TTL) for name, kinds in
           [('scope',sorted(CONTEXTS)), ('owner',[OPERATION]), ('runtime',[EXECUTION]),
            ('caller',[REQUEST]), ('service',[RESULT]), ('boundaries',[MAP])]}
CHANNELS = ('origin','target','zones')


class Origin(blind.Consumer):
    sessions = 6**4
    script_name = 'eve_service_origin.py'


class Target(m.Ledger):
    script_name = 'eve_service_target.py'


class Boundaries(m.Ledger):
    script_name = 'eve_service_zones.py'


def binding(job, lane, clock):
    return ('participant', job['session'], 'first', 'common', clock, job['tasks'][lane])


def setup(job, clock):
    return [{arm:TaskPhaseObserver(binding(job, lane, clock), SOURCES, measured_work=True)
             for arm in ARMS} for lane in (0, 1)]


def update(observer, arm, current, other, start, stamp):
    """The cut is the coordinator's current view of an open, immutable one-call operation."""
    key = run.binding_fields(observer.key)
    origin, target, zones = current
    op, v = origin['operation'], origin['version']
    require(all(x['operation']==op and x['session']==observer.key[1] and x['task']==observer.key[5]
                and x['version']==v for x in current), 'crossed operation')
    def event(source, kind, when, **fields):
        body = dict(key, source_id=source, kind=kind, asof_ns=when, **fields)
        return dict(body=body, source_id=source, evidence_id=run.digest(run.encode([op, source])))

    if arm == 'unattributed':
        scope = 'session_incident_notice'
    else:
        scope = ('incident_exclusive_task' if origin['incident'] != (arm=='inverted')
                 else 'benign_exclusive_task')
    fact = event('scope', scope, start)
    registration = make_registration(key, op, v, start, [fact])
    for item in (fact, registration):
        s.feed(observer, item, stamp)
    ref = dict(operation_id=op, operation_version=v)
    s.feed(observer, event('runtime', EXECUTION, stamp, **ref), stamp)
    for source, kind, items in [('caller',REQUEST,[origin['request']]),
                                ('service',RESULT,[(other[1] if arm=='neighbor' else target)['result']]),
                                ('boundaries',MAP,zones['entries'])]:
        if arm != 'missing' or kind != RESULT:
            s.feed(observer, event(source, kind, stamp, **ref, complete=True, items=items), stamp)


def report(row):
    return {k:row.get(k) for k in ('phases','context_only_phases','service_status','reason','valid_until_ns',
                                  'work_evidence_used','evidence_ids')}


def collect(jobs, domain, peers, logs, now):
    def call(peer, identity, **extra):
        req = dict(identity, nonce=uuid4().hex, **extra)
        start = now()
        reply = peers[peer].call(req)
        arrived = now()
        require(all(reply[k]==v for k,v in req.items()), 'mismatched transaction')
        logs['calls'].write(run.encode(dict(peer=peer,request=req,reply=reply,sent_ns=start,arrived_ns=arrived)))
        return reply

    for job in jobs:
        observers = setup(job, domain)
        for version in (1, 2):
            keys = [dict(session=job['session'], task=t, version=version, operation=uuid4().hex)
                    for t in job['tasks']]
            start = now()
            sources = [call('origin', key) for key in keys]
            targets = [call('target', key, request=origin['request']) for key,origin in zip(keys, sources)]
            maps = [call('zones', key) for key in keys]
            records = list(zip(sources, targets, maps))
            stamp = now()
            for lane, group in enumerate(observers):
                for arm, observer in group.items():
                    update(observer, arm, records[lane], records[1-lane], start, stamp)
            tick = now()
            for key, group in zip(keys, observers):
                for arm, observer in group.items():
                    wire = run.encode(report(observer.decide(tick)))
                    issued = now()
                    prediction = run.parse(wire)
                    received = now()
                    logs['predictions'].write(run.encode(dict(key, arm=arm, start_ns=start, cut_ns=stamp,
                        tick_ns=tick, issued_ns=issued, received_ns=received, prediction=prediction)))
            logs['close'].write(run.encode(dict(operations=[k['operation'] for k in keys], closed_ns=now())))


def execute(folder, dmz, internal, receiver):
    clients = (dmz, internal, receiver)
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in clients}) == 3,
            'three distinct registered guests required')
    folder.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain, boot).now_ns
    with ExitStack() as stack:
        peers = {channel:cls(stack,client) for channel,cls,client in
                 zip(CHANNELS,(Origin,Target,Boundaries),clients)}
        jobs, pin = peers['origin'].public()
        require(len(jobs)==Origin.sessions and all(set(job)=={'session','tasks'} and len(job['tasks'])==2
                                                    for job in jobs), 'incorrect public roster')
        (folder/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=PLAN,domain=domain)))
        print('committed',pin[:12],flush=True)
        with ExitStack() as files:
            logs = {k:files.enter_context((folder/(k+'.jsonl')).open('xb')) for k in ('calls','predictions','close')}
            collect(jobs,domain,peers,logs,now)
            for stream in logs.values():
                stream.flush()
                os.fsync(stream.fileno())
        pins = {k:run.digest((folder/(k+'.jsonl')).read_bytes()) for k in logs}
        (folder/'frozen.json').write_bytes(run.encode(dict(pins=pins, frozen_ns=now())))
        print('frozen',pins['predictions'][:12],flush=True)
        for channel, peer in peers.items():
            peer.archive(folder/(channel+'.jsonl'))
        output.copy(peers['origin'],'truth',folder/'truth.jsonl')
        require(run.digest((folder/'truth.jsonl').read_bytes())==pin,'changed assignments')
