"""Passive measurements of changing permissions, separate from attack intent."""
from contextlib import ExitStack
from random import Random
import sys
from uuid import uuid4

from . import eve_mandate as m, eve_serial as s, run
from ..evaluate import require
from ..task_mandate import GRANT, CHECK, REVIEW
from ..task_replay import TaskPhaseObserver

PLAN = '02bf36b271d0f0ce6f0a495bcc79ff17a4c31c09'
SOURCES = dict(m.SOURCES, mandate=dict(kinds=[GRANT, CHECK, REVIEW], max_age_ns=s.TTL))
RENEW_PLAN = 'e6c5cc263dce97590269d6ca469a7c640d3bcfb3'
STRICT = dict(SOURCES, mandate=dict(SOURCES['mandate'], renew_each_tick=True))
DELIVERY = {'both': (True, True), 'queue': (True, False),
            'review': (False, True), 'neither': (False, False)}


def schedule():
    rng = Random(212011)
    for _ in range(10):
        cases = list(m.CASES)
        rng.shuffle(cases)
        yield from cases


def pair(key):
    return {arm: TaskPhaseObserver(key, registry, measured_work=True)
            for arm, registry in [('original',m.SOURCES), ('reviewed',SOURCES)]}


def renewal_schedule():
    rng = Random(212022)
    for _ in range(10):
        cases = list(DELIVERY)
        rng.shuffle(cases)
        yield from cases


def renewal_pair(key):
    return {arm: TaskPhaseObserver(key, registry, measured_work=True)
            for arm, registry in [('reviewed', SOURCES), ('strict', STRICT)]}


def install(pair, key, grant, begin, running, lookup, now):
    event = m.entitlement(key, lookup)
    at = m.install(pair, key, grant, begin, running, now)
    for obs in pair.values():
        s.feed(obs, event, at)
    return at


def updated(pair, key, first_read):
    for obs in pair.values():
        s.feed(obs, s.census(key, first_read), first_read['arrived_ns'])


def review_event(key, record):
    r = record['reply']
    return dict(evidence_id=r['nonce'], source_id='mandate', body=dict(
        run.binding_fields(key), kind=REVIEW, source_id='mandate', asof_ns=record['sent_ns'],
        operation_version=r['version'], ticket=r['ticket'], resource_kind=r['scope'],
        operation_id=r['operation'], revoked=r['revoked']))


def collect(folder, reader, ledger, *, plan=None, renewal=False):
    if renewal:
        require(plan is None, 'fixed renewal schedule required')
        plan = renewal_schedule()
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + boot
    now = run.local_clock(domain, boot).now_ns
    folder.mkdir(exist_ok=False)
    with (folder / 'calls.jsonl').open('xb') as calls, (folder / 'grants.jsonl').open('xb') as grants, (
            folder / 'ticks.jsonl').open('xb') as ticks:
        def call(key, op, **extra):
            req = dict(op=op, session=key[1], task=key[5], nonce=uuid4().hex, **extra)
            authority = op in ('issue','lookup','review')
            sent = now()
            reply = (ledger if authority else reader).call(req)
            record = dict(request=req, sent_ns=sent, reply=reply, arrived_ns=now())
            require(all(reply[k] == v for k,v in req.items()), 'wrong service response')
            (grants if authority else calls).write(run.encode(record))
            return record

        for i, case in enumerate(schedule() if plan is None else plan):
            session = uuid4().hex
            keys = [('fixture', session, 'one', 'pages', domain, uuid4().hex) for _ in range(2)]
            pairs = [renewal_pair(key) if renewal else pair(key) for key in keys]
            for version in (1, 2):
                tickets = [call(k, 'issue', version=version) for k in keys]
                starts = [call(k, 'begin', resource=tickets[j]['reply']['scope']) for j,k in enumerate(keys)]
                running = [call(k, 'current') for k in keys]
                args = [dict(version=version, ticket=g['reply']['ticket'], operation=b['reply']['operation'])
                        for g,b in zip(tickets,starts,strict=True)]
                checks = [call(k, 'lookup', **args[j]) for j,k in enumerate(keys)]
                installed = [install(pairs[j], key, tickets[j], starts[j], running[j], checks[j], now)
                             for j,key in enumerate(keys)]
                for step in (0,1,2):
                    if step == 1:
                        if not renewal or DELIVERY[case][0]:
                            for j,key in enumerate(keys):
                                updated(pairs[j], key, reads[j])
                        reviews = [call(k, 'review', **args[j]) for j,k in enumerate(keys)]
                    for j,key in enumerate(keys):
                        arrival = None
                        if renewal and step == 1 and DELIVERY[case][1]:
                            event = review_event(key, reviews[j])
                            arrival = now()
                            for observer in pairs[j].values():
                                s.feed(observer, event, arrival)
                        elif not renewal and step and m.ready(case, step-1):
                            event = review_event(key, reviews[1-j if case == 'neighbor' else j])
                            arrival = now()
                            s.feed(pairs[j]['reviewed'], event, arrival)
                        tick = now()
                        wire = run.encode({arm: obs.decide(tick) for arm, obs in pairs[j].items()})
                        issued = now()
                        decisions = run.parse(wire)
                        received = now()
                        ticks.write(run.encode(dict(plan=RENEW_PLAN if renewal else PLAN,
                                                    index=i, lane=j, version=version, step=step,
                                                    installed_ns=installed[j], available_ns=arrival,
                                                    tick_ns=tick, issued_ns=issued, received_ns=received,
                                                    decisions=decisions)))
                    ticks.flush()
                    reads = [call(k, 'read') for k in keys]
            for key in keys:
                call(key, 'close')
            for stream in (calls, grants):
                stream.flush()
            if (i+1) % 10 == 0:
                print(i+1, 'sessions', flush=True)


class Ledger(m.Ledger):
    script_name = 'eve_revocation_peer.py'


def execute(folder, dmz, internal, *, renewal=False):
    first, second = [c.get_transport().get_remote_server_key().asbytes() for c in (dmz, internal)]
    require(first != second, 'two distinct registered peers required')
    with ExitStack() as stack:
        reader, ledger = s.Peer(stack, internal), Ledger(stack, dmz)
        print(reader.folder, ledger.folder, flush=True)
        collect(folder, reader, ledger, renewal=renewal)
        reader.archive(folder / 'journal.jsonl')
        ledger.archive(folder / 'mandates.jsonl')
