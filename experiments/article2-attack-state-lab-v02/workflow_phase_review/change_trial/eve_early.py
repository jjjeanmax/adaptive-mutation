"""Paired early completion, using the unmodified reader and grant authority."""
from contextlib import ExitStack
from random import Random
import sys
from uuid import uuid4

from . import eve_revocation as v, eve_serial as s, run
from ..evaluate import require

PLAN = 'e96e462344a7d0a58a85955cc74dcff3e9185dc4'


def schedule():
    rng = Random(212038)
    for _ in range(20):
        block = [(lane, visible) for lane in (0,1) for visible in (False,True)]
        rng.shuffle(block)
        yield from block


def snapshot(key, record):
    event = s.census(key, record)
    if record['reply']['parts'] == 3:
        event['body']['items'] = []
    return event


def perform(domain, call, now, record_tick):
    for i, (lane, visible) in enumerate(schedule()):
        session = uuid4().hex
        keys = [('fixture',session,'one','pages',domain,uuid4().hex) for _ in range(2)]
        pairs = [v.renewal_pair(key) for key in keys]
        for version in (1,2):
            early = lane if version == 1 else 1-lane
            other = 1-early
            grants = [call(k,'issue',version=version) for k in keys]
            begins = [call(k,'begin',resource=g['reply']['scope']) for k,g in zip(keys,grants)]
            execution = [call(k,'current') for k in keys]
            args = [dict(version=version, ticket=g['reply']['ticket'], operation=b['reply']['operation'])
                    for g,b in zip(grants,begins)]
            checks = [call(k,'lookup',**args[j]) for j,k in enumerate(keys)]
            installed = [v.install(pairs[j], k, grants[j], begins[j], execution[j], checks[j], now)
                         for j,k in enumerate(keys)]
            for step in (0,1):
                if step:
                    progress = [call(k,'read') for k in keys]
                    for _ in range(2):
                        progress[early] = call(keys[early],'read')
                    if visible:
                        for j,k in enumerate(keys):
                            for obs in pairs[j].values():
                                s.feed(obs,snapshot(k,progress[j]),progress[j]['arrived_ns'])
                    reviews = [call(k,'review',**args[j]) for j,k in enumerate(keys)]
                for j,k in enumerate(keys):
                    available = None
                    if step:
                        event = v.review_event(k,reviews[j])
                        available = now()
                        for obs in pairs[j].values():
                            s.feed(obs,event,available)
                    tick = now()
                    wire = run.encode({name:o.decide(tick) for name,o in pairs[j].items()})
                    issued = now()
                    results = run.parse(wire)
                    received = now()
                    record_tick(dict(plan=PLAN,index=i,version=version,lane=j,step=step,installed_ns=installed[j],
                                     available_ns=available,tick_ns=tick,issued_ns=issued,received_ns=received,
                                     decisions=results))
            for _ in range(2):
                call(keys[other],'read')
        for k in keys:
            call(k,'close')
        if (i+1)%20 == 0:
            print(i+1, 'sessions', flush=True)


def execute(folder, dmz, internal):
    first, second = [c.get_transport().get_remote_server_key().asbytes() for c in (dmz, internal)]
    require(first != second, 'two distinct registered peers required')
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain, ident).now_ns
    with ExitStack() as stack:
        reader, ledger = s.Peer(stack,internal), v.Ledger(stack,dmz)
        print(reader.folder,ledger.folder,flush=True)
        calls = stack.enter_context((folder/'calls.jsonl').open('xb'))
        grants = stack.enter_context((folder/'grants.jsonl').open('xb'))
        ticks = stack.enter_context((folder/'ticks.jsonl').open('xb'))

        def call(key, op, **extra):
            req = dict(op=op,session=key[1],task=key[5],nonce=uuid4().hex,**extra)
            authority = op in ('issue','lookup','review')
            sent = now()
            reply = (ledger if authority else reader).call(req)
            record = dict(request=req,sent_ns=sent,reply=reply,arrived_ns=now())
            require(all(reply[k] == val for k,val in req.items()), 'wrong service response')
            (grants if authority else calls).write(run.encode(record))
            return record

        perform(domain,call,now,lambda row:ticks.write(run.encode(row)))
        reader.archive(folder/'journal.jsonl')
        ledger.archive(folder/'mandates.jsonl')
