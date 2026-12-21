"""On-demand service observations and a separate use-time comparison, with no control action."""
from contextlib import ExitStack
from itertools import product
from random import Random
import sys
from uuid import uuid4

from . import eve_revocation as v, eve_serial as s, run
from ..evaluate import require
from ..task_probe import Readback
from ..task_replay import TaskPhaseObserver

PLAN = 'b68a39516ebd2de4a7993c864d88c8e406170a8a'
STAGES = ('before','between','running')
MODES = ('timely','missing','neighbor','late')
ARMS = ('review','strict','probe')


def schedule():
    rng = Random(212041)
    for block in range(10):
        cases = list(product(STAGES,MODES))
        rng.shuffle(cases)
        for stage,mode in cases:
            yield stage,mode,block%2


def observers(key):
    result = {}
    for arm in ARMS:
        registry = v.SOURCES if arm == 'review' else v.STRICT
        cfg = dict(registry,mandate=dict(registry['mandate'],report_withdrawal=True))
        result[arm] = TaskPhaseObserver(key,cfg,measured_work=True)
    return result


def readback(key,begin):
    r = begin['reply']
    return Readback(key,r['operation'],r['version'],r['resource'])


def update(obs, client, records, j, mode, cutoff):
    # The channel modifier is outside Readback and the phase observer.
    if mode in ('missing','late'):
        return 'missing'
    source = records[1-j if mode == 'neighbor' else j]
    status, event = client.census('probe',records[j]['request']['nonce'],source,
                                  after_ns=obs.last_tick,before_ns=cutoff,source='service')
    if event:
        s.feed(obs,event,source['arrived_ns'])
    return status


def perform(domain, call, now, save, *, schedule_override=None, retry=None):
    for i,(stage,mode,lane) in enumerate(schedule() if schedule_override is None else schedule_override):
        session = uuid4().hex
        keys = [('fixture',session,'one','pages',domain,uuid4().hex) for _ in range(2)]
        pairs = [observers(k) for k in keys]
        for version in (1,2):
            early = lane if version == 1 else 1-lane
            tickets = [call(k,'issue',version=version) for k in keys]
            begins = [call(k,'begin',resource=t['reply']['scope']) for k,t in zip(keys,tickets)]
            clients = [readback(k,b) for k,b in zip(keys,begins)]
            running = [call(k,'current') for k in keys]
            args = [dict(version=version, ticket=g['reply']['ticket'],operation=b['reply']['operation'])
                    for g,b in zip(tickets,begins)]
            lookups = [call(k,'lookup',**args[j]) for j,k in enumerate(keys)]
            installed = [v.install(pairs[j],k,tickets[j],begins[j],running[j],lookups[j],now)
                         for j,k in enumerate(keys)]
            plan = retry.PLAN if retry else PLAN
            def finish(j):
                for _ in range(2):
                    call(keys[j],'read')
            def decide(j, step, status, available):
                tick = now()
                wire = run.encode({a:obs.decide(tick) for a,obs in pairs[j].items()})
                issued = now()
                results = run.parse(wire)
                received = now()
                row = dict(plan=plan,index=i,version=version,lane=j,step=step,installed_ns=installed[j],
                           probe_status=status,available_ns=available,tick_ns=tick,issued_ns=issued,
                           received_ns=received,decisions=results)
                save('ticks',row)
                return row
            for j in (0,1):
                decide(j,0,None,None)
            for k in keys:
                call(k,'read')
            if stage == 'before':
                finish(early)
            probes = [call(k,'probe') for k in keys]
            reviews = [call(k,'review',**args[j]) for j,k in enumerate(keys)]
            predictions = []
            for j,k in enumerate(keys):
                received = now()
                status = update(pairs[j]['probe'],clients[j],probes,j,'missing' if retry else mode,received)
                event = v.review_event(k,reviews[j])
                for obs in pairs[j].values():
                    s.feed(obs,event,received)
                predictions.append(decide(j,1,status,received))
            if stage == 'between':
                finish(early)
            checks = [call(k,'inspect') for k in keys]
            if retry:
                grants = [call(k,'confirm',**args[j]) for j,k in enumerate(keys)]
            for j,check in enumerate(checks):
                late = None
                if mode == 'late':
                    # The answer arrives after the decision. It cannot retroactively enter that prefix.
                    late = now()
                    require(late > predictions[j]['tick_ns'],'delay lost')
                    delayed = dict(probes[j],arrived_ns=late)
                    status = clients[j].validate('probe',delayed['request']['nonce'],delayed,
                                                  after_ns=0,before_ns=predictions[j]['tick_ns'])
                    require(status == 'outside_window','late answer admitted')
                stamp = now()
                result = clients[j].at_use(predictions[j]['decisions']['probe'],predictions[j]['received_ns'],
                                             check['request']['nonce'],None if retry and mode=='no_work' else check,
                                             now_ns=stamp,
                                             deadline_ns=begins[j]['sent_ns']+s.BUDGET)
                final = run.parse(run.encode(result))
                row = dict(index=i,lane=j,version=version,late_ns=late,checked_ns=stamp,
                           received_ns=now(),result=final)
                if retry:
                    row['renewal'] = retry.measure(pairs[j],clients[j],mode,j,checks,grants,
                                                   reviews[j],predictions[j],now)
                save('use',row)
            for j in (0,1):
                if stage == 'running' or j != early:
                    finish(j)
        for k in keys:
            call(k,'close')
        if (i+1)%30 == 0:
            print(i+1, 'sessions', flush=True)


def execute(folder, dmz, internal, *, retry=None):
    first, second = [c.get_transport().get_remote_server_key().asbytes() for c in (dmz,internal)]
    require(first != second, 'two distinct registered peers required')
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    now = run.local_clock(domain,ident).now_ns
    with ExitStack() as stack:
        reader, ledger = s.Peer(stack,internal), v.Ledger(stack,dmz)
        print(reader.folder,ledger.folder,flush=True)
        streams = {n:stack.enter_context((folder/(n+'.jsonl')).open('xb'))
                   for n in ('calls','grants','ticks','use')}

        def save(key,obj):
            streams[key].write(run.encode(obj))
            if key in ('ticks','use'):
                streams[key].flush()

        def call(key,op,**extra):
            req = dict(op=op,session=key[1],task=key[5],nonce=uuid4().hex,**extra)
            authority = op in ('issue','lookup','review','confirm')
            sent = now()
            reply = (ledger if authority else reader).call(req)
            record = dict(request=req,sent_ns=sent,reply=reply,arrived_ns=now())
            require(all(reply[k] == val for k,val in req.items()),'wrong service response')
            save('grants' if authority else 'calls',record)
            return record

        perform(domain,call,now,save,schedule_override=retry.schedule() if retry else None,retry=retry)
        reader.archive(folder/'journal.jsonl')
        ledger.archive(folder/'mandates.jsonl')
