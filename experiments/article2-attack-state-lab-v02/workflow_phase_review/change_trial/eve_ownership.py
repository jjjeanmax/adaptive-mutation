"""Passive two-task binding trial. Distort only the adapter view, never the service journal."""
from contextlib import ExitStack
from itertools import product
from random import Random
import sys
from types import SimpleNamespace
from uuid import uuid4

from . import eve_serial as s, run
from ..evaluate import require
from ..task_refresh import TaskRefresh
from ..task_ownership import OperationOwners
from ..task_receiver import decision_digest

PLAN = 'dfe9faf0110585068bf2239e26f607753f7e9006'
MODES = ('healthy','duplicate','swap','missing')
ARMS = ('local','registry','direct')
PERIOD = 100 * run.MS


def schedule():
    rng = Random(221201)
    for block in range(8):
        cases = list(product(MODES, ('directory','file')))
        rng.shuffle(cases)
        for mode, resource in cases:
            yield mode, resource, block % 2


def adapt(record, token):
    return dict(record, reply=dict(record['reply'],operation=token))


def collect(domain, now, call, uid, save, wait, plan, *, recovery=None):
    clock = SimpleNamespace(domain=domain,now_ns=now)
    for i,(mode,first,side,*role) in enumerate(plan):
        session = uid()
        keys = [('fixture',session,'one','pages',domain,uid()) for _ in range(2)]
        registry = OperationOwners()
        origin = now()
        owners, observers = [], []
        for key in keys:
            cfg = dict(run.binding_fields(key),sources=s.SERIAL,origin_ns=origin,period_ns=PERIOD,tick_count=2)
            reader = SimpleNamespace(domain=domain,now_ns=lambda: clock.now_ns())
            owners.append([TaskRefresh(cfg,reader,operation_owners=r) for r in (None,registry)])
            observers.append(s.TaskPhaseObserver(key,s.SERIAL,measured_work=True))
        for v in (1,2):
            resource = first if v==1 else ('directory' if first=='file' else 'file')
            lane = (side+v-1)%2
            starts = [call(k,'begin',resource=resource) for k in keys]
            tokens = [x['reply']['operation'] for x in starts]
            if mode in ('duplicate','duplicate_end'):
                tokens[1-lane] = tokens[lane]
            elif mode=='swap':
                tokens.reverse()
            ordinary = (role[0]+v-1)%2 if role else (lane + (i // 16)) % 2
            phases = ['q0' if j==ordinary else ('q3' if resource=='directory' else 'q5') for j in range(2)]
            # Reserve nonces before issuing the current requests. The same
            # identity can fail in all local views when the adapter is wrong.
            nonces = [uid(),uid()]
            batches = []
            for j,k in enumerate(keys):
                token = tokens[j]
                def assertions(stamp):
                    return s.assertions(k,token,v,stamp,phases[j],'healthy')
                refs = [e['evidence_id'] for e in assertions(0)] + [nonces[j],run.digest(run.encode([nonces[j],'census']))]
                # Sample the adapter's single lifecycle boundary for both
                # paths. The subsequent receipt times are sampled separately.
                stamp = now()
                clock.now_ns = lambda: stamp
                try:
                    for owner in owners[j]:
                        owner.advance(refs,operation_id=token)
                finally:
                    clock.now_ns = now
                events = assertions(stamp)
                for owner in owners[j]:
                    owner.bind_assignment(events[-1]['body'],events[-1]['evidence_id'])
                batches.append(events)
            current = [call(k,'current',nonce=nonces[j]) for j,k in enumerate(keys)]
            for j,k in enumerate(keys):
                q = adapt(current[j],tokens[j])
                snapshot = s.census(k,q)
                snapshot['evidence_id'] = run.digest(run.encode([nonces[j],'census']))
                execution = s.current(k,q)
                for owner in owners[j]:
                    owner.observe_execution(**execution)
                at = now()
                for event in [*batches[j],snapshot,execution]:
                    s.feed(observers[j],event,at)
            tick = origin+v*PERIOD
            wait(tick)
            require(now() >= tick,'clock did not reach cutoff')
            admissions = []
            for j,k in enumerate(keys):
                wire = run.encode(observers[j].decide(tick))
                issued = now()
                raw = run.parse(wire)
                row = dict(raw,type='decision',issued_ns=issued,observer_profile=run.WORK_VERSION)
                receipt = dict(run.binding_fields(k),receiver_clock_domain=domain,tick_ns=tick,
                               received_ns=now(),decision_sha256=decision_digest(row),
                               observed_phase_sets=dict(context=row['context_only_phases'],combined=row['phases']))
                # All three checks see one delivered pair, including its original times.
                admissions.append((row,receipt))
            for j,(row,receipt) in enumerate(admissions):
                for owner in owners[j]:
                    owner.accept(row,receipt)
            probes = [uid(),uid()]
            inspections = [call(k,'inspect',nonce=probes[j]) for j,k in enumerate(keys)]
            for j,k in enumerate(keys):
                direct = inspections[j]
                first_owner,shared = owners[j]
                checks = dict(local=first_owner.inspect(),registry=shared.inspect(),
                              direct=shared.inspect_with_readback(resource,probes[j],
                                      None if mode in ('missing','both_missing','early','neighbor') else direct))
                payload = run.parse(run.encode(checks))
                save('ticks',dict(index=i,lane=j,version=v,tick_ns=tick,token=tokens[j],
                                  row=admissions[j][0],receipt=admissions[j][1],results=payload,returned_ns=now()))
            if recovery:
                recovery(mode,lane,keys,owners,resource,uid,call,now,save,i,v,**(
                    dict(tokens=tokens, cutoff=tick+PERIOD) if role else {}))
                continue
            for _ in range(3):
                for key in keys:
                    call(key,'read')
        for k in keys:
            call(k,'close')


def execute(folder, internal, *, plan=None, recovery=None):
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+ident
    timer = run.local_clock(domain,ident).now_ns
    folder.mkdir(exist_ok=False)
    with ExitStack() as stack:
        service = s.Peer(stack,internal)
        streams = {n:stack.enter_context((folder/(n+'.jsonl')).open('xb'))
                   for n in (('calls','ticks','repeat') if recovery else ('calls','ticks'))}
        times,ids = [],[]
        def now():
            times.append(timer())
            return times[-1]
        def uid():
            ids.append(uuid4().hex)
            return ids[-1]
        def save(name,row):
            streams[name].write(run.encode(row))
        def call(key,op,nonce=None,**extra):
            req = dict(op=op,session=key[1],task=key[5],nonce=nonce or uid(),**extra)
            sent = now()
            reply = service.call(req)
            record = dict(request=req,sent_ns=sent,reply=reply,arrived_ns=now())
            require(all(reply[k]==v for k,v in req.items()),'unmatched service reply')
            save('calls',record)
            return record
        collect(domain,now,call,uid,save,lambda tick:run.wait_until(timer,tick),
                schedule() if plan is None else plan,recovery=recovery.repeat if recovery else None)
        service.archive(folder/'journal.jsonl')
        with (folder/'clock.json').open('xb') as f:
            f.write(run.encode(dict(plan=recovery.PLAN if recovery else PLAN,domain=domain,times=times,ids=ids)))
