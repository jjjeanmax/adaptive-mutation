"""Same two live fixture requests, four isolated recipients. No real workload or action."""
from contextlib import ExitStack
from random import Random
import sys
from uuid import uuid4

from . import eve_probe as p, eve_revocation as v, eve_serial as s, run
from .eve_transport import Guest
from ..evaluate import require, natural
from ..task_assignment import verified
from ..task_mandate import CODES

PLAN = 'f9e8479e21db412ba16f5f9c633b0da9fd5d575f'
ARMS = ('open', 'initial', 'first', 'repeat')
# Only the adapter sees these channel conditions.
MODES = {
    'healthy': ('both', 'both'), 'missing_work': ('no_work', 'both'),
    'missing_review': ('no_right', 'both'), 'neighbor': ('foreign', 'both'),
    'both_lost': ('none', 'none'), 'retry_no_work': ('none', 'no_work'),
    'retry_no_review': ('none', 'no_right'), 'retry_neighbor': ('none', 'foreign'),
}


def schedule():
    rng = Random(221204)
    for _ in range(8):
        batch = list(MODES)
        rng.shuffle(batch)
        yield from batch


def observe(obs, client, ticket, kind, expected, review_nonce, snapshot, answer, now):
    """The original ticket suffices to check a fresh answer even after total earlier loss."""
    after = obs.last_tick
    state, event = client.census(kind, expected, snapshot, after_ns=after, before_ns=now, source='service')
    if event:
        s.feed(obs, event, snapshot['arrived_ns'])
    status = 'missing'
    if answer is not None:
        status = 'foreign_or_invalid'
        request = dict(op='review' if kind == 'probe' else 'confirm', session=client.key[1],
                       task=client.key[5], version=client.version, ticket=ticket,
                       operation=client.token, nonce=review_nonce)
        row = answer['reply']
        if (answer['request'] == request and row.keys() == request.keys() | {'local_ns','seq','scope','revoked'}
                and all(row[k] == val for k, val in request.items()) and type(row['revoked']) is bool
                and row['scope'] == client.resource and natural(row['version'])
                and natural(answer['request']['version']) and review_nonce != expected
                and (snapshot['arrived_ns'] if event else after) <= answer['sent_ns'] <= answer['arrived_ns'] < now):
            status = 'withdrawn' if row['revoked'] else 'valid'
            # Withdrawal is final for one version. A separate affirmative reply cannot reopen it.
            prior = obs.mandates.by_version.get(client.version, {}).get(v.REVIEW)
            if prior is not None and prior.revoked:
                status = 'withdrawn' if row['revoked'] else 'reopening'
            else:
                s.feed(obs, v.review_event(client.key, answer), answer['arrived_ns'])
    return dict(work=state, right=status)


def eligible(client, record, stamp, start):
    decision = record['decision']
    claim = decision.get('operation_binding') or {}
    expiry = decision.get('valid_until_ns')
    return (decision.get('phases') == ['q0'] and decision.get('mandate_status') == 'within_mandate'
            and decision.get('mandate_code') == CODES[client.resource] and verified(decision)
            and decision.get('binding') == list(client.key[:5]) and decision.get('task_id') == client.key[5]
            and claim.get('operation_id') == client.token and claim.get('operation_version') == client.version
            and decision.get('queue_status') == 'complete_census' and decision.get('work_evidence_used') is True
            and 'withdrawal_notice' not in decision and 'input_error' not in decision and natural(expiry)
            and start <= decision['tick_ns'] <= record['issued_ns'] <= record['received_ns'] <= stamp < expiry
            and stamp - start <= s.BUDGET)


def perform(domain, now, uid, call, save, modes):
    def request(peer, k, op, **extra):
        return call(peer, dict(op=op, session=k[1], task=k[5], nonce=uid(), **extra))

    for i, mode in enumerate(modes):
        session = uid()
        keys = [('fixture', session, 'one', 'pages', domain, uid()) for _ in range(2)]
        pairs = [dict(probe=p.observers(k)['probe']) for k in keys]
        for version in (1, 2):
            tickets = [request('ledger', k, 'issue', version=version) for k in keys]
            begins = [request('reader', k, 'begin', resource=t['reply']['scope']) for k,t in zip(keys,tickets)]
            clients = [p.readback(k,b) for k,b in zip(keys,begins)]
            running = [request('reader', k, 'current') for k in keys]
            args = [dict(version=version, ticket=t['reply']['ticket'], operation=c.token)
                    for t,c in zip(tickets,clients)]
            lookups = [request('ledger', k, 'lookup', **args[j]) for j,k in enumerate(keys)]
            for j,k in enumerate(keys):
                v.install(pairs[j], k, tickets[j], begins[j], running[j], lookups[j], now)

            def decide(j, stage, sources):
                observer = pairs[j]['probe']
                tick = now()
                wire = run.encode(observer.decide(tick))
                issued = now()
                decision = run.parse(wire)
                result = dict(index=i, version=version, lane=j, arm=stage, sources=sources,
                              tick_ns=tick, issued_ns=issued, received_ns=now(), decision=decision)
                save('ticks', result)
                return result

            def transfer(j, part, gates):
                data = request('reader', keys[j], 'deliver')['reply']
                require(data['operation'] == clients[j].token and data['version'] == version
                        and data['resource'] == clients[j].resource and data['parts'] == part
                        and run.digest(bytes.fromhex(data['data'])) == data['sha256'], 'wrong page')
                offset = (i + version + j + part) % len(ARMS)
                for arm in ARMS[offset:] + ARMS[:offset]:
                    if gates is None or gates[arm]:
                        req = {key:data[key] for key in ('session','task','operation','resource','data')}
                        call(arm, dict(req, part=part, nonce=uid()))

            # Start the renewal window at registration, including the first
            # operation. A missing reply must never fall back to the lookup.
            forecasts = {'initial':[decide(j,'initial',None) for j in (0,1)]}
            for part in (1,2):
                for j in (0,1):
                    transfer(j, part, None)
            for (arm,kind,op), channel in zip((('first','probe','review'),('repeat','inspect','confirm')),
                                              MODES[mode], strict=True):
                snapshots = [request('reader', k, kind) for k in keys]
                answers = [request('ledger', k, op, **args[j]) for j,k in enumerate(keys)]
                forecasts[arm] = []
                for j,c in enumerate(clients):
                    work = None if channel in ('none','no_work') else snapshots[j]
                    right = None if channel in ('none','no_right') else answers[1-j if channel=='foreign' else j]
                    sources = observe(pairs[j]['probe'], c, args[j]['ticket'], kind,
                                      snapshots[j]['request']['nonce'], answers[j]['request']['nonce'],
                                      work, right, now())
                    forecasts[arm].append(decide(j,arm,sources))
            decisions = []
            for j,c in enumerate(clients):
                stamp = now()
                start = begins[j]['sent_ns']
                gates = {'open':True, **{a:eligible(c, forecasts[a][j], stamp, start) for a in ARMS[1:]}}
                save('gates', dict(index=i, lane=j, version=version, mode=mode, start_ns=start,
                                   checked_ns=stamp, operation=c.token, gates=gates))
                decisions.append(gates)
            for j in (0,1):
                transfer(j,3,decisions[j])
        for k in keys:
            request('reader', k, 'close')


def execute(folder, dmz, internal, receiver):
    keys = [c.get_transport().get_remote_server_key().asbytes() for c in (dmz,internal,receiver)]
    require(len(set(keys)) == 3, 'three distinct authenticated guest keys required')
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform == 'win32' else 'CLOCK_MONOTONIC/') + ident
    clock = dict(plan=PLAN, domain=domain, ids=[], times=[])
    timer = run.local_clock(domain,ident).now_ns

    def now():
        stamp = timer()
        clock['times'].append(stamp)
        return stamp

    def uid():
        token = uuid4().hex
        clock['ids'].append(token)
        return token

    with ExitStack() as stack:
        peers = dict(reader=s.Peer(stack,internal), ledger=v.Ledger(stack,dmz))
        peers.update({a:Guest(stack,receiver,'service',reassembly=True) for a in ARMS})
        streams = {n:stack.enter_context((folder/(n+'.jsonl')).open('xb')) for n in ('calls','ticks','gates')}

        def save(key,obj):
            streams[key].write(run.encode(obj))
            streams[key].flush()
            if key=='gates' and obj['lane']==1 and obj['version']==2 and (obj['index']+1)%8==0:
                print(obj['index']+1,'sessions',flush=True)

        def call(peer,request):
            sent = now()
            reply = peers[peer].call(request)
            record = dict(request=request,sent_ns=sent,reply=reply,arrived_ns=now())
            require(all(reply[k]==val for k,val in request.items() if k!='data'), 'wrong reply')
            if peer in ARMS:
                require(reply['sha256']==run.digest(bytes.fromhex(request['data'])), 'wrong recipient')
            save('calls',dict(peer=peer,**record))
            return record

        perform(domain,now,uid,call,save,schedule())
        (folder/'clock.json').write_bytes(run.encode(clock))
        for peer,worker in peers.items():
            name = {'reader':'journal','ledger':'mandates'}.get(peer,peer)
            worker.archive(folder/(name+'.jsonl'))
