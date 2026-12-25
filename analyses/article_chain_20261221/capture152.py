"""Two-party previous-outcome corroboration. No role, phase or decision input."""
from collections import Counter, defaultdict
from contextlib import nullcontext
from itertools import count
from pathlib import Path
from random import Random
import sys

import capture147 as a
from capture147 import (engine, p, v, MODES, Switches, PreparedObserver, CompletedGroups,
                        bucket, check, digest, save, HERE, clock, Total)
from phase_request_corroborated import PairTotals

PRIOR = '77d4bd0998b661a16f4bdad9569b09dcd805cd11676e1d0e41a09feba39a11b2'
SEED = 152200
WIDTH = 200_000_000
AGE = 250_000_000
OPTIONS = ('both','client','wrong_service','wrong_client','wrong_both','partial',
           'late','misbound','silent')
UNCHANGED = ('wrong_service','wrong_client','misbound','silent')


def pins():
    return dict(a.pins(), **{f.name:digest(f) for f in
        (HERE/'PLAN152.md',Path(__file__),p.LAB/'phase_request_corroborated.py',
         HERE/'measure138.py',HERE/'capture147.py')})


def client_input(run):
    """Only time, identifiers and response status leave the client archive."""
    for c in run['clients']:
        kv = c['actual_response_binding']
        yield (round(c['time_s']*1e9),kv['request_id'],kv['prior_session_id'],
               kv['server_session_id'],c['status'])


def change(total):
    return total._replace(successes=total.successes+(1 if total.successes<len(total.keys) else -1))


class Client:
    """A separate collector with the admission registry, not the primary outcomes."""
    def __init__(self, client, lag):
        self.by_id = {}
        self.pending = defaultdict(dict)
        self.seals = set()
        self.delay = lag
        self.unknown = set()
        self.registry = {}
        self.rows = iter(sorted(client, key=lambda x:x[0]))
        self.next = next(self.rows, None)
        self.stats = Counter()

    def register(self, tick, requests):
        for svc, request, before, after in requests:
            w = bucket(str(svc),tick,WIDTH)
            check(request not in self.registry and w not in self.seals)
            self.registry[request] = (w,before,after,tick)
            self.pending[w][request] = None

    def ready(self, tick):
        while self.next is not None and self.next[0]<tick:
            at,k,before,after,status = self.next
            self.next = next(self.rows,None)
            check(type(status) is int and 100<=status<=599)
            if k not in self.registry:
                self.unknown.add(k)
                continue
            w,x,y,admitted = self.registry[k]
            if ((x,y)!=(before,after) or at<admitted or k in self.by_id or
                    k in self.unknown):
                self.stats['broken_key'] += 1
                self.seals.add(w)
                self.pending.pop(w,None)
                continue
            self.by_id[k] = True
            if w in self.pending:
                self.pending[w][k] = (at,200<=status<300)
        for w, values in tuple(self.pending.items()):
            if w.stop>=tick:
                continue
            if None in values.values():
                if tick-w.stop>=AGE:
                    del self.pending[w]
                    self.stats['incomplete'] += 1
                continue
            sent = max(w.stop,max(r[0] for r in values.values())) + self.delay
            if sent>=tick:
                continue
            self.seals.add(w)
            del self.pending[w]
            yield Total(w,tuple(sorted(values,reverse=True)),sum(r[1] for r in values.values()),sent)


def feed(gate, services, clients, tick, option):
    if option=='misbound':
        clients = tuple(r._replace(keys=('other_key',)+r.keys[1:]) for r in clients)
    elif option=='silent':
        clients = ()
    elif option in ('wrong_client','wrong_both'):
        clients = tuple(map(change,clients))
    if option in ('wrong_service','wrong_both','partial'):
        services = tuple(change(r) if option!='partial' or r.window.start//WIDTH%10==0
                         else r for r in services)
    if option=='client':
        return tuple(r for r in clients if tick-r.window.stop<AGE)
    return gate.advance(tick,services,clients)


def replay(inputs, receipts, model, option, earlier, timing=None):
    check(option in OPTIONS)
    source = a.Source('normal')
    client = Client(receipts,100_000_000 if option=='late' else 0)
    gate = PairTotals(WIDTH,AGE)
    new = CompletedGroups(*model,WIDTH,AGE)
    masks, times = [], []
    raw, checked = {}, set()
    verified = Counter()
    if timing:
        pipe,n,rng,serial = timing
        base = Switches(PreparedObserver(*model))
    for tick,calls in inputs:
        # The two collectors simulate production of final reports outside the receiver.
        services = tuple(source.ready(tick))
        clients = tuple(client.ready(tick))
        t0 = clock()
        reports = feed(gate,services,clients,tick,option)
        check(new.advance(tick,reports))
        setup = clock()-t0
        # Audit forced bits only after the deduction, never used to change an estimate.
        for sid, slots in new.slots.items():
            prior = new.state.owner.partial.rows[sid]
            for (request,old),actual in zip(slots,prior,strict=True):
                if old[2] is None and actual[2] is not None and request not in checked:
                    checked.add(request)
                    verified['recovered'] += 1
                    verified['false_recovery'] += int(bool(actual[2])==raw[request])
        for q,svc in calls:
            if timing:
                first = rng.randrange(2)
                pair = [None,None]
                for index in (first,1-first):
                    state = new.state if index else base
                    pair[index] = engine.observed(pipe,n,rng,next(serial),0,state,tick,q,svc)
                check(pair[0][0]==earlier[len(masks)])
                masks.append(pair[1][0])
                times.append((setup,first,pair[0][1],pair[1][1]))
            else:
                masks.append(a.untimed(new.state,tick,q,svc))
        batch,closed = next(inputs)
        client.register(tick,[(svc,q.request,q.before,done.after)
                              for (q,svc),(done,_) in zip(calls,batch,strict=True)])
        source.commit(tick,closed)
        for _,k,bit in closed:
            raw[k] = bit
        if timing:
            check(base.finish(tick,batch,complete=True))
        check(new.finish(tick,batch,complete=True))
    check(len(masks)==len(earlier) and verified['recovered']==new.stats['applied'])
    check(option=='wrong_both' or not verified['false_recovery'])
    check(not client.stats['broken_key'])
    return masks,times,dict(verified,**{'gate_'+k:x for k,x in gate.stats.items()},
                            **{'history_'+k:x for k,x in new.stats.items()})


def collect(root, timed):
    p.provenance(root)
    check(digest(HERE/'forecast147.json')==PRIOR)
    prev = p.read('forecast147')
    check(prev['pins']==a.pins())
    frozen, models = pins(),p.models()
    batches = {}
    rng,serial = Random(SEED),count(1)
    if timed:
        import _phase_inline
        import phase_request_checked
        check(phase_request_checked._read is _phase_inline.read)
        sealed = p.read('sealed152')
        check(sealed['pins']==frozen and sealed['prior']==PRIOR)
    with (engine.pair() if timed else nullcontext((None,None))) as (conn,vers):
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            check(len(copies)==len(rows))
            receipts = list(client_input(r))
            for mode in (('single','bursts') if timed else MODES):
                old = p.unpack(prev['batches'][f'off/{mode}/{i}'][0])
                for key in ((256,2048) if timed else OPTIONS):
                    tag = f'{key}/{mode}/{i}'
                    masks,times,stats = replay(a.stream(rows,copies,mode,i),receipts,models,
                        'both' if timed else key,old,(conn,key,rng,serial) if timed else None)
                    if timed:
                        check(sealed['batches'][f'both/{mode}/{i}']==[p.coded(masks),stats])
                        batches[tag] = p.coded(times)
                    else:
                        if key in UNCHANGED or mode=='clean':
                            check(masks==old)
                        batches[tag] = (p.coded(masks),stats)
    check(frozen==pins() and len(batches)==(48 if timed else 48*len(OPTIONS)))
    if timed:
        check(next(serial)==48705)
    return dict(pins=frozen, prior=PRIOR, batches=batches, versions=vers,
                python=list(sys.version_info[:3]),seed=SEED)


if __name__=='__main__':
    check(sys.argv[2] in ('forecast','times'))
    timed = sys.argv[2]=='times'
    name = 'times152' if timed else 'sealed152'
    if timed:
        check(sys.argv[3:]==['--write'] and not (HERE/(name+'.json')).exists())
    save(name,collect(Path(sys.argv[1]),timed),sys.argv[3:])
