"""Passive experiment with missing statuses. Does not load incident labels.

The totals are synthesized from a separate projection of already completed
observations BEFORE simulated sensor dropout. No individual outcome of that
projection is given to the observer. Receiver time here is hypothetical.
"""
from collections import Counter, defaultdict
from itertools import count
from pathlib import Path
from random import Random
import sys
import running146 as engine
from running146 import (p, f, v, MODES, Query, Witness, Completion, Switches, PreparedObserver,
                        check, digest, save, HERE, receive, clock)
from phase_request_reconciled import CompletedGroups, bucket
from phase_request_total import Total

PREVIOUS = 'be13105adff2d45c98edf1ce69baccc7927b20173fbba70e71eabde08976cbef'
SEED = 147200
OPTIONS = {'normal':(200,0), 'fine':(50,0), 'coarse':(1000,0), 'late':(200,100),
           'foreign':(200,0),'wrong':(200,0),'off':(200,0)}
NAME = 'forecast147'


def pins():
    return dict(engine.pins(), **{a.name:digest(a) for a in
        (HERE/'PLAN147.md', Path(__file__), p.LAB/'phase_request_total.py',
         p.LAB/'phase_request_reconciled.py')})


class Source:
    """One summary per closed window/observer-local service. No query interface."""
    def __init__(self, mode):
        window, delay = OPTIONS[mode]
        self.mode = mode
        self.width = window * 1_000_000
        self.delay = delay * 1_000_000
        self.groups = defaultdict(list)

    def commit(self, tick, entries):
        for scope, key, success in entries:
            self.groups[bucket(str(scope),tick,self.width)].append((key,success))

    def ready(self, tick):
        for w in list(self.groups):
            at = w.stop + self.delay
            if at >= tick:
                continue
            rows = self.groups.pop(w)
            if self.mode == 'off':
                continue
            keys = tuple(sorted(k for k,_ in rows))
            n = sum(b for _,b in rows)
            if self.mode == 'foreign':
                check('not_a_member' not in keys)
                keys = ('not_a_member', *keys[1:])
            if self.mode == 'wrong':
                n += 1 if n < len(keys) else -1
            yield Total(w, keys, n, at)


def stream(rows, copies, mode, i):
    services = {}
    targets = {a[0]:a[2][0] for _,a,b in rows}
    statuses = {a[0]:b[1] for _,a,b in rows}
    check(len(targets)==len(rows))
    gaps = iter([True]*len(rows) if mode=='empty' else p.m.losses(len(rows),mode,i))
    for tick,items in f.groups(rows):
        calls = [(q,services.setdefault(targets[q.request],len(services))) for q,_ in items]
        yield tick,calls
        batch,closed = [],[]
        for (q,after),(same,scope) in zip(items,calls,strict=True):
            check(q==same)
            src,bit = copies.get((q.request,q.before,after,targets[q.request]),(None,None))
            w = Witness(q,after,tick,src,bit) if src else None
            gap = next(gaps)
            status = statuses[q.request]
            batch.append((Completion(q,after,200 if gap else status,not gap),w))
            closed.append((scope,q.request,200<=status<300))
        yield tuple(batch),closed
    check(next(gaps,None) is None)


def untimed(state,tick,q,svc):
    current, active = Query(*q),Query(*q)
    now = clock()
    return receive(state,state.version,tick,q,current,now,True,state.owner,
                   active,now,True,svc,svc)


def replay(inputs, model, option, earlier, timing=None):
    channel = Source(option)
    new = CompletedGroups(*model, channel.width)
    masks, times = [], []
    if timing:
        pipe,n,rng,serial = timing
        base = Switches(PreparedObserver(*model))
    for tick,calls in inputs:
        reports = tuple(channel.ready(tick))
        t0 = clock()
        check(new.advance(tick,reports))
        setup = clock()-t0
        for q,svc in calls:
            if timing:
                first = rng.randrange(2)
                pair = [None,None]
                for index in (first,1-first):
                    state = new.state if index else base
                    pair[index] = engine.observed(pipe,n,rng,next(serial),0,state,tick,q,svc)
                check(pair[0][0]==earlier[len(masks)])
                masks.append(pair[1][0])
                # Charge the entire batch preparation to each query (upper cost).
                times.append((setup,first,pair[0][1],pair[1][1]))
            else:
                masks.append(untimed(new.state,tick,q,svc))
        batch,closed = next(inputs)
        channel.commit(tick,closed)
        if timing:
            check(base.finish(tick,batch,complete=True))
        check(new.finish(tick,batch,complete=True))
    check(len(masks)==len(earlier))
    return masks,times,new.stats


def collect(root, timed):
    p.provenance(root)
    check(digest(HERE/'times146.json')==PREVIOUS)
    previous = p.read('times146')['batches']
    frozen = pins()
    models = p.models()
    batches = {}
    rng = Random(SEED)
    serial = count(1)
    if timed:
        import _phase_inline
        import phase_request_checked
        check(phase_request_checked._read is _phase_inline.read)
        sealed = p.read(NAME)
        check(sealed['pins']==frozen and sealed['prior']==PREVIOUS)
    from contextlib import nullcontext
    with (engine.pair() if timed else nullcontext((None,None))) as (conn,vers):
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            check(len(copies)==len(rows))
            for mode in (('single','bursts') if timed else MODES):
                old = [x[0] for x in p.unpack(previous[f'256/{mode}/{i}'][0])]
                for key in ((256,2048) if timed else OPTIONS):
                    tag = f'{key}/{mode}/{i}'
                    masks,times,stats = replay(stream(rows,copies,mode,i),models,
                        'normal' if timed else key,old,(conn,key,rng,serial) if timed else None)
                    if timed:
                        check(sealed['batches'][f'normal/{mode}/{i}']==[p.coded(masks),dict(stats)])
                        batches[tag] = p.coded(times)
                    else:
                        if key in ('off','foreign') or mode=='clean':
                            check(masks==old)
                        batches[tag] = (p.coded(masks),dict(stats))
    check(frozen==pins() and len(batches)==(48 if timed else 336))
    if timed:
        check(next(serial)==48705)
    return dict(pins=frozen, prior=PREVIOUS, batches=batches, versions=vers,
                python=list(sys.version_info[:3]),seed=SEED)


if __name__=='__main__':
    check(sys.argv[2] in ('forecast','times'))
    timed = sys.argv[2]=='times'
    name = 'times147' if timed else NAME
    if timed:
        check(sys.argv[3:]==['--write'] and not (HERE/(name+'.json')).exists())
    save(name,collect(Path(sys.argv[1]),timed),sys.argv[3:])
