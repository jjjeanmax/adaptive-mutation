"""Passive measurements over the unmodified local paired fixture of 370."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import random
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture370 as stand
from capture485c import fit, load, require, commit, seal_digest
from phase_dispatch486c import Dispatcher, Lane, Slot
from score369b import check, BOUND, inside
from score370 import compare
from check367 import percentiles
from contextlib import nullcontext

old = stand.old
NAMES = tuple(f'{a}_{r}' for a in ('primary', 'merged', 'split')
              for r in ('legacy', 'joint', 'simple')) + ('union',)
SERVICE = old.Service


def symbol(route):
    role, method, path = route
    return stand.a.operation((role, method, None, path))


class Mail:
    """The one-use route ticket returned by 369B binds both observations."""
    def __init__(self, base):
        self.base = base
        self.local = threading.local()
        self.pending = {}
        self.readings = {}
        self.lock = threading.Lock()

    def post(self, route, forecasts):
        token = self.base.post(route, forecasts)
        slot = self.local.slot
        if slot is not None:
            receiver, owner, i, primary = self.local.main
            if primary:
                receiver.submit(owner, Lane.receive, i, 'main', symbol(route))
            receiver.submit(owner, Lane.publish, i, slot)
        with self.lock:
            self.pending[token] = slot
        return token

    def receive(self, token, route):
        result = self.base.receive(token, route)
        require(result is not None)
        with self.lock:
            slot = self.pending.pop(token)
            self.readings[token] = (slot, slot.snapshot() if slot is not None else None)
        return result

    def empty(self):
        return not self.pending and self.base.empty()


class Service(SERVICE):
    def __init__(self):
        super().__init__()
        self.inbox = Mail(self.inbox)


class Sender(stand.Observer):
    def __init__(self, service, parameters):
        self.bus = parameters[1] if parameters else None
        super().__init__(service, parameters[0] if parameters else None)

    def entering(self, code, offset):
        super().entering(code, offset)
        self.local.owner = object()
        self.local.job['dispatch'] = []

    def request(self, url, path='/', method='GET', data=None, headers=None):
        start = now()
        loc = self.local
        job = getattr(loc, 'job', None)
        if job is None:
            return super().request(url, path, method, data, headers)
        i = len(job['calls'])
        mail = self.service.inbox.local
        mail.slot = None
        sent = 0
        if self.bus:
            j = getattr(loc, 'count', 0)
            primary = (j+13) % 32 >= 4
            role = self.ports[old.urlsplit(url).port]
            op = symbol((role, method, path))
            mail.slot = Slot()
            mail.main = (self.bus, loc.owner, i, primary)
            sent = now()
            self.bus.submit(loc.owner, Lane.receive, i, 'source', op)
        response = super().request(url, path, method, data, headers)
        call = job['calls'][-1]
        # Include the upstream channel work in both matched clocks.
        job['calls'][-1] = (*call[:2], start, *call[3:])
        if self.bus:
            self.bus.submit(loc.owner, Lane.finish, i, response[0] if primary else None)
        job['dispatch'].append(sent)
        return response


def measure(b, level, seed, models):
    old_service, old_observer = old.Service, old.Observer
    old.Service, old.Observer = Service, Sender
    try:
        # Keep a reference only to the per-call register, not HTTP bodies.
        class Watched(Service):
            def __init__(self):
                super().__init__()
                registers.append(self.inbox.readings)
        registers = []
        old.Service = Watched
        with Dispatcher(models) if models else nullcontext() as bus:
            result = old.measure(b, level, seed, (models[0],bus) if models else None)
        if bus:
            require(bus.late == bus.duplicates == 0)
        [readings] = registers
        require(set(readings) == set(result['checked']))
        result['arrival'] = {ticket: (slot.published, reading) if slot else None
                             for ticket, (slot, reading) in readings.items()}
        return result
    finally:
        old.Service, old.Observer = old_service, old_observer


def capture(smoke):
    source, product, method, meta = fit()
    require(meta == load('seal485c.json')['training'])
    params = source, product, method
    order = [(b,q) for b in (0,1) for q in range(6)]
    random.Random(48603).shuffle(order)
    rows = []
    for b,q in ([(0,3)] if smoke else order):
        pair = {}
        for active in ((b+q)%2, 1-(b+q)%2):
            pair[str(active)] = measure(b, q, (486900 if smoke else 486300)+10*b+q,
                                        params if active else None)
        rows.append((b,q,pair))
        print('Completed pair',len(rows),flush=True)
    return rows, params, meta


def replay(row, histories, models, durations):
    from phase_delivery486 import Observer
    joined = [[], []]
    for side, jobs in enumerate(row['jobs']):
        j = 0
        for job in jobs:
            reader = Observer(*models)
            for i,(call, sent) in enumerate(zip(job['calls'],job['dispatch'],strict=True)):
                event = histories[side][j]
                op = symbol(event.route)
                visible = (j+13)%32 >= 4
                raw = reader.issue(i, op if visible else None, op)
                reader.finish(event.status if visible else None)
                p,m,s = raw
                expected = p+m+s+(s[1] if visible else s[1] | s[2],)
                require(m[0]==event.estimates[3] and s==(p if visible else m))
                saved, (sample, seen, ready) = row['arrival'][call[0]]
                t,u,start,masks,lower = saved
                require(masks==expected and event.sent<=sent<=u<=start<=lower)
                require((u<=t<=start) if visible else t==0)
                require(event.ready<=sample<=ready<=event.process and
                        (seen is None or seen == saved))
                if seen is not None:
                    require(lower<=ready)
                durations['received'].append(u-sent)
                durations['issue'].append(lower-start)
                durations['snapshot'].append(ready-event.sent)
                durations['service'].append(event.process-event.sent)
                joined[side].append((event, visible, masks, seen is not None, ready))
                j+=1
        require(j==len(histories[side]))
    return joined


def summarize(rows, params):
    aggregate, durations, blocks = defaultdict(Counter),defaultdict(list),[]
    for b, level, pair in rows:
        mode = ('fast','slow')[b]
        row, ctrl = pair['1'], pair['0']
        actual, baseline = check(row,params[0]),check(ctrl,None)
        require(not any(ctrl['arrival'].values()))
        values = replay(row,actual,params,durations)
        prev = compare(b,level,pair,*params[0],defaultdict(Counter))['counts']
        local = defaultdict(Counter)

        def evaluate(item, q, stop, scope, role):
            if item is None:
                present = before = strict = False
                masks = (0,)*len(NAMES)
                tag = 'absent'
                matched = False
            else:
                (e, visible, masks, present, t), twin = item
                tag = 'visible' if visible else 'hidden'
                matched = twin is not None
                before = present and t < min(stop,e.process)
                strict = (before and matched and t-row['origin'] < twin.process-ctrl['origin']
                          and t-e.sent < twin.process-twin.sent)
            stats = []
            for v in masks:
                h = v == 1<<q
                bad = bool(v and not v & (1<<q))
                stats.append(dict(n=1,h=int(present and h),e=int(present and bad),
                                  missing=int(not present or not v),
                                  own=int(before and h),strict=int(strict and h),
                                  possible=int(strict and bool(v)), common=int(matched),
                                  arrived=int(present), late=int(item is not None and not present),
                                  raw_h=int(h),raw_e=int(bad)))
            for name, result in zip(NAMES, stats, strict=True):
                count = dict(result)
                for label, k in [('base',1),('direct',8)]:
                    for col in ('strict','h','e'):
                        diff = result[col]-stats[k][col]
                        count[label+'_'+col+'_gain'] = int(diff>0)
                        count[label+'_'+col+'_loss'] = int(diff<0)
                for key in ('all','q'+str(q),tag,role):
                    local[scope+'/'+name+'/'+key].update(count)

        for side, seq in enumerate(values):
            prefix, first = True, {}
            control = [e for e in baseline[side] if e.sent<ctrl['stop']]
            for i, unit in enumerate(seq):
                event = unit[0]
                if event.sent>=row['stop']:
                    continue
                twin = control[i] if prefix and i<len(control) and event.route==control[i].route else None
                prefix = twin is not None and event.status==twin.status
                idx = event.idx
                q = row['truth'][idx][1] if side else 0
                kind = 'routine' if not side else 'preparation' if not q else 'incident'
                limit = min(event.sent+BOUND, inside(row,idx) if side else row['stop'])
                evaluate((unit,twin),q,limit,'op',kind)
                first.setdefault(idx,(unit,twin))
            if side:
                for idx,(t,q,_) in enumerate(row['truth']):
                    if idx and t<row['stop']:
                        evaluate(first.get(idx),q,min(t+BOUND,inside(row,idx)),
                                 'first','active' if q else 'stopped')
        for key, counts in prev.items():
            rule, group, tag = key.split('/')
            if group=='first' and rule in ('guarded','guarded_loss','placed_loss','placed'):
                local['monitor/'+rule+'/'+tag].update(counts)
        for k,r in local.items():
            aggregate[mode+'/'+k].update(r)
        blocks.append(dict(mode=mode,level=level,counts={k:v for k,v in local.items()
                                                          if k.endswith('/all')}))
    return dict(groups=aggregate,blocks=blocks,ns={k:percentiles(v) for k,v in durations.items()})


def audit(doc, n):
    require(len(doc['blocks'])==n)
    for k,r in doc['groups'].items():
        mode,scope,name,tag = k.split('/')
        if tag=='all':
            counts = sum((Counter(v['counts'].get('/'.join((scope,name,tag)),{}))
                          for v in doc['blocks'] if v['mode']==mode),Counter())
            require(counts==Counter(r))
        if scope=='monitor':
            continue
        require(0<=r['strict']<=r['own']<=r['h']<=r['raw_h']<=r['n'] and
                r['h']+r['e']+r['missing']<=r['n'] and r['e']<=r['raw_e'] and
                r['strict']<=r['possible']<=r['common']<=r['n'])
        for label,base in [('base','primary_joint'),('direct','split_simple')]:
            control = doc['groups']['/'.join((mode,scope,base,tag))]
            for col in ('strict','h','e'):
                require(r[col]==control[col]+r[label+'_'+col+'_gain']-r[label+'_'+col+'_loss'])
        if name=='union':
            base = doc['groups']['/'.join((mode,scope,'split_joint',tag))]
            require(r['h']<=base['h'] and r['e']<=base['e'] and r['missing']==base['missing'])
            if tag=='visible':
                require(base==r)
        if name=='split_joint' and tag=='visible':
            require(not (r['base_h_gain'] or r['base_h_loss'] or r['base_e_loss'] or r['base_e_gain']))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke']))
    mode = sys.argv[1]
    result = HERE/'results486c.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal486c.json'))
        audit(saved,12)
        return
    smoke = mode=='--smoke'
    if not smoke:
        require(not result.exists() and not (HERE/'seal486c.json').exists())
    rows, params, meta = capture(smoke)
    seal = {} if smoke else commit(rows,dict(training=meta,arms=list(NAMES),
               python=sys.version.split()[0]),'seal486c.json')
    doc = dict(seal=seal,**summarize(rows,params))
    audit(doc,1 if smoke else 12)
    if smoke:
        print('Technical check finished')
        return
    with result.open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,separators=(',',':'))
        out.write('\n')
    print('486C paired controls and observations verified')


if __name__=='__main__':
    main()
