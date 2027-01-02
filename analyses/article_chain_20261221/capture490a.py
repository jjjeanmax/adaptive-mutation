"""Passive comparison of 489A and its frozen controls on the live 369B fixture."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import random
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture369b as old
import capture489a as frozen
from capture489a import fit, load, require, commit, seal_digest
from phase_stream490 import Stream
from score369b import check, BOUND, inside
from check367 import percentiles

CASES = ('reset_full','reset_gap','carry_full','carry_gap')
ARMS = ('joint','profile','direct')
SEAL = 'seal490a.json'
RESULT = 'results490a.json'


def symbol(route):
    role, method, path = route
    return old.a.operation((role, method, None, path))


class Mail:
    """Copy the actual three decisions per condition to the service on receipt."""
    def __init__(self, base):
        self.base = base
        self.local = threading.local()
        self.pending = {}
        self.readings = {}
        self.lock = threading.Lock()

    def post(self, route, forecasts):
        token = self.base.post(route, forecasts)
        with self.lock:
            self.pending[token] = self.local.extra
            stamp = now()
            self.local.stamp = stamp
        return token

    def receive(self, token, route):
        delivery = self.base.receive(token, route)
        require(delivery is not None)
        with self.lock:
            seen = tuple(tuple(int(x) for x in row) for row in self.pending.pop(token))
            self.readings[token] = seen, now()
        return delivery

    def empty(self):
        return not self.pending and self.base.empty()


class Sender(old.Observer):
    def __init__(self, service, parameters):
        self.models = parameters
        super().__init__(service, parameters[0] if parameters else None)

    def entering(self, code, offset):
        super().entering(code, offset)
        loc = self.local
        loc.job['issued'] = []
        if not hasattr(loc, 'count'):
            loc.count = 0
            if self.models:
                loc.carry = (Stream(self.models), Stream(self.models))
        if self.models:
            loc.streams = (Stream(self.models), Stream(self.models), *loc.carry)

    def request(self, url, path='/', method='GET', data=None, headers=None):
        start = now()
        loc = self.local
        job = getattr(loc, 'job', None)
        if job is None:
            return super().request(url, path, method, data, headers)
        mail = self.service.inbox.local
        mail.extra = ()
        if self.models:
            role = self.ports[old.urlsplit(url).port]
            op = symbol((role, method, path))
            visible = (loc.count + 13) % 32 >= 4
            mail.extra = tuple(s.issue(op if i%2==0 or visible else None)
                               for i,s in enumerate(loc.streams))
        response = super().request(url, path, method, data, headers)
        call = job['calls'][-1]
        job['calls'][-1] = (*call[:2], start, *call[3:])
        job['issued'].append((mail.extra, mail.stamp))
        if self.models:
            for i,s in enumerate(loc.streams):
                s.finish(response[0] if i%2==0 or visible else None)
        loc.count += 1
        return response


def measure(b, level, seed, models):
    original_service, original_observer = old.Service, old.Observer
    registers = []

    class Service(original_service):
        def __init__(self):
            super().__init__()
            self.inbox = Mail(self.inbox)
            registers.append(self.inbox.readings)

    try:
        old.Service, old.Observer = Service, Sender
        row = old.measure(b, level, seed, models)
        [readings] = registers
        require(set(readings)==set(row['checked']))
        row['arrival'] = readings
        return row
    finally:
        old.Service, old.Observer = original_service, original_observer


def capture(smoke):
    models, meta = fit()
    require(meta == load('seal489a.json')['training'])
    order = [(b,q) for b in (0,1) for q in range(6)]
    random.Random(49001).shuffle(order)
    rows = []
    for b,q in ([(0,3)] if smoke else order):
        pair = {}
        for active in ((b+q)%2, 1-(b+q)%2):
            pair[str(active)] = measure(b, q, (490900 if smoke else 490100)+10*b+q,
                                        models if active else None)
        rows.append((b,q,pair))
        print('Completed pair',len(rows),flush=True)
    return rows, models, meta


def replay(row, histories, models, times):
    def predict(line, shift, plan):
        raw = frozen.predict(line, plan, shift, models)
        require(len(raw)==5*len(line))
        return [(raw[i], raw[i+3], raw[i+4]) for i in range(0,len(raw),5)]

    result = ([],[])
    for side, jobs in enumerate(row['jobs']):
        line = [(symbol(e.route),e.status) for e in histories[side]]
        carried = [predict(line,13,plan) for plan in ('full','4/32')]
        j = 0
        for job in jobs:
            length = len(job['calls'])
            fresh = [predict(line[j:j+length],13+j,plan) for plan in ('full','4/32')]
            for k,(call,pub) in enumerate(zip(job['calls'],job['issued'],strict=True)):
                e = histories[side][j]
                seen, ready = row['arrival'][call[0]]
                offered, stamp = pub
                expected = (*[s[k] for s in fresh], *[s[j] for s in carried])
                require(seen==offered==expected and
                        e.sent<=stamp<=e.placed<=e.arrival<=e.ready<=ready<=e.process)
                times['issue'].append(stamp-e.sent)
                times['handler'].append(ready-e.sent)
                result[side].append((e,seen,stamp,ready))
                j+=1
        require(j==len(line))
    return result

def summarize(rows, models):
    blocks, groups, times = [],defaultdict(Counter),defaultdict(list)
    for b,level,pair in rows:
        mode = ('fast','slow')[b]
        row, ctrl = pair['1'], pair['0']
        actual, baseline = check(row,models[0]),check(ctrl,None)
        require(not any(m for m,t in ctrl['arrival'].values()))
        joined = replay(row,actual,models,times)
        local = defaultdict(Counter)

        def evaluate(item, phase, limit, scope, kind):
            absent = item is None
            if absent:
                seen = ((0,0,0),)*4
                own = match = strict = early = False
            else:
                (e,seen,stamp,ready), twin = item
                match = twin is not None

                def timely(t):
                    return (t<min(limit,e.process) and match and
                            t-row['origin']<twin.process-ctrl['origin'] and
                            t-e.sent<twin.process-twin.sent)

                own = ready<min(limit,e.process)
                strict, early = timely(ready), timely(stamp)
            for case,masks in zip(CASES,seen,strict=True):
                for name,v in zip(ARMS,masks,strict=True):
                    h = v==1<<phase
                    bad = bool(v and not v & (1<<phase))
                    base = masks[0]==1<<phase
                    direct = masks[2]==1<<phase
                    counts = dict(n=1,h=int(h),e=int(bad),uncertain=int(bool(v) and not h and not bad),
                                  absent=int(absent),gap=int(not absent and not v),
                                  own=int(own and h),strict=int(strict and h),early=int(early and h),
                                  possible=int(strict and bool(v)),match=int(match),
                                  gain=int(strict and h and not base),loss=int(strict and base and not h),
                                  win=int(strict and h and not direct),lose=int(strict and direct and not h))
                    for tag in ('all','q'+str(phase),kind):
                        local['/'.join((scope,case,name,tag))].update(counts)

        for side, seq in enumerate(joined):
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
                limit = min(event.sent+BOUND,inside(row,idx) if side else row['stop'])
                evaluate((unit,twin),q,limit,'op',kind)
                first.setdefault(idx,(unit,twin))
            if side:
                for idx,(t,q,_) in enumerate(row['truth']):
                    if idx and t<row['stop']:
                        evaluate(first.get(idx),q,min(t+BOUND,inside(row,idx)),
                                 'first','active' if q else 'stopped')
        for k,r in local.items():
            groups[mode+'/'+k].update(r)
        blocks.append(dict(mode=mode,level=level,counts={k:v for k,v in local.items()
                                                          if k.endswith('/all')}))
    return dict(groups=groups,blocks=blocks,ns={k:percentiles(v) for k,v in times.items()})


def audit(doc, n):
    require(len(doc['blocks'])==n)
    for k,r in doc['groups'].items():
        mode,scope,case,name,tag = k.split('/')
        if tag=='all':
            counts = sum((Counter(v['counts'].get('/'.join((scope,case,name,tag)),{}))
                          for v in doc['blocks'] if v['mode']==mode),Counter())
            require(counts==Counter(r))
        require(r['n']==sum(r[x] for x in ('h','e','uncertain','absent','gap')))
        require(0<=r['strict']<=r['own']<=r['h']<=r['n'] and
                r['strict']<=r['early']<=r['h'] and
                r['strict']<=r['possible']<=r['match']<=r['n'])
        for label,gain,loss in [('joint','gain','loss'),('direct','win','lose')]:
            control = doc['groups']['/'.join((mode,scope,case,label,tag))]
            require(r['strict']==control['strict']+r[gain]-r[loss])
            if name=='profile' and label=='joint':
                require(not r[loss] and r['e']>=control['e'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke']))
    mode = sys.argv[1]
    result = HERE/RESULT
    if mode=='--audit':
        saved = load(RESULT)
        require(saved['seal']==load(SEAL))
        audit(saved,12)
        return
    smoke = mode=='--smoke'
    if not smoke:
        require(not result.exists() and not (HERE/SEAL).exists())
    rows, models, meta = capture(smoke)
    seal = {} if smoke else commit(rows,dict(training=meta,arms=list(ARMS),cases=list(CASES),
              python=sys.version.split()[0]),SEAL)
    doc = dict(seal=seal,**summarize(rows,models))
    audit(doc,1 if smoke else 12)
    if smoke:
        print('Technical check finished')
        return
    with result.open('x',encoding='utf8',newline='\n') as f:
        json.dump(doc,f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    require(load(RESULT)==doc)
    print('490A: checked every call and replayed all streams')


if __name__=='__main__':
    main()
