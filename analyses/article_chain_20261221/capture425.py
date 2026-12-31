"""Paired local observation with common receipt times for all hypotheses."""
from itertools import count, product
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

from capture423 import (
    Service, Receiver, old, Sink, Instrument as Original, SHORT, WIDE, prior,
    fit, digest, commit, require,
)


from capture421 import a
from phase_short_recovery425 import Recovery
from short424c import train


class Bank:
    def __init__(self, model):
        self.model = model
        self.i = 0
        self.streams = [model.cursor(), model.cursor()]

    def begin(self):
        self.rank = 0
        m = self.model
        self.cursors = [(m.cursor(), s, Recovery(m), m.cursor()) for s in self.streams]

    def issue(self, op):
        self.skip = (self.i + 7) % 16 == 0
        return tuple((reset.issue(self.rank, op), line.issue(self.i, op),
                      None if self.skip else gap.issue(self.rank, op),
                      None if self.skip else compressed.issue(compressed.next, op))
                     for reset,line,gap,compressed in self.cursors)

    def finish(self, status):
        for k,group in enumerate(self.cursors):
            code = None if k and (self.i+13)%32<4 else status
            for cursor in group[:2] if self.skip else group:
                cursor.finish(code)
        self.rank += 1
        self.i += 1


class Inbox(old.Inbox):
    def post(self,route,forecasts):
        ticket = old.base.BoundInbox.post(self,route,forecasts)
        site,method,path = route
        masks = self.local.bank.issue(a.operation((site,method,None,path))) if forecasts else ()
        with self.lock:
            self.pending[ticket] = payload = (self.pending[ticket], masks)
        self.reader.publish(self.local.job,ticket,payload)
        return ticket


class Instrument(Original):
    def entering(self, code, offset):
        super().entering(code,offset)
        if self.parameters:
            local = self.service.inbox.local
            if not hasattr(local,'bank'):
                local.bank = Bank(self.short)
            local.bank.begin()

    def request(self, url, path='/', method='GET', data=None, headers=None):
        active = self.parameters and getattr(self.local,'job',None) is not None
        response = super().request(url,path,method,data,headers)
        if active:
            self.service.inbox.local.bank.finish(response[0])
        return response


def schedule():
    rng = random.Random(425)
    cells = list(product(range(2), range(2), (3,5), range(2)))
    rng.shuffle(cells)
    return [(*args,''.join(rng.sample('AT',2))) for args in cells]


def measure(b,d,level,change,parameters,smoke,short):
    seed = 42500000 + 100000*int(smoke) + 10000*b + 100*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = Service()
    try:
        reader = Receiver()
        service.inbox = Inbox(reader)
        with reader, Sink() as sink, Sink() as extra, Instrument(service,parameters) as observer:
            observer.short = short
            observer.tokens = count(1)
            observer.sink = sink
            observer.extra = extra
            observer.version=(SHORT,WIDE)[d]
            result = service.run(level,('static','mutated')[change],seed,duration,'local',
                stage_seconds=(.16,.56)[d],action_interval=(.08,.32)[b],
                repeat_episodes=True,episode_rest=.3,legit_interval=.08)
        origin = round(service.world.origin*prior.old.NS)
        require(service.inbox.empty())
    finally:
        service.close()
    def stamp(e,name='time_s'):
        return origin+round(e[name]*prior.old.NS)
    require(not reader.pending)
    return dict(outer=observer.outer,
                more=sorted((t,i,*v) for (t,i),v in extra.receipts.items()),
                samples=reader.samples,done=reader.done,readings=reader.readings,
                receipts=sorted((t,i,*v) for (t,i),v in sink.receipts.items()),
                origin=origin, stop=origin+duration*prior.old.NS,
                changes=[(stamp(e,'started_s'), stamp(e,'completed_s'),e['to'])
                         for e in result['mutations']], envelopes=service.inbox.used,
                initial=result['initial_target'], truth=[(stamp(e),e['state'],e['reason']) for e in result['truth']],
                clients=[(stamp(c),c['actor'],c['status']) for c in result['clients']],
                service=[(stamp(e,'received_s'),(e['target'],e['method'],e['path']),e['status'])
                         for e in result['events'] if e['source']=='http' and e['target']!='peer'],
                episodes=len(result['episodes']), jobs=observer.jobs, checked=service.checked)


def run(smoke):
    require(sys.version_info[:2]==(3,12))
    require(smoke or not any((HERE / f).exists() for f in ('seal425.json','results425.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    models,_,tables = train()
    require(tables == json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    short = models['3/mode']
    rows = []
    todo = [(0,0,3,1,'AT')] if smoke else schedule()
    for i,(*args,order) in enumerate(todo):
        runs = {who:measure(*args,(source,table) if who=='T' else None,smoke,short)
                for who in order}
        rows.append((*args,order,runs))
        print('Completed pair',i+1,flush=True)
    if not smoke:
        seal = commit(rows,dict(calibration=signature,tables=tables,version=sys.version.split()[0]),'seal425.json')
    from score425 import score
    doc = score(rows,source,table,short)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results425.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
