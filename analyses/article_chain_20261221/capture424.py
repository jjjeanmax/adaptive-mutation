"""Three randomized local roles with an unchanged 423 observation path."""
from itertools import count, product
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

from capture423 import (
    Service, Receiver, old, Sink, Instrument, SHORT, WIDE, prior,
    fit, digest, commit, require,
)


def schedule():
    rng = random.Random(424)
    cells = list(product(range(2), range(2), (3,5), range(2)))
    rng.shuffle(cells)
    return [(*args,''.join(rng.sample('ABT',3))) for args in cells]


def measure(r,d,level,change,parameters,smoke):
    b = 0
    seed = 424000 + 1000*int(smoke) + 100*r + 10*d + level
    duration = 3 if smoke else {3:(6,11),5:(9,17)}[level][b]
    service = Service()
    try:
        reader = Receiver()
        service.inbox = old.Inbox(reader)
        with reader, Sink() as sink, Sink() as extra, Instrument(service,parameters) as observer:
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
    require(smoke or not any((HERE / f).exists() for f in ('seal424.json','results424.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rows = []
    todo = [(0,0,3,1,'ATB')] if smoke else schedule()
    for i,(*args,order) in enumerate(todo):
        runs = {who:measure(*args,(source,table) if who=='T' else None,smoke)
                for who in order}
        rows.append((*args,order,runs))
        print('Completed triple',i+1,flush=True)
    if not smoke:
        seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal424.json')
    from score424 import score
    doc = score(rows,source,table)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results424.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored', len(rows), flush=True)


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
