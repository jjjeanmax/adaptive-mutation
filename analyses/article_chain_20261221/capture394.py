"""Isolated paired observations. Store only a prediction digest and aggregates."""
from pathlib import Path
import json
import random
import sys
import threading
from time import perf_counter_ns as now
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import capture370 as prior
from calibration369 import require, a, fit, digest
from channel368 import commit
from phase_readiness_bounds import Readiness
from phase_request_window376 import Window


class Instrument(prior.Observer):
    def entering(self, code, offset):
        super().entering(code, offset)
        loc = self.local
        loc.job.update(edges=[], gate=[])
        if not hasattr(loc, 'bounds'):
            loc.bounds = (Readiness(), Readiness()) if self.parameters else ()
            loc.history = Window() if self.parameters else None
        loc.mid = False
        for model in loc.bounds:
            model.begin(loc.job['opened'])

    def request(self, url, path='/', method='GET', data=None, headers=None):
        loc = self.local
        if getattr(loc, 'job', None) is None:
            return super().request(url, path, method, data, headers)
        from urllib.parse import urlsplit
        site = self.ports[urlsplit(url).port]
        op = a.operation((site,method,None,path))
        i = getattr(loc, 'count', 0)
        t = now()
        for model in loc.bounds:
            model.request(t, op)
        response = super().request(url, path, method, data, headers)
        returned = loc.job['calls'][-1][4]
        code = response[0]
        if loc.history is not None:
            suggestion = loc.history.reply(returned, op, code)
            loc.mid = suggestion is not None and suggestion.middle
        for k, model in enumerate(loc.bounds):
            model.response(returned, None if k and (i+13)%32 < 4 else code)
        loc.job['edges'].append(t)
        return response

    def suspend(self):
        loc = self.local
        super().suspend()
        gate = loc.job['gate']
        entered = now()
        proposals = tuple(m.wait(entered) for m in loc.bounds)
        gate.append([entered, proposals, loc.mid])
        loc.mid = False
        gate[-1].append(now())

    def resume(self):
        loc = self.local
        t = now()
        for m in loc.bounds:
            m.resume(t)
        loc.job['gate'][-1].append(t)

    def closing(self, code, offset, result):
        loc = self.local
        t = now()
        for m in loc.bounds:
            m.end(t)
        loc.job['retired'] = now()
        super().closing(code, offset, result)

    def __enter__(self):
        # As in 370, wrap only application waits and keep the transport unchanged.
        observer = self
        class Event(threading.Event):
            def wait(self, timeout=None):
                loc = observer.local
                if getattr(loc,'job',None) is None or loc.transport:
                    return super().wait(timeout)
                observer.suspend()
                answer = super().wait(timeout)
                observer.resume()
                return answer

        class Local:
            def __getattr__(self, key):
                return Event if key == 'Event' else getattr(threading, key)
        super().__enter__()
        prior.old.lab.threading = Local()
        return self


def schedule():
    work = [(b,d,l) for b in range(2) for d in range(2) for l in (1,2,3,5)]
    random.Random(394).shuffle(work)
    return work


def measure(b,d,level,parameters):
    seed = 394000 + 100*b + 10*d + level
    duration = ((5,11) if level < 3 else (9,18))[b]
    service = prior.old.Service()
    try:
        with Instrument(service,parameters) as observer:
            result = service.run(level,'static',seed,duration,'local',
                stage_seconds=(.16,.56)[d],action_interval=(.08,.32)[b],
                repeat_episodes=True,episode_rest=.3,legit_interval=.08)
        origin = round(service.world.origin*prior.old.NS)
        require(service.inbox.empty())
    finally:
        service.close()
    def stamp(e,name='time_s'):
        return origin+round(e[name]*prior.old.NS)
    return dict(origin=origin, stop=origin+duration*prior.old.NS,
                truth=[(stamp(e),e['state'],e['reason']) for e in result['truth']],
                clients=[(stamp(c),c['actor'],c['status']) for c in result['clients']],
                service=[(stamp(e,'received_s'),(e['target'],e['method'],e['path']),e['status'])
                         for e in result['events'] if e['source']=='http' and e['target']!='peer'],
                episodes=len(result['episodes']), jobs=observer.jobs, checked=service.checked)


def run():
    require(sys.version_info[:2]==(3,12))
    require(not any((HERE / f).exists() for f in ('seal394.json','results394.json')))
    source,table = fit()
    signature = digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature == json.loads((HERE/'seal369.json').read_bytes())['tables'])
    rows = []
    for i, (b,d,level) in enumerate(schedule()):
        pair = {}
        for active in (i%2,1-i%2):
            pair[str(active)] = measure(b,d,level,(source,table) if active else None)
        rows.append((b,d,level,pair))
        print("Completed pair",i+1,flush=True)
    seal = commit(rows,dict(calibration=signature,version=sys.version.split()[0]),'seal394.json')
    from score394 import score
    doc = score(rows,source,table)
    require(digest(rows)==seal['observations'])
    with (HERE/'results394.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print(doc['totals']['all']['bounds/q2'],flush=True)


if __name__ == '__main__':
    run()
