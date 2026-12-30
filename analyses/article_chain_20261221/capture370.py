"""Collect isolated, paired loopback observations in RAM only. See PLAN370."""
import json
from pathlib import Path
import random
import sys
import threading
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture369b as old
from calibration369 import fit, digest, require, a, cases
from phase_request_continuation370 import Continuation
from phase_request_exclusions import Stream
from channel368 import commit


class Observer(old.Observer):
    def entering(self, code, offset):
        super().entering(code,offset)
        self.local.job['pauses'] = []
        self.local.pair = (Continuation(),Continuation()) if self.parameters else ()
        self.local.transport = False

    def request(self,url,path='/',method='GET',data=None,headers=None):
        job=getattr(self.local,'job',None)
        if job is None:
            return super().request(url,path,method,data,headers)
        self.local.transport=True
        try:
            response=super().request(url,path,method,data,headers)
            _,route,_,_,_,status,forecasts=job['calls'][-1]
            role,verb,resource=route
            op=a.operation((role,verb,None,resource))
            i=getattr(self.local,'count',0)
            for k,signal in enumerate(self.local.pair):
                signal.begin(op, forecasts[2+k])
                signal.finish(None if k and (i+13)%32<4 else status)
            self.local.count=i+1
            return response
        finally:
            self.local.transport=False

    def suspend(self):
        job=getattr(self.local,'job',None)
        if job is None or self.local.transport:
            return
        entered=now()
        if self.local.pair:
            exact,loss=self.local.pair
            narrow,guarded=exact.suspend()
            record=(narrow,guarded,loss.suspend()[1])
        else:
            record=()
        # Shared register for state monitoring only. No path or grant here.
        job['pauses'].append([len(job['calls']),entered,record])
        job['pauses'][-1].append(now())

    def __enter__(self):
        # Only the stop event constructed by testbed.py is instrumented.
        # Neither the process-wide threading module nor the HTTP code changes.
        observer=self
        class Event(threading.Event):
            def wait(self,timeout=None):
                observer.suspend()
                return super().wait(timeout)
        class Local:
            def __getattr__(self,key):
                return Event if key=='Event' else getattr(threading,key)
        super().__enter__()
        old.lab.threading=Local()
        return self

    def __exit__(self,*exc):
        old.lab.threading=threading
        super().__exit__(*exc)


def measure(*args):
    original=old.Observer
    try:
        old.Observer=Observer
        return old.measure(*args)
    finally:
        old.Observer=original


def schedule():
    pairs=[(b,q) for b in (0,1) for q in range(6)]
    random.Random(370).shuffle(pairs)
    return pairs


def archives(source,table):
    # Every captured response is followed by a synthetic application wait.
    # No test phases are read in this pass.
    records=[]
    for name,group,miss,shift,lines in cases():
        per=[]
        for line in lines:
            item=[]
            history=Stream(source,table)
            signal=Continuation()
            for rank,(op,code) in enumerate(line):
                mask=history.issue(rank,*a.request(op))
                signal.begin(op,mask)
                history.finish(code)
                signal.finish(code)
                item.append((op,code,mask,signal.suspend()))
            per.append(item)
        records.append((name,group,per))
    return records


if __name__=='__main__':
    require(sys.version_info[:2]==(3,12))
    require(not (HERE/'seal370.json').exists())
    source,table=fit()
    prior=json.loads((HERE/'seal369.json').read_bytes())
    require(prior['tables']==digest([sorted((repr(k),m) for k,m in t.items()) for t in table]))
    archive=archives(source,table)
    rows=[]
    for b,level in schedule():
        seed=370000+10*b+level
        first=(b+level)%2
        pair={}
        for active in (first,1-first):
            pair[str(active)]=measure(b,level,seed,(source,table) if active else None)
        rows.append((b,level,pair))
        print('Completed pair',len(rows),flush=True)
    seal=commit(rows,dict(archive=digest(archive),calibration=prior['tables'],
                         version=sys.version.split()[0]),'seal370.json')
    require(digest(archive)==seal['archive'])
    from score370 import score
    doc=score(rows,source,table,archive)
    with (HERE/'results370.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print(doc['totals'],flush=True)
