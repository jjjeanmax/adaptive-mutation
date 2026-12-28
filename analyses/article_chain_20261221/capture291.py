"""One pass over both ungraded inputs, with only earlier reference grades."""
from collections import defaultdict, Counter
from hashlib import sha256
from itertools import groupby
from operator import itemgetter
from pathlib import Path
import json
import sys
import capture217b as ref
from capture217b import HERE, LAB, check, pin, DAY, DELAYS, update, save
from phase_case_activity import Context, Signal, encode, DelayedLogit
from phase_case_resolution import ResolvedHistory


LOCK = HERE/'sealed291.json'
NAMES = ('local','signal','activity','no_objects')


def collect(source,target):
    prior, labels, blocked, _ = ref.collect(ref.rows(source,reference=True))
    orgs = {k[0] for k in prior}
    check(len(prior)==303220 and len(orgs)==4400 and
          Counter(labels.values())=={ref.TP:62540,ref.BP:148215,ref.FP:92465},'reference')
    end = sorted((card[1],k,labels[k]==ref.TP) for k,card in prior.items()
                 if labels[k] in (ref.TP,ref.BP))
    del labels
    print('Reference prepared',len(end),flush=True)
    data,_,_,other = ref.collect(ref.rows(target,reference=False),included_orgs=orgs,fillers=blocked)
    check(not prior.keys() & data.keys() and len(data)==723548 and other==7230 and
          len({k[0] for k in data})==4054,'target')
    print('Target ungraded',len(data),flush=True)
    return prior,end,data


class Tracker:
    def __init__(self):
        self.base = ResolvedHistory()
        self.models = [DelayedLogit() for _ in NAMES[1:]]
        self.count = 0
        self.forecast = {}
        self.commit = sha256()

    def teach(self, at, batch):
        for first,e,rows,y in batch:
            self.base.receive(at,*e,y)
        for i,model in enumerate(self.models):
            model.update(at,[(first,rows[i],y) for first,_,rows,y in batch])
        self.count += len(batch)

    def estimate(self, at, key, e, rows):
        local = self.base.observe(at,*e,complete=True)[1]
        scores = tuple(m.predict(at,f) for m,f in zip(self.models,rows,strict=True))
        result = (local.hits/local.total, *scores)
        self.forecast[key] = result
        update(self.commit,(key,at,result))


def predictions(prior,ends,data):
    # Sort on first times only. Event IDs are used solely for pairing and joins.
    queue = sorted((v[0],k) for part in (prior,data) for k,v in part.items())
    trackers = {d:Tracker() for d in DELAYS}
    idx = dict.fromkeys(DELAYS,0)
    context = Context()
    saved = {}
    seen = sha256()
    milestones = 200000
    for at,group in groupby(queue,key=itemgetter(0)):
        for delay,learner in trackers.items():
            pos = idx[delay]
            lag = delay*DAY
            while pos<len(ends) and ends[pos][0]+lag < at:
                t = ends[pos][0]
                batch = []
                while pos<len(ends) and ends[pos][0]==t:
                    _,k,y = ends[pos]
                    first,e,snap = saved[k]
                    batch.append((first,e,encode(e,snap),y))
                    pos += 1
                learner.teach(t+lag,batch)
            idx[delay]=pos
        keys = [k for _,k in group]
        events = tuple(Signal(k[0],*(prior[k] if k in prior else data[k])[2:]) for k in keys)
        snapshots = context.batch(at,events)
        for key,event,snap in zip(keys,events,snapshots,strict=True):
            update(seen,(at,key,event,snap))
            if key in prior:
                saved[key]=(at,event,snap)
            else:
                features = encode(event,snap)
                for learner in trackers.values():
                    learner.estimate(at,key,event,features)
        if len(saved)+len(trackers[1].forecast)>=milestones:
            print('Observed',milestones,flush=True)
            milestones += 200000
    check(len(saved)==len(prior),'history size')
    for d,learner in trackers.items():
        check(len(learner.forecast)==len(data) and learner.count==idx[d],'coverage')
    return seen.hexdigest(),trackers


def freeze(source,target):
    files=(HERE/'PLAN291.md',Path(__file__),Path(ref.__file__),ref.LOCK,LAB/'phase_case_activity.py',
           HERE/'sealed208.json',LAB/'phase_case_resolution.py',LAB/'phase_case_context.py',
           HERE/'outside_outcomes'/'soc65'/'guide.py')
    code={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for p in files}
    prior,ends,data=collect(source,target)
    pairs,ties,odds=ref.matched(data)
    grouping=sha256()
    for pair in pairs:
        update(grouping,pair)
    old=json.loads(ref.LOCK.read_bytes())
    check((len(pairs),ties,odds,grouping.hexdigest())==
          (old['pairs'],old['ties'],old['unpaired'],old['matching']),'changed pairing')
    seen,tracks=predictions(prior,ends,data)
    result=dict(code=code,source=old['source'],target=old['target'],cases=len(data),orgs=old['orgs'],
                pairs=len(pairs),matching=grouping.hexdigest(),stream=seen,
                models=NAMES,receipts={d:t.count for d,t in tracks.items()},
                answers={d:t.commit.hexdigest() for d,t in tracks.items()})
    return result,pairs,{d:t.forecast for d,t in tracks.items()}


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']),'reference target [--write]')
    save(LOCK,freeze(Path(sys.argv[1]),Path(sys.argv[2]))[0],bool(sys.argv[3:]))
