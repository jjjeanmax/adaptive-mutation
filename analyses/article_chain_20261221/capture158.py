"""Train only on r05 development and seal the passive r08b predictions."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys
import measure138 as m
from prepare135 import check, digest, freeze, read, save, pack, HERE, LAB, targets, events, partition
from phase_response_order import ALL, VIEWS, Call, End, History, Model, PROFILE, MIN_SUPPORT, decide

MODES = ('clean','scaled','reversed','single','bursts','empty')
MAX = 1000001


def pins():
    return {f.name:digest(f) for f in (HERE/'PLAN158.md', Path(__file__),
            LAB/'phase_response_order.py', LAB/'phase_request_history.py',
            HERE/'measure138.py', HERE/'prepare135.py', HERE/'ownership108.py')}


def develop(r):
    # Reconstructed only for development. Missing assignments never become negatives.
    bound = targets(r)
    rows, labels = [], []
    for at,i,e in events(r):
        if i not in bound or bound[i][0] is None:
            continue
        actor,phase = bound[i]
        name = str(actor)
        rows.append((round(at*1e9),Call(str(i),name,e['method']),End(str(i),name,e['bytes'])))
        labels.append(phase if actor else 0)
    return rows,labels


def features(rows):
    observer = History()
    for tick,batch in groupby(rows,lambda z:z[0]):
        calls = tuple(batch)
        x = observer.begin(tick,tuple(r[1] for r in calls),complete=True)
        check(x is not None)
        yield from x
        check(observer.finish(tuple(r[2] for r in calls)))


def load():
    spec = read('model158')
    check(spec['pins']==pins())
    return Model([{freeze(k):tuple(counts) for k,counts in cells} for cells in spec['tables']],
                 spec['cutoffs'])


def threshold(counts):
    for cut in [*range(500000,1000001,10000), MAX]:
        score = [[0,0,0] for _ in range(6)]
        for (freq,q),n in counts.items():
            mask = decide(freq,cut).phases
            score[q][0] += n
            score[q][1] += n*int(mask==1<<q)
            score[q][2] += n*int(not mask & 1<<q)
        if all(n and exc*20<=n for n,ok,exc in score):
            return cut,score
    raise ValueError('incomplete validation population')


def fit(folder):
    hist = [defaultdict(Counter) for _ in VIEWS]
    groups = [defaultdict(set) for _ in VIEWS]
    population = Counter()
    seen = set()
    for r in partition(folder,'train'):
        family = r['family']
        seen.add(family)
        rows,labels = develop(r)
        for vec,q in zip(features(rows), labels, strict=True):
            population[q]+=1
            for i,view in enumerate(vec):
                for key in view:
                    hist[i][key][q]+=1
                    groups[i][key].add(family)
    tables = [{k:tuple(c[i] for i in range(6)) for k,c in h.items()
               if c.total()>=MIN_SUPPORT and len(g[k])>=2} for h,g in zip(hist,groups)]
    raw = Model(tables,[500000]*3)
    validation = [Counter() for _ in VIEWS]
    for r in partition(folder,'validation'):
        check(r['family'] not in seen)
        rows,labels = develop(r)
        for vec,q in zip(features(rows),labels,strict=True):
            for counts,output in zip(validation,raw.query(vec,profile=PROFILE,complete=True),strict=True):
                counts[output.counts,q]+=1
    check(population.total()==24434 and all(v.total()==24428 for v in validation))
    cuts,score = zip(*(threshold(c) for c in validation))
    return dict(pins=pins(),train=[population[i] for i in range(6)],cutoffs=cuts,
                validation=score,tables=[sorted(t.items()) for t in tables])


def source(record):
    # Discard response codes, content, path and all evaluation-only primary records.
    for e in record['events']:
        if e['source']=='http' and e['target']!='peer' and e['received_s']<24:
            check(e['session_binding_status']=='actual_server_request_session')
            yield (round(e['received_s']*1e9),
                   Call(e['request_id'],e['server_session_before_id'],e['method']),
                   End(e['request_id'],e['server_session_after_id'],e['bytes']))


def inputs(rows,mode,i):
    check(mode in MODES)
    hidden = list(m.losses(len(rows),mode,i)) if mode in ('single','bursts') else [mode=='empty']*len(rows)
    for (tick,q,end),gap in zip(rows,hidden,strict=True):
        size = end.size
        check(type(size) is int and 0<=size<2**31)
        if mode=='scaled':
            size*=3
        if mode=='reversed':
            size=2**31-size
        yield tick,q,end._replace(size=None if gap else size)


def answers(rows,mode,i,model):
    for vec in features(inputs(rows,mode,i)):
        responses = model.query(vec,profile=PROFILE,complete=True)
        yield vec,tuple((r.phases,decide(r.counts,500000).phases,r.counts) for r in responses)


def seal(xs):
    data = list(xs)
    return [len(data),sha256(pack(data)).hexdigest()]


def capture(root):
    model=load()
    result = {}
    for i,r in enumerate(m.source(root)):
        rows = list(source(r))
        for mode in MODES:
            result[f'{mode}/{i}'] = seal(answers(rows,mode,i,model))
        check(result[f'scaled/{i}']==result[f'clean/{i}'])
    check(i==11 and sum(result[f'clean/{i}'][0] for i in range(12))==6088)
    return dict(model=digest(HERE/'model158.json'),archive=m.PUBLIC_SHA,entries=result)


if __name__=='__main__':
    folder,root = map(Path,sys.argv[1:3])
    save('model158',fit(folder),sys.argv[3:])
    save('sealed158',capture(root),sys.argv[3:])
