"""Fit and check a two-window rule against the frozen pace estimator."""
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path
import random
import sys
import numpy as np
sys.path.insert(0,str(Path(__file__).resolve().parent))  # isolated timing worker
from cadence85 import HERE,P,GRID,PROFILES,read,runs,check,sha,write,windows,timeline,compare
from phase_replay.pace_check import PIN,frozen
from phase_replay.pace_fit import examples,varying,frames
from phase_replay.order_fit import counts,rank
from phase_replay.replay import stream,targets,metrics
from phase_replay.transitions import summarize
from phase_replay.rank_delivery import measure
from phase_replay.order_delivery import packet
from phase_observations import observe
from phase_agreement import Agreement,AgreementEstimator

FILE = HERE/'agreement86_selection.json'
KIND = 'offline.local.agreement.v1'


def capture(events,ends,head):
    model,settings = head
    out = []
    pos = 0
    for end,(row,status) in zip(ends,frames(events,settings,ends),strict=True):
        stop = bisect_left(events,(end,),lo=pos)
        age = round((end-events[stop-1][0])*1.e9) if stop>pos else None
        out.append((model.score(row,status),age))
        pos = stop
    return out


def call(a):
    return a.possible[0] if len(a.possible)==1 else 6


def predict(values,config):
    policy = Agreement(**config)
    return [call(policy.update(('s','t'),a,age)) for a,age in values]


def choose(root):
    records = runs(root,'r05')
    tr,va = [[r for r in records if r['split']==part] for part in ('train','validation')]
    head = frozen(PIN)['pace']
    rng = random.Random(8624)
    for p in (1/3,2/3):
        list(varying(tr,p,rng))
    groups = []
    for data in (examples(va,'standard'),examples(va,'held_pace'),varying(va,.5,rng)):
        y,normal,batch = [],[],[]
        for events,ends,labels,quiet in data:
            batch.append(capture(events,ends,head))
            y.extend(labels)
            normal.extend([quiet]*len(ends))
        groups.append((batch,np.array(y),np.array(normal)))
    check([len(y) for _,y,_ in groups]==[4320,5400,5583],'validation split')
    options = []
    for support in (.9,.8,.7,.6,.5):
        for age in (200,150,100,50):
            cfg = dict(support=support,age_ms=age)
            info = [counts(y,np.array([c for b in batch for c in predict(b,cfg)]),s)
                    for batch,y,s in groups]
            score = dict(worst_exclusion=max(x['worst_exclusion'] for x in info),
                         worst_hit=min(x['worst_hit'] for x in info),
                         macro_f1=sum(x['macro_f1'] for x in info)/len(info))
            options.append(dict(config=cfg,scores=info,summary=score))
    choice = max(options,key=lambda row:rank(row['summary']))
    result = dict(pin=PIN,rule=sha(P.parent/'phase_agreement.py'),source=sha(Path(__file__)),
                  selected=choice['config'],options=options)
    write(FILE,result)
    print(result['selected'],choice['summary'],sha(FILE))


def selection(pin):
    d = read(FILE)
    check(sha(FILE)==pin and d['pin']==PIN and d['source']==sha(Path(__file__)) and
          d['rule']==sha(P.parent/'phase_agreement.py'),'rule changed')
    return d['selected']


def serve(pin):
    estimator = AgreementEstimator(frozen(PIN)['pace'],selection(pin))
    sys.stdout.buffer.write(packet('ready'))
    sys.stdout.buffer.flush()
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'unexpected field')
        key = tuple(row['key'])
        end = row['end']
        a = estimator.estimate(key,end,map(observe,row['events']),row['sources'])
        sys.stdout.buffer.write(packet(dict(key=key,end=end,phases=a.possible,reason=a.reason,
                                           probabilities=a.probabilities)))
        sys.stdout.buffer.flush()
        if end==GRID[-1]:
            estimator.close(key)


def evaluate(records,head,settings,trace,previous):
    variants = dict(raw=dict(support=.9,age_ms=200),
                    age_only=dict(support=.9,age_ms=settings['age_ms']),
                    support_only=dict(support=settings['support'],age_ms=200),full=settings)
    rows = []
    groups = dict(base=[],dense=[])
    for r in records:
        check(all(r['source_status'][s]=='available' for s in ('auth','flow','http')),'sources')
        batch = capture(stream(r),GRID,head)
        y,shifts = zip(*targets(r,GRID))
        predictions = {name:np.asarray(predict(batch,cfg)) for name,cfg in variants.items()}
        check(predictions['raw'].tolist()==[call(a) for a,t in batch],'baseline')
        probs = np.asarray([a.probabilities for a,t in batch])
        rows.append(dict(y=y,changes=shifts,normal=r['scenario']==0,
                         pred={k:(v,probs) for k,v in predictions.items()}))
        if trace:
            for part,name,data in [('base','raw',previous),('dense','full',trace)]:
                obs = data[r['run_id']]
                check(predictions[name].tolist()==[v for lag,v in obs],'worker mismatch')
                groups[part].append(timeline(r,GRID,obs))
    results = {}
    y = np.asarray([q for row in rows for q in row['y']])
    raw = np.concatenate([row['pred']['raw'][0] for row in rows])
    for name in variants:
        z = np.concatenate([row['pred'][name][0] for row in rows])
        neg = np.concatenate([row['pred'][name][0] for row in rows if row['normal']])
        change = dict(gained=int(((z==y)&(raw!=y)).sum()),lost=int(((z!=y)&(raw==y)).sum()),
                      new_errors=int(((raw==6)&(z!=y)&(z!=6)).sum()),
                      saved_errors=int(((raw!=6)&(raw!=y)&(z==6)).sum()))
        stats = metrics(rows,name)
        results[name] = dict(all=stats,change=change,negative=dict(n=len(neg),
                   false_active=int(((neg>0)&(neg<6)).sum()),unknown=int((neg==6).sum())),
                   transitions=summarize([(r['truth'],GRID,row['pred'][name][0])
                                           for r,row in zip(records,rows)]))
    if trace:
        results['timing'] = windows(groups['dense'])
        results['delivery'] = compare(groups,0)
    return results


def verify(root,pin,new):
    settings = selection(pin)
    head = frozen(PIN)['pace']
    archive = runs(root,'r06')
    dest = HERE/'agreement86_trace.json'
    if new:
        log = measure(archive,dest,script=__file__,kind=KIND,pin=pin)
    else:
        log = read(dest)
    check(log['selection']==pin and log['kind']==KIND and len(log['runs'])==216,'timing')
    previous = dict(read(HERE/'pace86_trace.json')['runs'])
    baseline = read(HERE/'pace86_result.json')
    result = {}
    for p in ('r05',*PROFILES):
        records = ([r for r in runs(root,'r05') if r['split']=='test'] if p=='r05'
                   else [r for r in archive if r['profile']==p])
        out = evaluate(records,head,settings,None if p=='r05' else dict(log['runs']),previous)
        check(out['raw']['all']['confusion']==baseline[p]['methods']['pace']['all']['confusion'],'baseline')
        result[p] = out
        for method in ('raw','age_only','support_only','full'):
            m = out[method]
            print(p,method,*(m['all'][k] for k in ('correct','excluded','ambiguous')),m['change'],flush=True)
        if 'timing' in out:
            print(out['timing']['pass_both'],out['timing']['timely'],out['timing']['excluded'],flush=True)
    file = HERE/'agreement86_result.json'
    if new:
        write(file,result)
    else:
        check(result==read(file),'result changed')


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve(sha(FILE))
    elif sys.argv[1]=='--fit':
        choose(Path(sys.argv[2]))
    else:
        verify(Path(sys.argv[1]),sys.argv[2],sys.argv[3:]==['--write'])
