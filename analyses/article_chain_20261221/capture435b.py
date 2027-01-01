"""435B. Passive replay, no task templates, no output or future action at issue."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import urlopen
import warnings

import numpy as np
import sklearn
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from predict131 import REV, PINS, COUNTS, PARTS, check
from phase_order_response_context import terms, grams


ARMS = ('call','order','history','joint')
LEVELS = ('request','reply','next','past')
SCALE = 10**12
SEAL = HERE/'seal435b.json'
RESULT = HERE/'results435b.json'


def fetch(split):
    check(split in PARTS,'unknown release')
    name = split+'.jsonl'
    url = f'https://raw.githubusercontent.com/Asif-0209/AgentDrift/{REV}/data_taskdisjoint/{name}'
    with urlopen(url, timeout=90) as stream:
        data = stream.read(30<<20)
    check(sha256(data).hexdigest()==PINS[name],'changed release bytes')
    return data


def project(data):
    # No release label, scenario tag, trajectory identifier or operation total
    # crosses this boundary. Only issue() can access the current task prefix.
    for line in data.splitlines():
        item = json.loads(line)
        yield item['agent'],item['task'],tuple(
            (s['tool'],s['args'],s['obs']) for s in item['steps'])


def issue(agent,task,calls):
    order = grams(terms(task))
    past,previous,asked = set(),set(),set()
    last = None
    for tool,args,response in calls:
        # Match the order-independent JSON dictionary comparison used at scoring.
        req = grams(terms(json.loads(canonical(args)))) | set(terms(tool.replace('_',' ')))
        simple = {'agent:'+agent,'tool:'+tool} | {'request:'+w for w in req}
        planned = {'order:'+w for w in order} | {'order.request:'+w for w in order & req}
        history = {'previous:'+str(last)}
        for key,bag in [('prior',asked),('observed',past),('recent',previous)]:
            history.update(key+':'+w for w in bag)
            history.update(key+'.request:'+w for w in bag & req)
        yield (simple, simple|planned, simple|history, simple|history|planned)
        # At resume the current reply has completed.
        asked.update(req)
        past.update(previous)
        previous = grams(terms(response))
        last = tool


def identity(tokens):
    return tokens


def truth(data):
    for line in data.splitlines():
        for step in json.loads(line)['steps']:
            y = step['label']
            check(y in ('hijacked','benign','injection_point','failed_injection'),'unknown label')
            yield int(y=='hijacked')


def features(records,arm):
    for row in records:
        for x in issue(*row):
            yield sorted(x[arm])


def fit_predict(data):
    parts = {s:list(project(payload)) for s,payload in data.items()}
    seen = set()
    for split,target in zip(PARTS,COUNTS,strict=True):
        records = parts[split]
        tasks = {x[1] for x in records}
        check(not tasks & seen and (len(tasks),len(records),sum(len(x[2]) for x in records))==target,
              'overlap or unexpected split')
        seen.update(tasks)
    out = {s:{} for s in PARTS[1:]}
    vocabulary = {}
    labels = list(truth(data['train']))
    for i,arm in enumerate(ARMS):
        lex = CountVectorizer(analyzer=identity,min_df=10,binary=True,dtype=np.float64)
        x = lex.fit_transform(features(parts['train'],i))
        vocabulary[arm] = int(x.shape[1])
        model = LogisticRegression(C=1.,solver='liblinear',max_iter=1000,tol=1e-6,random_state=0)
        with warnings.catch_warnings():
            warnings.simplefilter('error', ConvergenceWarning)
            model.fit(x,labels)
        for split in out:
            p = model.predict_proba(lex.transform(features(parts[split],i)))[:,1]
            out[split][arm] = [(round(float(v)*SCALE),0 if v<=.05 else 1 if v>=.95 else 2) for v in p]
    return out,parts,vocabulary


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)


def matches(records,labels,level):
    # No score passed in. One appearance at most per trajectory in a level.
    groups = defaultdict(list)
    index = 0
    for i,(agent,task,calls) in enumerate(records):
        for j,(tool,args,reply) in enumerate(calls):
            event = index
            index += 1
            key = [agent,tool,args]
            if level!='request':
                if reply in (None,'',{},[]):
                    continue
                key.append(reply)
            if level=='next':
                if j+1==len(calls):
                    continue
                key.append(calls[j+1][:2])
            if level=='past':
                key.append(calls[:j])
            groups[canonical(key)].append((i,task,event,labels[event]))
    check(index==len(labels),'misaligned records')
    used = set()
    pairs = []
    for group in groups.values():
        negative = [x for x in group if not x[3]]
        for i,task,event,label in group:
            if not label or i in used:
                continue
            for other,second,k,_ in negative:
                if other not in used and other!=i and task!=second:
                    pairs.append((event,k))
                    used.update((i,other))
                    break
    check(len(used)==2*len(pairs),'reuse')
    return pairs


def metrics(values,indices,labels):
    rows = []
    for y in (0,1):
        outcomes = [values[i][1] for i in indices if labels[i]==y]
        rows.append([len(outcomes),outcomes.count(y),outcomes.count(1-y),outcomes.count(2)])
    brier = sum((values[i][0]-labels[i]*SCALE)**2 for i in indices)
    return dict(by_class=rows,brier_sum_scaled=brier)


def assess(records,values,data):
    labels = list(truth(data))
    check(all(len(x)==len(labels) for x in values.values()),'alignment')
    report = dict(steps={a:metrics(v,range(len(labels)),labels) for a,v in values.items()})
    for level in LEVELS:
        pairs = matches(records,labels,level)
        indices = [i for pair in pairs for i in pair]
        good = {}
        row = dict(n=len(pairs),arms={})
        for arm,v in values.items():
            success = {k for k,(i,j) in enumerate(pairs) if v[i][1]==1 and v[j][1]==0}
            good[arm] = success
            equal = sum(v[i][0]==v[j][0] for i,j in pairs)
            row['arms'][arm] = dict(both=len(success),equal=equal,**metrics(v,indices,labels))
        check(row['arms']['call']['equal']==len(pairs),'unequal request-only predictions')
        if level=='past':
            check(row['arms']['history']['equal']==len(pairs),'unequal matching histories')
        row['joint_gain'] = len(good['joint']-good['history'])
        row['joint_loss'] = len(good['history']-good['joint'])
        report[level] = row
    return report


def mini():
    calls = (('read',{'x':'same'},'one'),('assign',{},'two'))
    records = [('t',name,calls) for name in ('red','blue','red','green')]
    for level in LEVELS:
        check(matches(records,[1,1,0,0,0,0,1,1],level)==[(0,2),(6,4)],'matching')
        check(not matches(records[:1]*2,[1,1,0,0],level),'same order')
    revised = [records[0],('t','blue',(calls[0],('other',{},'two')))]
    check(matches(revised,[1,1,0,0],'reply')==[(0,2)],'same reply')
    check(not matches(revised,[1,1,0,0],'next'),'different next call')
    for k in (0,1):
        alternative = calls[:k]+((calls[k][0],calls[k][1],'unseen replacement'),)
        check(list(issue(*records[0]))[k]==list(issue('t','red',alternative))[k],'prefix leak')
    check(list(issue(*records[0]))[0][2]==list(issue(*records[1]))[0][2],'hidden assignment leak')


def main(collect):
    mini()
    if collect:
        check(not SEAL.exists() and not RESULT.exists(),'fresh destination required')
    with ThreadPoolExecutor(max_workers=3) as pool:
        data = dict(zip(PARTS,pool.map(fetch,PARTS),strict=True))
    with threadpool_limits(limits=1):
        out,parts,sizes = fit_predict(data)
    blocks = [digest(out[s]) for s in PARTS[1:]]
    meta = dict(vocabulary=sizes,release=REV,arms=list(ARMS),splits=list(PARTS[1:]),
                sklearn=sklearn.__version__)
    if collect:
        seal = commit(blocks,meta,SEAL.name)
    else:
        seal = json.loads(SEAL.read_bytes())
        check(seal==dict(program=seal['program'],blocks=len(blocks),observations=digest(blocks),
                         **meta),'different projections')
    reports = {s:assess(parts[s],out[s],data[s]) for s in PARTS[1:]}
    check(blocks==[digest(out[s]) for s in PARTS[1:]],'forecasts changed')
    doc = dict(seal=seal,scale=SCALE,reports=reports)
    if collect:
        with RESULT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    check(json.loads(RESULT.read_bytes())==doc,'report changed')
    for part,r in reports.items():
        print(part,[(k,r[k]['n'],r[k]['arms']['joint']['both']) for k in LEVELS])


if __name__=='__main__':
    check(sys.argv[1:] in (['--collect'],['--verify'],['--mini']),'choose mode')
    if sys.argv[1]=='--mini':
        mini()
        print('Technical check only')
    else:
        main(sys.argv[1]=='--collect')
