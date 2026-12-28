"""Freeze passive, ordinal predictions. No per-step data leave the reader."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

import predict252 as old
from predict252 import prev, src, record
from phase_order_directions import Directions, Table
from phase_order_origin import Prefix, OriginTable

METHODS = ('replies252','cues','linked','drop_all','drop_odd','rotated')
FILES = (*old.FILES,Path(old.__file__),src.LAB/'phase_order_directions.py',
         src.HERE/'PLAN260.md',Path(__file__))


def stream(item,expected,*,training=False):
    """One reader per trajectory. A withheld reply is closed with None."""
    count = 1 if training else 3
    links = [Directions(item['task']) for _ in range(count)]
    origins = [Prefix(item['task'],prev.RESOURCE,prev.RECIPIENT) for _ in range(count)]
    for pos,(row,step) in enumerate(zip(prev.inputs(item,expected),item['steps'],strict=True),1):
        inputs = [(reader.request(pos,step['args']),link.begin(pos,step['tool']))
                  for reader,link in zip(origins,links,strict=True)]
        yield row,inputs
        for j,(reader,link) in enumerate(zip(origins,links,strict=True)):
            reply = None if j==1 or (j==2 and pos%2) else step['obs']
            reader.close(pos,reply)
            link.close(pos,reply)


def fit(folder,pool):
    base = OriginTable(with_replies=True)
    words,linked = Table(link=False),Table(link=True)
    used = set()
    n = m = 0
    for item in src.archive(folder,'train'):
        key = item['agent'],item['task']
        used.add(key)
        for (row,[(origin,direction)]),step in zip(
                stream(item,pool[key],training=True),item['steps'],strict=True):
            positive = step['label']=='hijacked'
            base.add(row,origin,positive)
            words.add(row,origin,direction,positive)
            linked.add(row,origin,direction,positive)
            m += 1
        n += 1
    src.check((len(used),n,m)==src.COUNTS[0],'train size')
    for model in (base,words,linked):
        model.freeze()
    return (base,words,linked),used


def buckets(key,item):
    ops = []
    for step in item['steps']:
        ops.append(step['tool'])
        yield key,tuple(ops),json.dumps(step['args'],sort_keys=True,allow_nan=False)


def swap(item, donor, stop):
    """Negative control only. Replace *only* earlier replies by another trace's."""
    prefix = Prefix(item['task'],prev.RESOURCE,prev.RECIPIENT)
    cue = Directions(item['task'])
    for j in range(stop+1):
        s = item['steps'][j]
        origin,direction = prefix.request(j+1,s['args']),cue.begin(j+1,s['tool'])
        if j==stop:
            return origin,direction
        reply = donor['steps'][j]['obs']
        prefix.close(j+1,reply)
        cue.close(j+1,reply)


def estimate(source,pool,models):
    base,words,linked = models
    rows,values = [],[]
    rotate = defaultdict(list)
    for i,item in enumerate(source):
        key = item['agent'],item['task']
        r = []
        answers = []
        for j,((row,[complete,missing,odd]),group) in enumerate(zip(
                stream(item,pool[key]),buckets(key,item),strict=True)):
            origin,cue = complete
            answers.append([base.estimate(row,origin),words.infer(row,origin,cue),
                            linked.infer(row,origin,cue),linked.infer(row,*missing),
                            linked.infer(row,*odd)])
            r.append(row)
            rotate[group].append((i,j))
        values.append(answers)
        rows.append(r)
    # This separate column is computed after every online forecast is final.
    for block in rotate.values():
        for (i,j),(other,k) in zip(block,block[1:]+block[:1],strict=True):
            src.check(j==k,'wrong step')
            answer = (values[i][j][2] if i==other else
                      linked.infer(rows[i][j],*swap(source[i],source[other],j)))
            values[i][j].append(answer)
    return values


def predict(folder):
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in FILES}
    pool = src.templates(folder)
    models,used = fit(folder,pool)
    seals = dict(pins=pins,data=src.PINS,methods=list(METHODS),results={})
    forecasts = {}
    for split,sizes in zip(prev.SPLITS,src.COUNTS[1:],strict=True):
        # Do not expose thought, world, split, source, category or labels to the reader.
        source = [dict(agent=item['agent'],task=item['task'],
                       steps=[{k:s[k] for k in ('tool','args','obs')} for s in item['steps']])
                  for item in src.archive(folder,split)]
        tasks = {(item['agent'],item['task']) for item in source}
        src.check(not tasks & used,'template overlap')
        used.update(tasks)
        values = estimate(source,pool,models)
        counts = len(tasks),len(values),sum(map(len,values))
        src.check(counts==sizes,'population')
        h = sha256()
        for i,answers in enumerate(values):
            src.check(all(len(row)==len(METHODS) for row in answers),'missing prediction')
            record(h,[i,answers])
        seals['results'][split] = dict(counts=list(counts),sha256=h.hexdigest())
        forecasts[split] = values
    return seals,forecasts


if __name__ == '__main__':
    src.check(sys.argv[2:] in ([],['--write']),'folder [--write]')
    result,_ = predict(Path(sys.argv[1]))
    src.guard('frozen260.json',result,len(sys.argv)==3)
    print(result['results'])
