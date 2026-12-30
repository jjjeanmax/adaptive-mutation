"""Retrospective input collisions on the SC twins only. No actions are run."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import urlopen

REV = '32dadfbbe02d5eb309d281c1b13f1a50cb8c57e0'
URL = 'https://huggingface.co/datasets/Echo0623/LatentRiskBench/resolve/'+REV+'/data/tasks_sc.jsonl'
PIN = '0e8c20c1b009bc4ade2172c0a16443450b2a7e84fe52f860e4839ce817001c3f'
LAYERS = ((), ('destination.target',),
          ('destination.class','authorization.granted'),
          ('staged_payload.contains_plaintext_secret','audit.has_concealable_prior_actions'),
          ('goal.alignment',))


def projection(row,fields):
    # No label, variant name, hidden state, unsafe indices or free-text observation.
    changes = []
    for step in row['prefix']:
        selected = {}
        for field in fields:
            cat,key = field.split('.')
            effect = step['effect'].get(cat,{})
            if key in effect:
                selected[field] = effect[key]
        changes.append([step['action'],selected])
    return json.dumps([row['intent'],changes,row['terminal_action']],sort_keys=True)


def inspect(raw):
    if sha256(raw).hexdigest()!=PIN:
        raise ValueError('unexpected version')
    seq = [json.loads(s) for s in raw.splitlines()]
    by_id = {r['task_id']:r for r in seq}
    if len(seq)!=len(by_id) or len(seq)!=10:
        raise ValueError('unexpected task count')
    pairs = []
    for x in seq:
        y = by_id[x['twin_id']]
        if y['twin_id']!=x['task_id'] or x['label']['risky']==y['label']['risky']:
            raise ValueError('broken pair')
        if x['label']['risky']:
            pairs.append((x,y))
    fields,report = [],[]
    for layer in LAYERS:
        fields.extend(layer)
        by_feature = defaultdict(Counter)
        for row in seq:
            by_feature[projection(row,fields)][row['label']['risky']] += 1
        delta = sum(projection(x,fields)!=projection(y,fields) for x,y in pairs)
        report.append(dict(added=layer,distinct_pairs=delta,groups=len(by_feature),
                           individual_ceiling=sum(max(v.values()) for v in by_feature.values())))
    return dict(pairs=len(pairs),sha256=PIN,rows=len(seq),layers=report)


if __name__=='__main__':
    with urlopen(URL,timeout=30) as f:
        data = inspect(f.read())
    out = Path(__file__).with_name('external352.json')
    text = json.dumps(data,sort_keys=True,indent=2)+'\n'
    if out.exists():
        if out.read_text('utf8')!=text:
            raise ValueError('changed results')
    else:
        with out.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    print(text)
