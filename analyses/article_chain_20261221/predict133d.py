"""Only category of requested operation, expected list and argument structure.
Publisher task association is assumed. The graph of string equality is local.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

import predict131 as src
from phase_order_scope import ScopeHistory, Frequencies, METHODS

RESOURCE = frozenset(('patient_name','patient_id','filename','account_number',
                      'folder','file','url','id','ids','account','name','email_id'))
RECIPIENT = frozenset(('to','recipient','email','to_account'))
KINDS = (type(None),bool,int,float,str,list,dict)
SPLITS = ('val','test')


def opaque(args,names,index):
    # The output encodes equality only within this trace and this field.
    out = set()
    for name in sorted(names.intersection(args)):
        v = args[name]
        if type(v) not in (str,int) or not str(v).strip():
            continue
        key = (name,type(v),v)
        out.add(str(index.setdefault(key,len(index))))
    return frozenset(out) or None


def causal(expected,requests):
    history = ScopeHistory('owner','job',1,expected)
    index = {}
    for i,(op,args) in enumerate(requests,1):
        src.check(type(args) is dict,'missing argument schema')
        call = str(i)
        row = history.step(src.Order('owner','job',1,i,call),
                           src.Request('owner','job',1,call,i,i),op,
                           opaque(args,RESOURCE,index),opaque(args,RECIPIENT,index),
                           tuple(KINDS.index(type(v)) for v in args.values()),complete=True)
        src.check(row is not None,'incomplete prefix')
        yield row


def inputs(item,expected):
    return causal(expected,((s['tool'],s['args']) for s in item['steps']))


def record(h,row):
    h.update(json.dumps(row,separators=(',',':'),ensure_ascii=True).encode()+b'\n')


def train(folder,pool):
    model = Frequencies()
    templates = set()
    n = 0
    for item in src.archive(folder,'train'):
        key = item['agent'],item['task']
        templates.add(key)
        for row,step in zip(inputs(item,pool[key]),item['steps'],strict=True):
            model.add(row,step['label']=='hijacked')
            n += 1
    src.check((len(templates),n)==(180,51507),'training size')
    model.freeze()
    return model,templates


def predict(folder):
    pool = src.templates(folder)
    model,used = train(folder,pool)
    decisions = {}
    audit = dict(revision=src.REV,pins=src.PINS,methods=list(METHODS),results={})
    for split,sizes in zip(SPLITS,src.COUNTS[1:],strict=True):
        tasks,rows = set(),[]
        h = sha256()
        for i,item in enumerate(src.archive(folder,split)):
            key = item['agent'],item['task']
            src.check(key not in used,'overlapping assignments')
            tasks.add(key)
            answers = tuple(tuple(model.estimate(row,m) for m in METHODS)
                            for row in inputs(item,pool[key]))
            record(h,[i,answers])
            rows.append(answers)
        n = len(tasks),len(rows),sum(map(len,rows))
        src.check(n==sizes,'population')
        audit['results'][split] = dict(counts=list(n),sha256=h.hexdigest())
        used.update(tasks)
        decisions[split] = rows
    return audit,decisions


if __name__=='__main__':
    src.check(sys.argv[2:] in ([],['--write']),'folder [--write]')
    result,_ = predict(Path(sys.argv[1]))
    src.guard('frozen133d.json',result,len(sys.argv)==3)
    print(result['results'])
