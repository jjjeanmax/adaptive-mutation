"""First-cut count comparison. Store only an aggregate and a commitment."""
from collections import Counter
import csv
from hashlib import file_digest,sha256
import json
from operator import itemgetter
from pathlib import Path
import sys

import context148 as ctx
from context148 import old,base,TP,BP,FP,check,HERE,pc
from guide import stamp_of
import phase_case_multiplicity as mult

LOCK = HERE/'sealed156.json'
VIEWS = ('plain','total','presence','typed','hidden','empty')
FIELDS = ('Category','DetectorId','AlertTitle','MitreTechniques','EntityType','EvidenceRole')


def read(lines):
    data = csv.reader(lines,strict=True)
    names = next(data)
    check(len(set(names))==len(names),'duplicate header')
    index = itemgetter(*(names.index(k) for k in ('OrgId','IncidentId','Timestamp','IncidentGrade')))
    token = itemgetter(*(names.index(k) for k in FIELDS))
    fields = {k:names.index(f) for k,f in old.FIELDS.items()}
    stamps,labels,first,items,intern = {},{},{},{},{}
    elsewhere,excluded = {},set()
    n = 0
    for row in data:
        n += 1
        check(len(row)==len(names),'bad column count')
        org,key,ts,label = index(row)
        check(org.isdecimal() and key.isdecimal() and ts and label in (TP,BP,FP),'invalid record')
        key = int(org),int(key)
        check(labels.setdefault(key,label)==label,'contradictory grades')
        sig = token(row)
        kind = sig[4]
        if base.sample(key[0])=='fit':
            for k,idx in fields.items():
                if kind!=k and row[idx]:
                    o = k,row[idx]
                    if o not in excluded and elsewhere.setdefault(o,key[0])!=key[0]:
                        excluded.add(o)
        if ts not in stamps:
            if len(stamps)>250000:
                stamps.clear()
            stamps[ts] = stamp_of(ts)
        t = stamps[ts]
        if key not in first or t<first[key]:
            items[key] = set()
            first[key] = t
        if t==first[key]:
            obj = None
            if kind in fields and row[fields[kind]].strip():
                obj = kind,row[fields[kind]]
            items[key].add((intern.setdefault(sig,sig),obj))
        if n%1000000==0:
            print(n,flush=True)
    return items,labels,excluded,n


def inputs(path):
    def pin():
        with path.open('rb') as f:
            check(file_digest(f,'sha256').hexdigest()==base.SHA,'different archive')
    pin()
    with path.open(encoding='utf-8-sig',newline='') as f:
        items,labels,excluded,n = read(f)
    pin()
    check(n==4147992 and len(labels)==303220 and items.keys()==labels.keys(),'coverage')
    obs,cache = {},{}
    while items:
        key, rows = items.popitem()
        raw = mult.views((sig,None if obj in excluded else obj) for sig,obj in rows)
        obs[key] = tuple(cache.setdefault(x,x) for x in raw)
    return obs,labels


def pin_code():
    paths = (Path(__file__),HERE/'PLAN156.md',Path(mult.__file__),Path(pc.__file__),
             Path(old.__file__),Path(ctx.__file__),Path(base.__file__),Path(sys.modules['guide'].__file__))
    return {p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for p in paths}


def forecast(obs, train):
    check(all(base.sample(k[0])=='fit' for k in train),'out-of-group label')
    model = mult.Profile((obs[k][0],y) for k,y in train.items())
    cache,guards = {},{}
    scores = {v:{} for v in VIEWS}
    digest = sha256()
    by_side = Counter()
    for k in sorted(obs):
        side = base.sample(k[0])
        if side=='fit':
            continue
        by_side[side]+=1
        x = obs[k]
        if x not in cache:
            full,lost,empty = x
            rates = model.rates(full) + (model.rates(lost)[3],model.rates(empty)[3])
            safe = tuple(model.guarded(v,max_missing=n) for v,n in zip(x,(0,1,None),strict=True))
            check(safe[0]==pc.verdict(*rates[3][:2]) and
                  all(ans & safe[0]==safe[0] for ans in safe),'mask containment')
            cache[x] = rates,safe
        rates,guards[k] = cache[x]
        for tag,v in zip(VIEWS,rates,strict=True):
            scores[tag][k] = v
        digest.update((json.dumps([k,x,rates,guards[k]],separators=(',',':'))+'\n').encode())
    check(by_side=={'control':74034,'test':59078} and len(train)==113866,'different split')
    lock = dict(code=pin_code(),csv_sha256=base.SHA,split=by_side,train=len(train),
                predictions_sha256=digest.hexdigest())
    return lock,scores,guards


def run(path, create=False):
    obs,labels = inputs(path)
    train = {k:int(labels[k]==TP) for k in obs if base.sample(k[0])=='fit' and labels[k]!=FP}
    lock,scores,guards = forecast(obs,train)
    if create:
        with LOCK.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(lock,sort_keys=True,indent=2)+'\n')
    check(json.loads(LOCK.read_bytes())==lock,'prediction drift')
    print(lock['predictions_sha256'],flush=True)
    if not create:
        return obs,labels,scores,guards


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'arguments')
    run(Path(sys.argv[1]),bool(sys.argv[2:]))
