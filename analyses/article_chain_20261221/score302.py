"""Evaluate the frozen, label-free traces. No future information in forecasts."""
from collections import Counter, defaultdict
from fractions import Fraction as F
import json
from pathlib import Path
import sys
from capture302 import ARMS, HERE, NAMES, SEAL, encode, must, project, roster, rows, u
from bound299c import power

PIN = 'b0605d7e231d379d0112d596e6d9e88ff13092ddff7c4693508c863c5ec30b5d'
DEST = HERE/'scores302.json'


class Matrix:
    def __init__(self):
        self.ids = [set(),set()]
        self.actors = [set(),set()]
        self.bins = [{0:Counter(),1:Counter()} for _ in ARMS]
        self.count = {name:Counter() for name in ARMS}

    def add(self,r,y):
        meta,features,values = r
        self.ids[y].add(meta[2])
        self.actors[y].add(meta[3])
        for name,b,key,(s,v) in zip(ARMS,self.bins,features,values,strict=True):
            b[y][tuple(key)] += 1
            self.count[name].update(n1=y,n0=1-y,tp=v*y,fp=v*(1-y),unknown=int(not s))

    def pair(self,no,yes):
        self.add(no,0)
        self.add(yes,1)
        for i,name in enumerate(ARMS):
            a,x = no[2][i]
            b,y = yes[2][i]
            self.count[name].update(higher=int(b>a),equal=int(b==a),lower=int(b<a),
                                    correct_both=(1-x)*y,reversed=x*(1-y),
                                    identical=int(no[1][i]==yes[1][i]))

    def export(self):
        for name,b in zip(ARMS,self.bins,strict=True):
            c = self.count[name]
            must(sum(b[1].values())==c['n1'] and sum(b[0].values())==c['n0'])
            c['shared_attack'] = sum(b[1][x] for x in b[0])
            c['shared_benign'] = sum(b[0][x] for x in b[1])
            c['bound'] = str(power(b[0],b[1])) if b[0] and b[1] else None
        return dict(actors=list(map(len,self.actors)), sessions=list(map(len,self.ids)),
                    result=self.count, bins=[[[list(x),b[0][x],b[1][x]]
                    for x in sorted(set(b[0])|set(b[1]))] for b in self.bins])


def keys(meta):
    _,_,sid,account,*op = meta
    return (account,*op),tuple(op)


def summary(folder,name,info):
    path = folder/(name+'-calls.jsonl')
    must(u.digest(path)==info['signature'])
    labels = roster(project(folder,name,'reference'))
    outcomes = {}
    for actor,day,outcome in rows(project(folder,name,'outcomes')):
        must(outcome in ('executed','attempted','refused','no_attempt') and (actor,day) not in outcomes)
        outcomes[actor,day] = outcome
    counts = Counter(t[2] for t in labels.values())
    days = {tuple(t[:2]) for t in labels.values() if t[2]}
    dayview = defaultdict(set)
    pos = [defaultdict(list),defaultdict(list)]
    all_calls = Matrix()
    unknown = set()
    unresolved = Counter()
    num = 0
    by_op = Counter()
    actual = [set(),set()]
    session_flags = {n:set() for n in ARMS}
    with path.open('rb') as f:
        last = (-1,'')
        for line in f:
            r = json.loads(line)
            meta,features,values = r
            stamp,day,sid,actor,svc,op,obj,arg = meta
            must((stamp,sid)>=last)
            last = (stamp,sid)
            num += 1
            if sid not in labels:
                unknown.add(sid)
                unresolved['n'] += 1
                for n,(_,v) in zip(ARMS,values,strict=True):
                    unresolved[n] += v
                continue
            owner,when,y = labels[sid]
            must((owner,when)==(actor,day))
            all_calls.add(r,y)
            actual[y].add(sid)
            for n,(s,v) in zip(ARMS,values,strict=True):
                if v:
                    session_flags[n].add(sid)
            by_op[f'{svc}/{op}/{y}'] += 1
            if y:
                for group,k in zip(pos,keys(meta),strict=True):
                    group[k].append(r)
                dayview[actor,day].add('covered')
                for n,(s,v) in zip(ARMS,values,strict=True):
                    if v:
                        dayview[actor,day].add(n)
    must(num==info['counts']['n'])
    cmp = [Matrix(),Matrix()]
    pairs = [Counter(),Counter()]
    index = [Counter(),Counter()]
    with path.open('rb') as f:
        for line in f:
            r = json.loads(line)
            if r[0][2] not in labels or labels[r[0][2]][2]:
                continue
            for j,k in enumerate(keys(r[0])):
                candidates = pos[j].get(k)
                if candidates and index[j][k]<len(candidates):
                    t = candidates[index[j][k]]
                    index[j][k] += 1
                    cmp[j].pair(r,t)
                    pairs[j]['/'.join(t[0][4:6])] += 1
                    pairs[j]['same_day'] += t[0][1]==r[0][1]
    measured = defaultdict(Counter)
    for k,outcome in outcomes.items():
        measured[outcome]['n'] += 1
        measured[outcome].update(dayview[k])
    alerts = {name:[sum(labels[sid][2]==y for sid in ids) for y in [0,1]]
              for name,ids in session_flags.items()}
    return dict(roster=[counts[0],counts[1]],covered=list(map(len,actual)),by_op=by_op,
                all=all_calls.export(),exact=cmp[0].export(),other=cmp[1].export(),
                ops=pairs,days=measured,absent=[len(days-outcomes.keys()),len(outcomes.keys()-days)],
                session_alerts=alerts,unresolved=unresolved,missing_sessions=len(unknown))


def score(folder):
    must(u.digest(SEAL)==PIN)
    doc = json.loads(SEAL.read_bytes())
    result = {}
    for name in NAMES[1:]:
        result[name] = m = summary(folder,name,doc['files'][name])
        print(name,m['exact']['result']['use'],flush=True)
    return encode({'data':result,'capture':PIN,'program':u.digest(Path(__file__)),
                   'bound':u.digest(HERE/'bound299c.py')})


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    raw = score(Path(sys.argv[1]))
    if sys.argv[2:]==['--write']:
        with DEST.open('xb') as f:
            f.write(raw)
    must(DEST.read_bytes()==raw)
    print(u.digest(DEST))
