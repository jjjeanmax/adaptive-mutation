"""Passive GUIDE timing diagnostic. No raw cases or pseudonyms leave the host.

Before resolving grades: previous organization-specific signal on the actual
same object vs same type and no history. Use category, role and kind, never
the values of any opaque identifier. Other organizations only supply training
cases with last recorded stamp strictly earlier than the query by a day.
The actual grade publication time is absent. This is a retrospective test,
not a real-time validation. No training on either evaluation split.
"""
from collections import Counter, defaultdict
from hashlib import file_digest,sha256
from itertools import groupby
import json
from pathlib import Path
import sys

import holdout171 as h
from holdout171 import check,ctx,old,TP,BP,FP
from guide import stamp_of

SOURCE = 'e2bbc7bea6bf9f66d23af039ae79e69c22e911f3469aceba53982dcc10138f23'
RESULT = h.HERE/'prior172.json'
DAY = h.base.DAY
VIEWS = ('signal','type','identity','day_late')


def read(path):
    def pin():
        with path.open('rb') as f:
            check(file_digest(f,'sha256').hexdigest()==h.base.SHA,'different archive')
    pin()
    with path.open(encoding='utf-8-sig',newline='') as f:
        cases,first,labels,excluded,n = old.read(f)
    pin()
    check(len(cases)==len(labels)==303220 and n==4147992,'incomplete file')
    # The historical filler blacklist is used only to reproduce prior pair
    # membership. Online cutoffs below do not require access to this list.
    by_org = defaultdict(list)
    signals = defaultdict(list)
    lasts = {}
    while cases:
        key,rows = cases.popitem()
        org,case = key
        at = first.pop(key)
        sig = tuple(sorted({s for t,_,s,_ in rows if t==at}))
        objects = frozenset(o for t,_,_,o in rows if t==at and o and o not in excluded)
        by_org[org].append((at,case,ctx.pc.Observation(sig,objects)))
        lasts[key] = max(t for t,_,_,_ in rows)
        # Discard repeated identical facts about this role at the same time.
        facts = {(t,case,(s[0],s[4],s[5]),o) for t,_,s,o in rows if t==at or o}
        signals[org].extend(facts)
    return by_org,labels,signals,lasts


def filler_cutoffs(path):
    """Time at which two reference organizations used a token out of type."""
    import csv
    known = defaultdict(dict)
    removed = {}
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader = csv.reader(f,strict=True)
        header = next(reader)
        fields = {k:header.index(v) for k,v in old.FIELDS.items()}
        for row in reader:
            org = int(row[1])
            if h.base.sample(org)!='fit':
                continue
            t = stamp_of(row[4])
            for kind,col in fields.items():
                if kind==row[12] or not row[col]:
                    continue
                key = kind,row[col]
                if key in removed and removed[key]<=t:
                    continue
                times = known[key]
                times[org] = min(t,times.get(org,t))
                if len(times)>=2:
                    removed[key] = sorted(times.values())[1]
                    if len(times)>2:
                        del times[max(times,key=times.get)]
    with path.open('rb') as f:
        check(file_digest(f,'sha256').hexdigest()==h.base.SHA,'source changed')
    check(len(removed)==602,'expected 171 source')
    return removed


def select(by_org):
    return {side:h.prepare(by_org,defaultdict(lambda:3),side)[1] for side in ('control','test')}


def prior(history,items,t,identity):
    repeated = changed_role = changed_category = False
    nearest = 0
    count = 0
    for (cat,kind,role),obj in items:
        entry = history.get(obj if identity else kind)
        if entry is None:
            continue
        previous,categories,roles,n = entry
        check(previous<t,'future evidence')
        repeated = True
        changed_role |= bool(roles-{role})
        changed_category |= bool(categories-{cat})
        lag = t-previous
        nearest = max(nearest,3 if lag<=60*1000000 else 2 if lag<=3600*1000000
                      else 1 if lag<=DAY else 0)
        count = max(count,min(n,3))
    return (int(repeated),int(changed_role),int(changed_category),nearest,count)


def add(history,items,t):
    for key,records in items.items():
        categories = {token[0] for token in records}
        roles = {token[2] for token in records}
        n = history[key][3] if key in history else 0
        history[key] = (t,categories,roles,n+1)


def observe(rows,cutoffs):
    """All updates of a timestamp are applied after every first observation."""
    from collections import deque
    seen = set()
    actual,control,lagged = {},{},{}
    pending = deque()
    for t,batch in groupby(sorted(rows,key=lambda x:x[0]),key=lambda x:x[0]):
        while pending and pending[0][0]+DAY<t:
            stamp,tokens = pending.popleft()
            add(lagged,tokens,stamp)
        new,typed,exact = defaultdict(list),defaultdict(set),defaultdict(set)
        for _,case,token,obj in batch:
            if obj and obj in cutoffs and cutoffs[obj]<t:
                obj = None
            if case not in seen:
                new[case].append((token,obj))
            if obj:
                exact[obj].add(token)
                typed[token[1]].add(token)
        for case,events in new.items():
            shape = tuple(sorted(set(x for x,_ in events)))
            objects = {(x,o) for x,o in events if o is not None}
            features = ((),prior(control,objects,t,False),prior(actual,objects,t,True),
                        prior(lagged,objects,t,True))
            yield case,t,(shape,features)
        seen.update(new)
        add(actual,exact,t)
        add(control,typed,t)
        pending.append((t,exact))

def forecast(records,training):
    """First feature for each case. No evaluation labels are accepted here."""
    check(all(h.base.sample(k[0])=='fit' and y in (TP,BP) and end>=records[k][0]
              for k,(y,end) in training.items()),'invalid training data')
    ready = iter(sorted((end,k,int(y==TP)) for k,(y,end) in training.items()))
    nxt = next(ready,None)
    by_sig = defaultdict(lambda:[0,0])
    tables = [defaultdict(lambda:[0,0]) for _ in VIEWS]
    answers = {}
    pin = sha256()
    for t,k in sorted((stamp,k) for k,(stamp,_) in records.items() if h.base.sample(k[0])!='fit'):
        while nxt and nxt[0]+DAY<t:
            _,candidate,y = nxt
            signature,features = records[candidate][1]
            for table,feature in zip(tables,features,strict=True):
                value = table[signature,feature]
                value[0] += y
                value[1] += 1
            by_sig[signature][0] += y
            by_sig[signature][1] += 1
            nxt = next(ready,None)
        signature,features = records[k][1]
        scores = []
        for table,feature in zip(tables,features,strict=True):
            raw = table.get((signature,feature),(0,0))
            use = raw if raw[1]>=20 else by_sig.get(signature,(0,0))
            scores.append((*use,raw[1]>=20) if use[1]>=20 else (0,0,False))
        answers[k] = tuple(scores)
        pin.update((json.dumps([k,signature,features,scores],separators=(',',':'))+'\n').encode())
    return answers,pin.hexdigest()


def choice(rate,strict):
    y,n,_ = rate
    if n==0:
        return 3
    return ctx.pc.verdict(y,n) if strict else (2 if 2*y>=n else 1)


def measure(pairs,answers,records,i):
    c = Counter(dict(correct=0,reversed=0,tied=0,unscored=0,
                     feature_changed=0,role_changed=0,category_changed=0,
                     role_or_category_changed=0,any_prior=0,both_prior=0,supported=0))
    def empty():
        return dict(both=0,opposite=0,tp=0,bp=0,miss_tp=0,miss_bp=0,ambiguous=0)
    thresholds = {'half':empty(),'strict':empty()}
    for t,b in pairs:
        _,ft = records[t][1]
        _,fb = records[b][1]
        if i:
            c['feature_changed'] += int(ft[i]!=fb[i])
            c['role_changed'] += int(ft[i][1]!=fb[i][1])
            c['category_changed'] += int(ft[i][2]!=fb[i][2])
            c['role_or_category_changed'] += int(ft[i][1:3]!=fb[i][1:3])
            c['any_prior'] += int(ft[i][0] or fb[i][0])
            c['both_prior'] += int(ft[i][0] and fb[i][0])
        x,y = answers[t][i],answers[b][i]
        c['supported'] += int(x[2] and y[2])
        if not x[1] or not y[1]:
            c['unscored'] += 1
        else:
            d = x[0]*y[1]-y[0]*x[1]
            c['correct' if d>0 else 'reversed' if d<0 else 'tied'] += 1
        for name,stats in thresholds.items():
            a,m = (choice(z,name=='strict') for z in (x,y))
            stats['both'] += int(a==2 and m==1)
            stats['opposite'] += int(a==1 and m==2)
            stats['tp'] += int(a==2)
            stats['bp'] += int(m==1)
            stats['miss_tp'] += int(a==1)
            stats['miss_bp'] += int(m==2)
            stats['ambiguous'] += int(a==3)+int(m==3)
    check(sum(c[k] for k in ('correct','reversed','tied','unscored'))==len(pairs),'incomplete')
    return dict(c,**thresholds)


def compare(pairs,answers,records):
    return dict(pairs=len(pairs),organizations=len({t[0] for t,b in pairs}),
                variants={k:measure(pairs,answers,records,i) for i,k in enumerate(VIEWS)})


def run(loaded,cutoffs,write=False):
    by_org,labels,signals,lasts = loaded
    pairing = select(by_org)
    records = {(org,case):(stamp,profile) for org,rows in signals.items()
               for case,stamp,profile in observe(rows,cutoffs)}
    check(records.keys()==labels.keys(),'lost records')
    train = {k:(y,lasts[k]) for k,y in labels.items() if h.base.sample(k[0])=='fit' and y!=FP}
    answers,pin = forecast(records,train)
    check(len(answers)==74034+59078 and len(train)==113866,'different splits')
    lock = dict(source=h.base.SHA, forecasts=pin, prior171=SOURCE,
                code=sha256(Path(__file__).read_bytes().replace(b'\r\n',b'\n')).hexdigest())
    print(json.dumps(lock),flush=True)
    if not write:
        check(json.loads(RESULT.read_bytes())['lock']==lock,'prediction drift')
    ref = (h.HERE/'prefix171.json').read_bytes().replace(b'\r\n',b'\n')
    check(sha256(ref).hexdigest()==SOURCE,'171 result drift')
    groups = {}
    for side,pairs in pairing.items():
        mixed = [(a,b) if labels[a]==TP else (b,a) for a,b in pairs
                 if {labels[a],labels[b]}=={TP,BP}]
        digest = sha256(json.dumps(mixed,separators=(',',':')).encode()).hexdigest()
        check(digest==json.loads(ref)['groups'][side]['mixed'],'wrong membership')
        groups[side] = compare(mixed,answers,records)
        if side=='test':
            orgs = Counter(a[0] for a,b in mixed)
            largest,n = orgs.most_common(1)[0]
            check(n==132,'largest organization changed')
            groups['test_except_largest'] = compare([(a,b) for a,b in mixed if a[0]!=largest],
                                                    answers,records)
    out = dict(lock=lock,results=groups,phase_validation=None,grade_availability=None)
    text = json.dumps(out,indent=2,sort_keys=True)+'\n'
    if write:
        with RESULT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(RESULT.read_text(encoding='utf-8')==text,'summary drift')
    print(sha256(text.encode()).hexdigest())


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'wrong arguments')
    path = Path(sys.argv[1])
    run(read(path),filler_cutoffs(path),bool(sys.argv[2:]))
