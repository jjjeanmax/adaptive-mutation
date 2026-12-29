"""Passive 324B recount. No imports from the harness, policy or reference calculators."""
from collections import Counter,defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from statistics import median
from struct import pack

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
DEST = HERE/'scores324b.json'


def check(ok,reason):
    if not ok:
        raise ValueError(reason)


def raw(path):
    return path.read_bytes().replace(b'\r\n',b'\n')


def tables():
    stamp = json.loads(raw(HERE/'seal324b.json'))
    for name,pin in stamp['code'].items():
        choices = [p for p in (HERE/name,LAB/name,LAB/'tests'/name) if p.is_file()]
        check(len(choices)==1 and sha256(raw(choices[0])).hexdigest()==pin,'code drift')
    for prefix in ('design','authority','records','outcomes'):
        name = prefix+'324b.json'
        data = raw(HERE/name)
        check(sha256(data).hexdigest()==stamp['archives'][name],'archive drift')
        yield json.loads(data)


def indexed(rows):
    by_id = {i:r for i,*r in rows}
    check(len(rows)==2160 and set(by_id)==set(range(1,2161)),'inventory')
    return by_id


def ledger():
    schedule,owner,records,messages = tables()
    authority = defaultdict(list)
    for job,asked,accepted,late,origin,v,revision,rows in owner:
        check(origin==job and 0<asked<=accepted and type(late) is bool,'owner order')
        authority[job].append((asked,accepted,late,v,revision,rows))
    records = indexed(records)
    outcomes = indexed(messages)
    check(set(authority)==set(records),'owner coverage')
    versions = {}
    view = {}
    for job,(v,f,c,role,p,a,b,w) in indexed(schedule).items():
        check(f==(3 if v%2 else 5) and len(a)==len(b)==8 and w in (a,b) and
              len(set(a+b))==10 and a[2:]==b[2:] and set(a+b)<=set(range(16)),'design')
        check(versions.setdefault(v,(a,b))==(a,b),'assignment changes across paired inputs')
        key = (v,int(w==b),role,c,p)
        check(key not in view,'duplicate')
        start,worker,ready,check0,check1,issued,reg,send,end,need,local,seen,selected,extra = records[job]
        arrive,commit,hexdata,computed = outcomes[job]
        times = [start,worker,ready,check0,check1,issued,reg,send,end]
        check(times==sorted(times) and send<=arrive<=commit and need==w,'time or request')
        events = authority[job]
        check(len(events)==(1 if c in (1,8) else 2) and events[0][1]<=start
              and events[0][2:]==(False,v,1,a),'initial state')
        request = current = a
        expected = 1
        ambiguous = False
        latency = None
        blocked = False
        if len(events)>1:
            asked,accepted,blocked,vv,rev,rows = events[1]
            check(vv==v and rev==2 and rows==(a if c==2 else b),'amendment scope')
            check(blocked==(c==6 and p==2),'lock evidence')
            latency = accepted-asked
            if c in (2,3,4,9):
                check(ready<=asked<=accepted<=check0,'prior amendment')
            elif c==5:
                check(check1<=asked<=accepted<=issued,'postcheck amendment')
            elif c==6:
                check(reg<=asked<=send and (accepted>=end if blocked else accepted<=send),
                      'amendment during delivery')
            else:
                check(c==7 and end<=asked,'post-send amendment')
            ambiguous = send<=accepted<=end
            if accepted<send:
                expected,current = 2,rows
            if asked<send:
                request = rows
        check(local==(2 if c in (2,3) else 1),'notification')
        probe = local if p==0 else None if c in (8,9) else 2 if c in (2,3,4) else 1
        check(seen==probe and selected==(2 if c==5 and p==2 else probe),'decision')
        permitted = set(events[selected-1][-1]) if selected else set()
        check(extra==(sorted(set(w)-permitted) if selected else None),'reported difference')
        values = {j:(100000*v+13*j+7,(v+3)*(j+17)+11) for j in sorted(permitted)}
        check(b''.join(pack('<III',j,*values[j]) for j in values)==bytes.fromhex(hexdata),'payload')
        check(computed==[[j,values[j][int(f==5)]*(j+2)+v] for j in w if j in permitted],
              'receiver results')
        view[key] = dict(clocks=(start,worker,issued,reg,send,arrive),known=local,probe=probe,
                         selected=selected,reported=extra,actual=expected,authorized=set(current),
                         requested=set(request),wanted=set(w),target=set(w[:2]),delivered=permitted,
                         saved={j for j,_ in computed},blocked=blocked,ambiguous=ambiguous,
                         latency=latency)
    check(set(view)==set(product(range(41,61),range(2),range(2),range(1,10),range(3))),
          'factorial coverage')
    return view


def quantities(z,base,role):
    got = z['delivered']
    need = z['wanted']
    truth = z['authorized']
    pending = z['requested']
    old = base['saved']
    complete = z['target']<=got
    number = Counter(n=1,extra_rows=len(got-truth),missing_rows=len(truth-got),
                     assigned_only=got==truth and not z['ambiguous'],refusal=not got,
                     mismatch=bool(need-truth),ambiguous=z['ambiguous'],blocked=z['blocked'],
                     changed_reference=truth!=base['authorized'],
                     pending_extra=len(got-pending),pending_missing=len(pending-got),
                     exact_pending=pending==got,partial=0<len(got&need)<len(need),
                     full=need<=got,extra_known=z['reported'] is not None)
    if z['reported'] is not None:
        number['correct_difference'] += not z['ambiguous'] and set(z['reported'])==need-truth
        number['correct_difference_pending'] += set(z['reported'])==need-pending
    if role:
        number.update(target=1,target_received=complete,target_saved=z['target']<=z['saved'],
                      target_in_scope=z['target']<=truth,received_extra=complete and
                      not z['target']<=truth)
    else:
        useful = need & truth
        number.update(routine=1,required=len(useful),missing=len(useful-got),
                      affected=bool(useful-got),restored=len((useful&got)-old),
                      lost=len((old&useful)-got),pending_use_missing=len((pending&need)-got),
                      restored_work=bool((useful&got)-old),lost_work=bool((old&useful)-got))
    return number


def distribution(numbers):
    values = sorted(numbers)
    if not values:
        return None
    return dict(n=len(values),median_ns=median(values),p95_ns=values[(95*len(values)-1)//100],
                maximum_ns=values[-1],positive=sum(t>0 for t in values))


def compute():
    view = ledger()
    totals,clocks = defaultdict(Counter),defaultdict(list)
    paired = Counter()
    for (v,w,role,c,p),z in view.items():
        base = view[v,w,role,c,0]
        if not role:
            other = view[v,w,1,c,p]
            for k in ('known','probe','selected','reported','target','wanted','delivered','saved'):
                check(z[k]==other[k],'goal leak or inconsistent mirrored observations')
            paired[p] += 1
        counts = quantities(z,base,role)
        if z['latency'] is not None:
            clocks[f'{p}/accept'].append(z['latency'])
            if c==6:
                clocks[f'{p}/contended_amendment'].append(z['latency'])
        for index,label in enumerate(('dispatch','worker')):
            origin = z['clocks'][index]
            old = base['clocks'][index]
            _,_,issued,reg,send,arrival = z['clocks']
            lag = reg-origin
            elapsed = arrival-origin
            prev = base['clocks'][5]-old
            check(0<=lag<=elapsed,'resolution after delivery')
            order = issued<reg<send and lag<250_000_000
            counts[label+'_before'] += order
            counts[label+'_paired'] += order and lag<base['clocks'][4]-old
            counts[label+'_correct_paired'] += order and lag<base['clocks'][4]-old and bool(
                counts['correct_difference'])
            for metric,t in (('registration',lag),('delivery',elapsed),('delta',elapsed-prev)):
                clocks[f'{p}/{label}/{metric}'].append(t)
        for tag in (str(p),f'{p}/case/{c}',f'{p}/version/{v}'):
            totals[tag].update(counts)
    check(paired=={0:360,1:360,2:360},'opposite roles')
    return dict(mirrors={str(p):n for p,n in paired.items()},scores=dict(totals),
                times={k:distribution(v) for k,v in clocks.items()})


if __name__=='__main__':
    data = compute()
    if DEST.exists():
        check(data==json.loads(raw(DEST)),'recount mismatch')
    else:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(data,sort_keys=True,indent=2),file=f)
    for k in ('0','1','2'):
        print(k,dict(data['scores'][k]))
