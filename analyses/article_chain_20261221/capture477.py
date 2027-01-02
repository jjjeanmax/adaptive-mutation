"""Two local single-worker executors, independent consumer and release clocks.

No network, no actual service credentials, no request logs on disk.
"""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now, sleep
import json
import sqlite3
import sys
import threading

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture476 import models, sources, require, commit, seal_digest, load
from phase_gap476d import Gap
from phase_continuation477 import Plan, current, classify, decision, allow

CONTROLS=('open','copy')
RULES=('carry','defer','stable','active','joint','two','stale','late','protect','bound','live')
VIEWS=('fixed','variable','reserve','same','reversed','replaced','lost','reroute')
ROUTES=('stay','move','pause','resume')
CODES=('full','gap','none')
PROFILES=('GOXGOD','GOXGOLH','GOOOOD','GOOCHJHC')
LIMIT=250_000_000
N=16


def history(profile,mode):
    result=[]
    for i,op in enumerate(profile):
        k=401 if op=='O' and i>1 else 200
        if i==len(profile)-1 or (i==len(profile)-2 and profile.endswith(('HC','OD'))):
            k=409
        if mode=='none' or (mode=='gap' and i==len(profile)-2):
            k=None
        result.append((op,k))
    return result


def estimate(model,line,rule):
    cursor=model.start(rule)
    for op,k in line:
        cursor.begin(op)
        cursor.finish(k)
    return cursor.begin('G')


def continuation(rng,w,version,origin,other,permutation):
    a,b=permutation
    # There are at least two physical copies for every continuation.
    rows=[0]*8+[1]*8
    rng.shuffle(rows)
    owners=(origin,origin,other,other)
    if w=='other':
        rows=[i+2 for i in rows]
    if w=='both':
        rows=[2*i+rng.randrange(2) for i in rows]
    return Plan(version,origin,a,b,tuple(rows),owners)


def programs(h,mode,route,view):
    rng=Random(f'477/program/{h}/{mode}/{route}/{view}')
    a,b=rng.sample(range(100,999),2)
    perm=(rng.randrange(1,16,2),rng.randrange(16))
    variants={w:continuation(rng,w,2,a,b,perm) for w in ('same','other','both')}
    kinds={'fixed':('same','other'),'variable':('same','both'),
           'reserve':('both','both'),'same':('same','same'),
           'reversed':('other','same'),'replaced':('same','other'),
           'lost':('same','other'),'reroute':('same','other')}[view]
    rows=[]
    for q in range(2):
        live=variants[kinds[q]]
        prior=live
        if view in ('replaced','lost','reroute'):
            p=variants[kinds[1-q]]
            prior=Plan(1,a,p.stride,p.bias,p.copies,p.owners)
        observed=prior if view=='reroute' else current(prior if view=='lost' else live,live.version)
        rows.append((live,prior,observed))
    return rows


def post(db,number,physical,owner):
    db.execute('INSERT INTO inbox VALUES(?,?,?,NULL)',(physical,owner,7*number+3))


def inspect_item(db,number,physical,owner):
    db.execute('INSERT INTO inbox VALUES(?,?,NULL,?)',(physical,owner,number+1000))


def consume(db,endpoint,body):
    if body[0] is not None:
        endpoint(db,*body)
    db.commit()
    stamp=now()
    row=db.execute('SELECT c,d,amount,probe FROM receipt').fetchone()
    db.execute('DELETE FROM inbox')
    db.execute('DELETE FROM receipt')
    db.commit()
    return row,stamp


def service(slot,rule,prepared,actual,observed,prior,carry,defer):
    started=now()
    if rule in ('late','bound','live'):
        at_use=actual if observed is not None else None
        method='active' if rule=='live' else 'stable'
        if rule=='late' or (observed is not None and observed.version!=actual.version):
            prepared=decision(method,at_use,prior,carry,defer)
    permitted=rule in CONTROLS or allow(rule,prepared)
    applied=now()
    edge=now()
    if permitted:
        number=slot[0]
        # Independent execution: select physical copy, then deliver by directory.
        copy=actual.copies[(number*actual.stride+actual.bias)&15]
        payload=(number,copy,actual.owners[copy])
    else:
        payload=(None,None,None)
    return prepared,payload,(started,applied,edge,now(),threading.get_ident())


def previous(model,line,rule,registry,prior):
    # A local generation check rejects the preceding operation. The trace
    # before it is synthetic. The failed operation cannot supply a value.
    registry['request']=prior
    registry['current']=2
    request_generation=1
    code=409 if request_generation!=registry['current'] else 200
    require(code==409 and line[-1][1] in (None,code))
    line=line[:-1]+[(line[-1][0],code if line[-1][1] is not None else None)]
    if rule in ('carry','defer'):
        c,d=estimate(model,line,rule),0
        if rule=='defer':
            c,d=0,c
    elif rule=='joint':
        c,d=0,estimate(model,line,'defer')
    else:
        c,d=0,0
    return c,d,threading.get_ident(),now()


def run(db,pools,model,route,endpoint,line,plans,slot,rule):
    actual,prior,observed=plans
    start=now()
    registry={}
    c,d,owner,ended=pools[0].submit(previous,model,line,rule,registry,prior).result(timeout=10)
    cached=registry['request']
    if observed is not cached:
        registry['request']=actual
    visible=cached if observed is None else registry['request']
    require(current(visible,registry['request'].version)==observed)
    moving=route in ('move','resume')
    target=pools[int(moving)]
    msg=None
    if rule not in (*CONTROLS,'late'):
        method={'bound':'stable','live':'active'}.get(rule,rule)
        msg=decision(method,observed,cached,c,d)
    ready=now()
    if route in ('pause','resume'):
        sleep(.001)
    resume=now()
    registry['request']=actual
    mask,body,stamps=target.submit(service,slot,rule,msg,registry['request'],observed,prior,c,d).result(timeout=10)
    started,applied,edge,returned,worker=stamps
    require((owner!=worker)==moving)
    receipt,done=consume(db,endpoint,body)
    require(start<=ended<=ready<=resume<=started<=applied<=edge<=returned<=done)
    require((resume-ended>=1_000_000) or route not in ('pause','resume'))
    return (mask,receipt),(start,ended,ready,resume,started,applied,edge,returned,done)


def tasks(n,smoke):
    rng=Random(f'477/blocks/{smoke}/{n}')
    keys=list(product(PROFILES,CODES,ROUTES,VIEWS))
    rng.shuffle(keys)
    for h,m,r,v in keys:
        line=history(h,m)
        values=list(range(16))
        Random(f'477/values/{smoke}/{h}/{m}/{r}/{v}').shuffle(values)
        plans=programs(h,m,r,v)
        order=[(q,rng.sample(CONTROLS+RULES,len(CONTROLS+RULES))) for q in rng.sample((0,1),2)]
        yield (n,h,m,r,v,values[n]),line,plans,order


def capture(smoke,pools,db):
    tables=models()
    model=Gap(tables[0],tables[1],[line for _,line in sources()])
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE inbox(c,d,amount,probe);
        CREATE TABLE receipt(c,d,amount,probe);
        CREATE TRIGGER deliver AFTER INSERT ON inbox BEGIN
          INSERT INTO receipt VALUES(NEW.c,NEW.d,NEW.amount,NEW.probe);
        END;
    """)
    records,pins,ticks=[],[],[]
    for n in range(1 if smoke else N):
        for key,line,plans,order in tasks(n,smoke):
            _,h,m,route,view,value=key
            pair,clocks={},{}
            slot=(value,)
            for q,names in order:
                endpoint=(post,inspect_item)[q]
                for rule in names:
                    pair[q,rule],clocks[q,rule]=run(db,pools,model,route,endpoint,line,plans[q],slot,rule)
            plan_fields=[[vars(t) if t else None for t in s] for s in plans]
            rec=(key,line,plan_fields,order,list(pair.items()))
            timing=list(clocks.items())
            records.append((rec,timing))
            pins.append(seal_digest(rec))
            ticks.append(seal_digest(timing))
    return records,pins,ticks


def validate_receipt(row,value):
    require(row is not None)
    if row[2:]==(7*value+3,None):
        return 0
    require(row[2:]==(None,value+1000))
    return 1


def score(records,pins,ticks,smoke):
    # The full set of possible targets is reconstructed from control jobs
    # on other x values, never from the predictor's reachable-set calculation.
    targets=defaultdict(dict)
    for (rec,timing),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(rec)==pin and seal_digest(timing)==tick)
        (_,h,m,r,v,x),line,plans,order,outputs=rec
        seen=dict(outputs)
        for q in (0,1):
            a=seen[q,'open']
            require(a==seen[q,'copy'] and a[0] is None)
            require(validate_receipt(a[1],x)==q)
            by_x=targets[h,m,r,v,q]
            require(x not in by_x)
            by_x[x]=a[1][1]
    require(all(len(s)==(1 if smoke else 16) for s in targets.values()))
    by,pairs,split,time,tech=(defaultdict(Counter) for _ in range(5))
    for rec,timing in records:
        (_,h,m,r,v,x),line,plans,order,outputs=rec
        seen,clock=dict(outputs),dict(timing)
        for rule in CONTROLS+RULES:
            joint=[]
            for q in (0,1):
                key=f'{v}/{rule}/q{q}'
                trial=seen[q,rule]
                mask,receipt=trial
                base=seen[q,'open'][1]
                require(receipt is None or receipt==base)
                permitted=receipt is not None
                if rule in CONTROLS:
                    require(mask is None and permitted)
                else:
                    require(mask in (1,2,3) and permitted==allow(rule,mask))
                stamp=clock[q,rule]
                start,end,ready,resume,started,applied,edge,returned,done=stamp
                require(tuple(sorted(stamp))==stamp)
                previous_owner=plans[q][0]['original']
                used=base[1]
                truth=1<<validate_receipt(base,x)
                actual=1 if used==previous_owner else 2
                possible=0
                for recipient in targets[h,m,r,v,q].values():
                    possible|=1 if recipient==previous_owner else 2
                hit=mask==truth
                err=mask is not None and not mask&truth
                ok=permitted==(q==0)
                relative=applied-resume
                fresh=applied<edge and relative<LIMIT
                controls=[clock[q,u] for u in CONTROLS]
                def beats(j):
                    bounds=[c[6]-c[j] for c in controls]
                    return (applied<edge and applied-stamp[j]<min(bounds)
                            and max(bounds)<LIMIT)
                early=beats(3)
                total=early and beats(0)
                vals=dict(n=1,h=int(hit),e=int(err),strict=int(hit and early),
                          whole=int(hit and total),own=int(hit and fresh),
                          given=int(permitted),ok=int(ok),before=int(early and ok),
                          exact=int(mask==actual),wrong=int(mask is not None and not mask&actual),
                          switch=int(actual==2))
                by[key].update(vals)
                split[f'{m}/{rule}/q{q}'].update(vals)
                time[f'{r}/{rule}'].update(n=1,prep_ns=ready-start,
                    dispatch_ns=started-resume,apply_ns=relative,finish_ns=done-resume,
                    early=int(early),end_to_end=int(total),finished=int(done-resume<LIMIT))
                if not smoke:
                    tech[key].update(n=1,depend=int(possible==3),changed=int(possible==2),
                                     support=int(mask==possible),covers=int(
                                         mask is not None and mask&possible==possible))
                joint.append((hit,err,hit and early,hit and total,ok,ok and early,
                              ok and total,mask,permitted))
            a,b=joint
            pairs[f'{v}/{rule}'].update(n=1,h=int(a[0] and b[0]),e=int(a[1] or b[1]),
                strict=int(a[2] and b[2]),whole=int(a[3] and b[3]),both=int(a[4] and b[4]),
                before=int(a[5] and b[5]),start=int(a[6] and b[6]),same=int(a[7]==b[7]),
                both_sent=int(a[8] and b[8]),both_held=int(not a[8] and not b[8]))
    return dict(by=by,pairs=pairs,split=split,time=time,tech=tech)


def audit(doc,smoke):
    n=(1 if smoke else N)*len(PROFILES)*len(CODES)*len(ROUTES)
    for v in VIEWS:
        for rule in CONTROLS+RULES:
            p=doc['pairs'][v+'/'+rule]
            require(n==p['n'] and p['whole']<=p['strict']<=p['h']<=n-p['e'])
            require(0<=p['start']<=p['before']<=p['both']<=n)
            if v in ('same','reserve') or rule in (*CONTROLS,'carry','defer'):
                require(p['same']==n and p['both']==p['h']==0)
            for q in (0,1):
                k=f'{v}/{rule}/q{q}'
                a=doc['by'][k]
                require(a['n']==n and a['whole']<=a['strict']<=a['own']<=a['h']<=n-a['e'])
                if v!='lost' and not smoke and (rule in ('bound','late') or
                        rule=='stable' and v!='reroute'):
                    require(doc['tech'][k]['support']==n)
                if rule=='late':
                    require(a['given']==doc['by'][f'{v}/bound/q{q}']['given'])
    require(len(doc['by'])==2*len(VIEWS)*(len(CONTROLS)+len(RULES)))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results477.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal477.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved,False)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    with ThreadPoolExecutor(1) as first, ThreadPoolExecutor(1) as second:
        with closing(sqlite3.connect(':memory:')) as db:
            rows,pins,ticks=capture(smoke,(first,second),db)
    seal={}
    if not smoke:
        meta=dict(rules=list(CONTROLS+RULES),profiles=list(PROFILES),views=list(VIEWS),
                  codes=list(CODES),routes=list(ROUTES),n=N,clock=seal_digest(ticks),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(rows)==6144 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','profiles','views','codes','routes','n')))
        require(not create or meta['clock']==seal['clock'])
    doc=dict(seal=seal,**score(rows,pins,ticks,smoke))
    audit(doc,smoke)
    if smoke:
        print('Technical pairs passed',len(rows))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved,False)
    require(saved['seal']==seal)
    for table in ('by','pairs','split','tech'):
        for k,r in doc[table].items():
            for field,value in r.items():
                if field not in ('whole','strict','own','before','start'):
                    require(saved[table][k][field]==value)
    print('477 forecasts and receipts reproduced. Timings are run-specific.')


if __name__=='__main__':
    main()
