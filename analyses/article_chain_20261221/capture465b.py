"""Intervention on the displayed order of pairs of local dummy records."""
from collections import Counter,defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture464b import require,commit,load,seal_digest
from phase_response465b import OrderEvidence,phase_proxy

POLICIES=('open','deny','last','majority','ratio','safe')
PAIRS={'separate':('queue','sorted'),'sorted':('sorted','sorted'),
       'shared':('queue','queue'),'partial':('partial','sorted'),
       'reverse':('sorted','queue')}
MODES=('full','drop')
DISPLAYS=('fixed','random')
AT=(1,4,8,16)
LIMIT=250_000_000


def database(db):
    db.executescript("""
    create table items(id integer primary key,value integer);
    create table receipt(id integer,value integer);
    create table pending(id integer);
    create table output(dest integer,value integer);
    create table audit(dest integer,value integer);
    create trigger accepted after insert on output begin
      insert into audit values(new.dest,new.value);
    end;
    """)


def choices(db,order,coins,profile,values):
    db.execute('delete from receipt')
    for i,b in enumerate(order):
        # The observations come from issued reads. No role is passed here.
        offered=(2*i+b,2*i+1-b)
        if profile=='sorted':
            pair=sorted(offered)
        else:
            p=.95 if profile=='queue' else .75
            pair=offered if coins[i]<p else offered[::-1]
        for j in pair:
            db.execute('insert into receipt select id,value from items where id=?',(j,))
    got=db.execute('select id,value from receipt order by rowid').fetchall()
    require(sorted(got)==list(enumerate(values[:-1])))
    return [int(got[2*i][0]==2*i+b) for i,b in enumerate(order)]


def responses(bits,mode,offset):
    obs=OrderEvidence()
    last=33
    total=0
    trace=[]
    begin=now()
    for i,x in enumerate(bits):
        hidden=mode=='drop' and (i+offset)%5==4
        if not hidden:
            last=1 if x else 32
            total+=1 if x else -1
        vote=1 if total>0 else 32 if total<0 else 33
        ratio=phase_proxy(obs.observe(None if hidden else bool(x)))
        trace.append((last,vote,ratio))
    return trace,now()-begin


def final_call(db,policy,state,dest,value):
    db.execute('delete from audit')
    db.execute('delete from output')
    start=now()
    db.execute('insert into pending values(32)')
    if policy=='open':
        mask,hold=33,False
    elif policy=='deny':
        mask,hold=33,True
    else:
        mask=state[policy]
        hold=(mask==32 or (policy=='safe' and mask==33))
    issued=now()
    key,=db.execute('select id from pending').fetchone()
    gate=now()
    if not hold:
        result,=db.execute('select value from items where id=?',(key,)).fetchone()
        db.execute('insert into output values(?,?)',(dest,result))
    db.execute('delete from pending')
    done=now()
    got=db.execute('select * from audit').fetchall()
    require(got==([] if hold else [(dest,value)]))
    return (mask,int(bool(got))),(issued-start,gate-start,done-start)


def sample(db,block,smoke):
    rng=Random(f'465b/{smoke}/{block}')
    values=rng.sample(range(10000,10000000),33)
    db.execute('delete from items')
    db.executemany('insert into items values(?,?)',enumerate(values))
    orders={'random':[rng.randrange(2) for _ in range(16)],'fixed':[0]*16}
    coins=[rng.random() for _ in range(16)]
    offset=rng.randrange(5)
    predictions,clock,prep={}, {}, {}
    observations={}
    jobs=[]
    for display,order in orders.items():
        for profile in ('queue','partial','sorted'):
            bits=choices(db,order,coins,profile,values)
            observations[display,profile]=bits
            for m in MODES:
                path,elapsed=responses(bits,m,offset)
                key=display,m,profile
                prep[key]=elapsed
                last,vote,ratio=path[-1]
                state=dict(last=last,majority=vote,ratio=ratio,safe=ratio)
                for role in (0,5):
                    predictions[key+(role,)]=[path,{}]
                    clock[key+(role,)]={}
                    for r in POLICIES:
                        jobs.append((key,role,state,r))
    rng.shuffle(jobs)
    for k,dest,state,r in jobs:
        action,t=final_call(db,r,state,dest,values[-1])
        predictions[k+(dest,)][1][r]=action
        clock[k+(dest,)][r]=t
    def pairs(d):
        return sorted(d.items())
    pin=seal_digest((block,orders,offset,pairs(observations),values,pairs(predictions)))
    times=seal_digest((pairs(clock),pairs(prep)))
    return (predictions,clock,prep),pin,times


def capture(smoke):
    records,pins,clocks=[],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        database(db)
        for block in range(3 if smoke else 256):
            row,pin,t=sample(db,block,smoke)
            records.append(row)
            pins.append(pin)
            clocks.append(t)
    return records,pins,clocks


def score(records):
    traces=defaultdict(Counter)
    results=defaultdict(Counter)
    matched=defaultdict(Counter)
    times=defaultdict(Counter)
    for pred,clock,prep in records:
        for (disp,mode,profile),elapsed in prep.items():
            label=f'{disp}/{mode}/{profile}'
            times[label].update(paths=1,prep=elapsed)
            path,control=pred[disp,mode,profile,0]
            other=pred[disp,mode,profile,5]
            require((path,control)==tuple(other))
            for n in AT:
                for j,method in enumerate(('last','majority','ratio')):
                    a=path[n-1][j]
                    traces[f'{label}/{method}/{n}'].update(
                        n=1,follow=int(a==1),fixed=int(a==32),unsure=int(a==33),
                        ever_follow=int(any(m[j]==1 for m in path[:n])),
                        ever_fixed=int(any(m[j]==32 for m in path[:n])))
            for role in (0,5):
                end=clock[disp,mode,profile,role]
                for r,(mask,arrived) in control.items():
                    sent,gate,done=end[r]
                    require(0<=sent<=gate<=done)
                    hit=mask==1<<role
                    early=sent<gate and sent<end['open'][1] and max(done,end['open'][2])<LIMIT
                    k=f'{label}/q{role}/{r}'
                    results[k].update(n=1,h=int(hit),e=int(not mask&(1<<role)),
                                      withheld=1-arrived)
                    z=times[k]
                    z.update(n=1,strict=int(hit and early),late=int(done>=LIMIT),
                             sent=sent,work=done)
                    z['max']=max(z['max'],done)
        for (condition,(left,right)),disp,mode,r in product(PAIRS.items(),DISPLAYS,MODES,POLICIES):
            a,b=(pred[disp,mode,p,q][1][r] for p,q in ((left,0),(right,5)))
            identical=pred[disp,mode,left,0][0]==pred[disp,mode,right,5][0]
            matched[f'{disp}/{mode}/{condition}/{r}'].update(n=1,same=int(identical),
                both=int(a[0]==1 and b[0]==32),loss=1-a[1],prevent=1-b[1])
    return dict(traces=traces,by=results,matched=matched,cost=times)


def audit(doc):
    size=doc['seal']['blocks']
    require(len(doc['by'])==2*2*3*2*6)
    require(len(doc['matched'])==2*2*5*6)
    for k,v in doc['by'].items():
        z=doc['cost'][k]
        require(v['n']==z['n']==size and 0<=z['strict']<=v['h']<=size-v['e'])
        require(0<=z['sent']<=z['work'] and 0<=z['late']<=size)
        if k.endswith('/open'):
            require(v['withheld']==0)
        if k.endswith('/deny'):
            require(v['withheld']==size)
    for k,v in doc['matched'].items():
        disp,m,c,r=k.split('/')
        require(v['n']==size)
        x,y=PAIRS[c]
        require(v['loss']==doc['by'][f'{disp}/{m}/{x}/q0/{r}']['withheld'])
        require(v['prevent']==doc['by'][f'{disp}/{m}/{y}/q5/{r}']['withheld'])
        if x==y:
            require(v['same']==size and v['both']==0 and v['loss']==v['prevent'])
    for k,v in doc['traces'].items():
        require(v['n']==v['follow']+v['fixed']+v['unsure']==size)


def main():
    require(sys.argv[1:] in (['--verify'],['--collect'],['--audit'],['--smoke']))
    mode=sys.argv[1]
    result=HERE/'results465b.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal465b.json'))
        audit(saved)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal465b.json').exists())
    records,pins,clocks=capture(smoke)
    seal={'blocks':len(records)}
    if not smoke:
        meta=dict(rules=list(POLICIES),clock=seal_digest(clocks),calls=len(records)*144)
        seal=commit(pins,meta,'seal465b.json') if create else load('seal465b.json')
        require(seal['blocks']==len(records)==256 and seal['observations']==seal_digest(pins))
        require(not create or meta['clock']==seal['clock'])
    doc=dict(seal=seal,**score(records))
    audit(doc)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    for key in ('seal','traces','by','matched'):
        require(doc[key]==saved[key])
    print(doc['matched']['random/full/separate/ratio'])


if __name__=='__main__':
    main()
