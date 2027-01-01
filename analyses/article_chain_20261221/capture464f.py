"""Measure finite preflight cost on known and recombined workloads."""
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

from collections import Counter,defaultdict
from contextlib import closing
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3

from capture464e import (source_rows,fragments,SOURCES,commit,load,require,seal_digest,
                         MODES,LIMIT,examples as original,Emissions,Observer)
from phase_finite464f import Reader,compile_table,Segment

GRID={'best':1,'small':16,'large':64}
RULES=('open','balance','ready',*GRID)


def examples(rows,smoke):
    for (src,rep,m),events,offsets,_,labels in original(rows,smoke):
        order=Random(f'464f/{src}/{rep}/{m}').sample(RULES,len(RULES))
        yield (src,rep,'known',m),events,offsets,order,labels
    for src in SOURCES:
        b=fragments([line for key,line in rows if key[0]==src])
        for rep in range(1 if smoke else 48):
            rng=Random(f'464f/{src}/{rep}/{smoke}')
            first,end,side=rng.sample(b[0],3)
            pieces=[first[:rng.randint(2,7)]]
            for q in range(1,6):
                size=rng.randint(1,8)
                start=rng.randint(0,8-size)
                pieces.append(rng.choice(b[q])[start:start+size])
            pieces.append(end[:rng.randint(2,7)])
            stages=[q for q,part in enumerate(pieces) for _ in part]
            lane=[z for part in pieces for z in part]
            focus=rng.randrange(2)
            events,labels=[],[]
            for pos,item in enumerate(lane):
                for i in rng.sample([0,1],2):
                    sym,status=item if i==focus else side[pos]
                    events.append((i,sym,status))
                    labels.append(stages[pos] if i==focus else 7)
            offsets=[rng.randrange(5),rng.randrange(5)]
            for mode in MODES:
                order=rng.sample(RULES,len(RULES))
                yield (src,rep,'fresh',mode),events,offsets,order,labels


def execute(features,events,offsets,mode,rule):
    tables,emissions=features
    def new():
        if rule=='open':
            return None
        if rule in GRID:
            return Reader(tables[rule])
        return Observer(emissions,ready=rule=='ready')
    start=now()
    clients=[new(),new()]
    init=now()-start
    masks,clock=[],[]
    idx=[0,0]
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript("""
        create table src(slot integer primary key,value integer);
        insert into src values(0,123),(1,123);
        create table pending(slot integer,kind text);
        create table delivery(slot integer,kind text,amount integer);
        create table receipt(slot integer,kind text,amount integer);
        create trigger received after insert on delivery begin
          insert into receipt values(new.slot,new.kind,new.amount);
        end;
        """)
        for i,op,status in events:
            lost=mode=='drop' and (idx[i]+offsets[i])%5==4
            idx[i]+=1
            t0=now()
            db.execute('insert into pending values(?,?)',(i,op))
            if rule=='open':
                mask=63
            elif rule in GRID:
                mask=clients[i].begin(op)
            else:
                mask=clients[i].begin(op)[0]
            sent=now()
            slot,kind=db.execute('select slot,kind from pending').fetchone()
            begin=now()
            amount=db.execute('select value from src where slot=?',(slot,)).fetchone()[0]
            db.execute('insert into delivery values(?,?,?)',(slot,kind,amount))
            db.execute('delete from pending')
            applied=now()
            if rule!='open':
                clients[i].finish(None if lost else status)
            end=now()
            masks.append(mask)
            clock.append((sent-t0,begin-t0,applied-t0,end-t0))
        got=db.execute('select * from receipt order by rowid').fetchall()
        require(got==[(i,op,123) for i,op,code in events])
    return masks,(init,clock)


def capture(smoke):
    rows=source_rows()
    fits,prep={},{}
    for src in SOURCES:
        training=[line for k,line in rows if k[0]!=src]
        tables={}
        for rule,units in GRID.items():
            t=now()
            tables[rule]=compile_table(training,units)
            prep[src+'/'+rule]=dict(build=now()-t,states=len(tables[rule]))
        t=now()
        model=Emissions(Segment(training),training)
        prep[src+'/balance']=dict(build=now()-t)
        fits[src]=(tables,model)
    records,pins,clocks=[],[],[]
    for key,events,offsets,order,_ in examples(rows,smoke):
        pred,clock={},{}
        for r in order:
            pred[r],clock[r]=execute(fits[key[0]],events,offsets,key[-1],r)
        require(pred['balance']==pred['ready'])
        pins.append(seal_digest((key,events,offsets,order,pred)))
        records.append(pred)
        clocks.append(clock)
    return rows,records,pins,clocks,prep


def score(rows,records,pins,clocks,smoke):
    by=defaultdict(Counter)
    cost=defaultdict(Counter)
    for (key,events,offsets,order,labels),pred,pin,timing in zip(
            examples(rows,smoke),records,pins,clocks,strict=True):
        require(pin==seal_digest((key,events,offsets,order,pred)))
        src,rep,group,m=key
        m=group+'/'+m
        ref=timing['open'][1]
        for r in RULES:
            spent=baseline=0
            seen=set()
            init,time=timing[r]
            for index,(stage,a,(sent,begin,applied,end),(_,limit,_,control)) in enumerate(zip(
                    labels,pred[r],time,ref,strict=True)):
                require(0<=sent<=begin<=applied<=end and 0< a <=63)
                first=stage not in seen
                seen.add(stage)
                q=stage%6 if stage<7 else 0
                lab='start' if stage==0 else 'side' if stage==7 else f'q{q}'
                hit=a==1<<q
                bad=not bool(a&1<<q)
                own=sent<begin and end<LIMIT
                early=own and sent<limit and control<LIMIT
                # Both enrolments are complete when the stream starts.
                burst=own and control<LIMIT and spent+sent<baseline+limit
                for pool in ('all',src):
                    by[f'{pool}/{m}/{r}/{lab}'].update(n=1,diff=int(a!=pred["balance"][index]),h=int(hit),e=int(bad),w=int(first),
                          first=int(first and hit),excluded=int(first and bad),local=int(own and hit),
                          paired=int(early and hit),burst=int(burst and hit),first_local=int(first and own and hit),
                          first_pair=int(first and early and hit),first_burst=int(first and burst and hit),
                          twin_e=int(not a&1),twin_h=int(a==1))
                z=cost[f'{m}/{r}']
                z.update(n=1,late=int(end>=LIMIT),sent=sent,post=end-applied,work=end)
                z['max']=max(z['max'],end)
                spent+=end
                baseline+=control
            require(seen==set(range(8)))
            cost[f'{m}/{r}'].update(init=init,lines=2)
    return dict(by=by,cost=cost)


def audit(doc,smoke=False):
    for k,row in doc['by'].items():
        g,group,m,r,label=k.split('/')
        m=group+'/'+m
        require(row['w']==(1 if smoke else 8 if group=='known' else 48)*(2 if g=='all' else 1))
        require(row['burst']<=row['local']<=row['h']<=row['n']-row['e'])
        require(row['paired']<=row['local'] and row['first_pair']<=row['first_local']<=row['first'])
        if r=='ready':
            ref=doc['by'][f'{g}/{m}/balance/{label}']
            require(all(row[f]==ref[f] for f in ('n','h','e','first','twin_e')))
        if g=='all':
            require(all(v==sum(doc['by'][x+k[3:]][f] for x in SOURCES) for f,v in row.items()))
    for m in [g+'/'+mode for g in ('known','fresh') for mode in MODES]:
        require(len(set(doc['cost'][m+'/'+r]['n'] for r in RULES))==1)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode=sys.argv[1]
    result=HERE/'results464f.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal464f.json'))
        audit(saved)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal464f.json').exists())
    rows,records,pins,clocks,prep=capture(smoke)
    if smoke:
        audit(score(rows,records,pins,clocks,True),True)
        print('technical traces passed')
        return
    meta=dict(clock=seal_digest(clocks),prep=prep,rules=list(RULES),modes=list(MODES))
    seal=commit(pins,meta,'seal464f.json') if create else load('seal464f.json')
    require(seal['blocks']==len(records)==224 and seal['observations']==seal_digest(pins))
    require(not create or seal['clock']==meta['clock'])
    doc=dict(seal=seal,**score(rows,records,pins,clocks,False))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old=load(result.name)
    audit(old)
    require(doc['seal']==old['seal'])
    for k,z in doc['by'].items():
        require(all(z[f]==old['by'][k][f] for f in ('n','h','e','first','excluded','w','diff','twin_e','twin_h')))
    print(doc['by']['all/fresh/full/large/q5'])


if __name__=='__main__':
    main()
