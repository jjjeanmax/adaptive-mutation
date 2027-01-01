"""Online operation estimates on paired local workloads with a known issuer."""
from collections import Counter,defaultdict
from contextlib import closing
from itertools import groupby
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture464b import source_rows,fragments,SOURCES,learn,commit,load,require,seal_digest
from phase_projection462 import Prior
from phase_balance464d import build
from phase_preflight464e import Emissions,Observer

RULES=('open','symbol','forward','reduced','balance','ready','retain')
MODES=('full','drop')
LIMIT=250_000_000


def examples(rows,smoke):
    for src in SOURCES:
        b=fragments([line for key,line in rows if key[0]==src])
        for rep in range(1 if smoke else 8):
            rng=Random(f'464e/{src}/{rep}/{smoke}')
            first,end,side=rng.sample(b[0],3)
            pieces=[first[:5]]
            for q in range(1,6):
                size=rng.choice((1,2,4,7))
                pieces.append(rng.choice(b[q])[-size:])
            pieces.append(end[:7])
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
                yield (src,rep,mode),events,offsets,order,labels


def execute(features,events,offsets,mode,rule):
    retained,emissions=features
    def new():
        if rule=='open':
            return None
        if rule=='retain':
            return Prior(retained)
        return Observer(emissions['balance' if rule=='ready' else rule],ready=rule=='ready')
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
            elif rule=='retain':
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
    fits={}
    for src in SOURCES:
        training=[line for k,line in rows if k[0]!=src]
        fits[src]=(learn(training)[-1],
                   {r:Emissions(model,training) for r,model in zip(RULES[1:5],build(training),strict=True)})
    records,pins,clocks=[],[],[]
    for key,events,offsets,order,_ in examples(rows,smoke):
        pred,clock={},{}
        for r in order:
            pred[r],clock[r]=execute(fits[key[0]],events,offsets,key[-1],r)
        require(pred['balance']==pred['ready'])
        pins.append(seal_digest((key,events,offsets,order,pred)))
        records.append(pred)
        clocks.append(clock)
    return rows,records,pins,clocks


def score(rows,records,pins,clocks,smoke):
    by=defaultdict(Counter)
    cost=defaultdict(Counter)
    for (key,events,offsets,order,labels),pred,pin,timing in zip(
            examples(rows,smoke),records,pins,clocks,strict=True):
        require(pin==seal_digest((key,events,offsets,order,pred)))
        src,rep,m=key
        ref=timing['open'][1]
        for r in RULES:
            spent=baseline=0
            seen=set()
            init,time=timing[r]
            for stage,a,(sent,begin,applied,end),(_,limit,_,control) in zip(
                    labels,pred[r],time,ref,strict=True):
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
                for group in ('all',src):
                    by[f'{group}/{m}/{r}/{lab}'].update(n=1,h=int(hit),e=int(bad),w=int(first),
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
        g,m,r,label=k.split('/')
        require(row['w']==(1 if smoke else 8)*(2 if g=='all' else 1))
        require(row['burst']<=row['local']<=row['h']<=row['n']-row['e'])
        require(row['paired']<=row['local'] and row['first_pair']<=row['first_local']<=row['first'])
        if r=='ready':
            ref=doc['by'][f'{g}/{m}/balance/{label}']
            require(all(row[f]==ref[f] for f in ('n','h','e','first','twin_e')))
        if g=='all':
            require(all(v==sum(doc['by'][x+k[3:]][f] for x in SOURCES) for f,v in row.items()))
    for m in MODES:
        require(len(set(doc['cost'][m+'/'+r]['n'] for r in RULES))==1)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode=sys.argv[1]
    result=HERE/'results464e.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal464e.json'))
        audit(saved)
        return
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal464e.json').exists())
    rows,records,pins,clocks=capture(smoke)
    if smoke:
        audit(score(rows,records,pins,clocks,True),True)
        print('technical traces passed')
        return
    meta=dict(clock=seal_digest(clocks),rules=list(RULES),modes=list(MODES))
    seal=commit(pins,meta,'seal464e.json') if create else load('seal464e.json')
    require(seal['blocks']==len(records)==32 and seal['observations']==seal_digest(pins))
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
        require(all(z[f]==old['by'][k][f] for f in ('n','h','e','first','excluded','w','twin_e','twin_h')))
    print(doc['by']['all/full/ready/q5'])


if __name__=='__main__':
    main()
