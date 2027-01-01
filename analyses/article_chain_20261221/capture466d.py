"""Blended local admissions versus an observer and two controls in the same service."""
from collections import Counter,defaultdict
from contextlib import closing
from random import Random
from time import perf_counter_ns as now
from pathlib import Path
import json
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture466 import (source_rows,fragments,SOURCES,commit,load,seal_digest,require,LIMIT,
                        Lane,Observer,Reduced,LagModel,compile_lag,LABS,sessions)
from phase_inline466d import Inline,Blended,bind

RULES=('open','copy','fast','base','simple','observer','blended')
N=48


def examples(rows,smoke):
    for (src,n,m),work,_,_,truth in sessions(rows,smoke):
        if m=='full':
            rng=Random(f'466d/repeat/{src}/{n}/{smoke}')
            yield ('known',src,n),work,truth,rng.sample(RULES,len(RULES))
    for src in SOURCES:
        b=fragments([line for k,line in rows if k[0]==src])
        for n in range(1 if smoke else N):
            rng=Random(f'466d/{src}/{n}/{smoke}')
            work=[]
            truth=[]
            for g in (0,1):
                def piece(q,seq):
                    size=rng.randint(1,min(8,len(seq)))
                    p=rng.randrange(len(seq)-size+1)
                    return [(o,k,q) for o,k in seq[p:p+size]]
                first,last,side=rng.sample(b[0],3)
                active=piece(0,first)
                for q in range(1,6):
                    active+=piece(q,rng.choice(b[q]))
                quiet=(g+n)%2==0
                if not quiet:
                    active+=piece(6,last)
                p=rng.randrange(len(side)-len(active)+1)
                focus=rng.randrange(2)
                labels=[]
                commands=[]
                for j,(o,k,s) in enumerate(active):
                    for i in rng.sample([0,1],2):
                        commands.append((i,o,k) if i==focus else (i,*side[p+j]))
                        labels.append(s if i==focus else 7)
                work.append(commands)
                truth.append((labels,focus,quiet))
            yield ('fresh',src,n),work,truth,rng.sample(RULES,len(RULES))


def build(lines):
    tables={}
    stats={}
    for name,cls in [('base',LagModel),('simple',Reduced),('blended',Blended)]:
        start=now()
        t=compile_lag(lines,cls(lines),max_gap=0)
        first=bind(t)
        stats[name]=dict(states=len(t),compile=now()-start)
        tables[name]=first
        if name!='simple':
            tables['fast' if name=='base' else 'observer']=t
    return tables,stats


def serve(tables,work,truth,rule):
    masks=[]
    times=[]
    open_mode=rule in ('open','copy')
    inline=rule in ('base','blended','simple')
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript("""
        create table source(slot integer primary key,value integer);
        insert into source values(0,2187),(1,2187);
        create table pending(slot integer,kind text);
        create table sink(slot integer,kind text,amount integer);
        create table received(slot integer,kind text,amount integer);
        create trigger receipt after insert on sink begin
          insert into received values(new.slot,new.kind,new.amount);
        end;
        """)
        for gen,commands in enumerate(work):
            stages,focus,quiet=truth[gen]
            reg=now()
            lines=[Inline(tables[rule]) if inline else Lane() for _ in range(2)]
            watchers=[None if inline or open_mode else Observer(a,tables[rule],'fast') for a in lines]
            answers=[]
            ticks=[]
            active=None
            origin=now()
            starts={7:0}
            for j,(i,op,code) in enumerate(commands):
                if j%2==0:
                    current=stages[j if i==focus else j+1]
                    if current!=active:
                        active=current
                        starts[active]=now()-origin
                line=lines[i]
                w=watchers[i]
                begin=now()
                if inline:
                    ticket,mask=line.accept(op)
                else:
                    ticket=line.accept(op)
                    mask=63 if open_mode else w.issue(ticket)
                issued=now()
                db.execute('insert into pending values(?,?)',(i,op))
                slot,kind=db.execute('select * from pending').fetchone()
                gate=now()
                value=db.execute('select value from source where slot=?',(slot,)).fetchone()[0]
                db.execute('insert into sink values(?,?,?)',(slot,kind,value))
                db.execute('delete from pending')
                if inline:
                    line.release(ticket,code)
                else:
                    if w is not None:
                        w.finish(ticket,code)
                    line.release(ticket)
                end=now()
                answers.append(mask)
                ticks.append((begin-origin,issued-origin,gate-origin,end-origin))
            if quiet:
                active=8
                starts[active]=now()-origin
            for line in lines:
                line.close()
            masks.append(answers)
            times.append((ticks,starts,origin-reg))
        require(db.execute('select * from received order by rowid').fetchall()==
                [(i,op,2187) for commands in work for i,op,_ in commands])
    return masks,times


def capture(smoke):
    rows=source_rows()
    fits={}
    prep={}
    for src in SOURCES:
        fits[src],prep[src]=build([r for k,r in rows if k[0]!=src])
    records=[]
    pins=[]
    clocks=[]
    for key,work,truth,order in examples(rows,smoke):
        results={}
        times={}
        for rule in order:
            results[rule],times[rule]=serve(fits[key[1]],work,truth,rule)
        require(results['fast']==results['base'] and results['observer']==results['blended'])
        pins.append(seal_digest((key,work,truth,order,results)))
        clocks.append(seal_digest(times))
        records.append((results,times))
    return rows,records,pins,clocks,prep


def score(rows,records,pins,clocks,smoke):
    by=defaultdict(Counter)
    cost=defaultdict(Counter)
    blocks=defaultdict(Counter)
    for (key,work,truth,order),(masks,clock),pin,tick in zip(
            examples(rows,smoke),records,pins,clocks,strict=True):
        group=key[0]
        require(pin==seal_digest((key,work,truth,order,masks)) and tick==seal_digest(clock))
        block=Counter()
        for g,commands in enumerate(work):
            stages,focus,quiet=truth[g]
            for r in RULES:
                ticks,start,init=clock[r][g]
                z=cost[f'{group}/{r}']
                z['init']+=init
                seen=set()
                for j,(s,t,a) in enumerate(zip(stages,ticks,masks[r][g],strict=True)):
                    sent,issued,gate,end=t
                    require(start[s]<=sent<=issued<=gate<=end and 1<=a<=63)
                    first=s not in seen
                    seen.add(s)
                    q=s%6 if s!=7 else 0
                    ok=a==1<<q
                    err=not bool(a&1<<q)
                    zero=start[s] if first else sent
                    own=issued<gate and end-zero<LIMIT
                    pa=[]
                    strict=[]
                    for ref in ('open','copy'):
                        ctrl,origin,_=clock[ref][g]
                        b,_,p,e=ctrl[j]
                        f=origin[s] if first else b
                        paired=own and e-f<LIMIT and issued-sent<p-b
                        pa.append(paired)
                        strict.append(paired and issued<p and issued-zero<p-f)
                    both=all(strict)
                    h=by[f'{group}/{r}/{LABS[s]}']
                    h.update(n=1,h=int(ok),e=int(err),w=int(first),first=int(first and ok),
                             excluded=int(first and err),local=int(own and ok),
                             pair=int(all(pa) and ok),single=int(strict[0] and ok),strict=int(both and ok),
                             possible=int(both),first_strict=int(both and ok and first),
                             twin_e=int(not a&1),diff=int(a!=masks['base'][g][j]))
                    block[r]+=int(both and ok)
                    z.update(n=1,work=end-sent,issue=issued-sent,late=int(not own))
                    z['max']=max(z['max'],end-sent)
                require(len(seen)==(7 if quiet else 8))
                if quiet:
                    by[f'{group}/{r}/quiet'].update(n=1,w=1)
        for a,b in (('base','fast'),('blended','observer'),('blended','simple'),('blended','base')):
            delta=block[a]-block[b]
            blocks[f'{group}/{a}/{b}'].update(n=1,gain=int(delta>0),lost=int(delta<0),dh=delta)
    return dict(by=by,cost=cost,blocks=blocks)


def audit(doc,smoke=False):
    old=load('results466.json')['by']
    for k,x in doc['by'].items():
        g,r,q=k.split('/')
        if q=='quiet':
            require(x['n']==x['w']==(2 if smoke else 64 if g=='known' else 2*N))
            continue
        require(x['first_strict']<=x['first']<=x['h']<=x['n']-x['e'])
        require(x['first_strict']<=x['strict']<=x['single']<=x['local']<=x['h'])
        require(x['strict']<=x['pair']<=x['local'])
        if r in ('base','fast','simple') and g=='known' and not smoke:
            before=old['full/'+('short' if r=='simple' else 'fast')+'/'+q]
            for name in ('n','h','e','first','excluded','w','twin_e'):
                require(x[name]==before[name])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results466d.json'
    mode=sys.argv[1]
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if mode=='--audit':
        doc=load(result.name)
        require(doc['seal']==load('seal466d.json'))
        audit(doc)
        return
    if create:
        require(not result.exists() and not (HERE/'seal466d.json').exists())
    rows,records,pins,clocks,prep=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),clock=seal_digest((clocks,prep)))
        seal=commit(pins,meta,'seal466d.json') if create else load('seal466d.json')
        require(seal['blocks']==len(pins)==64+2*N and seal['observations']==seal_digest(pins))
        require(not create or meta['clock']==seal['clock'])
    doc=dict(seal=seal,prep=prep,**score(rows,records,pins,clocks,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    for k,row in saved['by'].items():
        for name,value in row.items():
            if name in ('n','h','e','first','excluded','w','twin_e','diff'):
                require(doc['by'][k][name]==value)
    print(saved['by']['fresh/blended/q1'])


if __name__=='__main__':
    main()
