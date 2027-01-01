"""Local in-memory service with a separate admission number and censored monitor."""
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture465 import source_rows,fragments,SOURCES,commit,load,seal_digest,require
from phase_lag465c import LagModel
from phase_admission466 import Lane,Observer,Reduced,compile_lag

RULES=('open','blind','sender','power','simple','phase','short','fast','local')
MODES={'full':(1,0),'ten':(10,1),'three':(30,3),'four':(20,4)}
LIMIT=250_000_000
COUNT=32
LABS=('start','q1','q2','q3','q4','q5','q0','side','quiet')


def sessions(rows,smoke):
    # Two distinct consecutive generations on each service lane.
    for src in SOURCES:
        pieces=fragments([line for key,line in rows if key[0]==src])
        for n in range(1 if smoke else COUNT):
            rng=Random(f'466/source/{src}/{n}/{smoke}')
            workload=[]
            truth=[]
            for gen in range(2):
                front,back,other=rng.sample(pieces[0],3)
                def window(sequence,length):
                    start=rng.randrange(len(sequence)-length+1)
                    return sequence[start:start+length]
                fragments_=[window(front,rng.randint(2,7))]
                for q in range(1,6):
                    fragments_.append(window(rng.choice(pieces[q]),rng.randint(1,8)))
                # One of two jobs stops issuing requests at the final transition.
                if (gen+n)%2:
                    fragments_.append(window(back,rng.randint(2,7)))
                active=[x for f in fragments_ for x in f]
                stages=[i for i,f in enumerate(fragments_) for _ in f]
                side=window(other,len(active))
                focus=rng.randrange(2)
                commands=[]
                labels=[]
                for pos in range(len(active)):
                    for lane in rng.sample([0,1],2):
                        commands.append((lane,*(active if lane==focus else side)[pos]))
                        labels.append(stages[pos] if lane==focus else 7)
                workload.append(commands)
                truth.append((labels,focus,6 not in stages))
            for mode,(period,width) in MODES.items():
                rng=Random(f'466/channel/{src}/{n}/{mode}/{smoke}')
                shifts=[[rng.randrange(period) for i in range(2)] for gen in workload]
                order=rng.sample(RULES,len(RULES))
                yield (src,n,mode),workload,shifts,order,truth


def build(training):
    models={}
    costs={}
    for rule,cls in [('phase',LagModel),('simple',Reduced)]:
        t=now()
        model=cls(training)
        train=now()
        table=compile_lag(training,model)
        end=now()
        models[rule]=model
        models['fast' if rule=='phase' else 'short']=table
        costs[rule]=dict(training=train-t,compile=end-train,states=len(table))
    return models,costs


def observer(lane,models,r):
    if r=='open':
        return None
    if r in ('short','local','fast'):
        return Observer(lane,models['short' if r=='short' else 'fast'],'fast')
    return Observer(lane,models['simple' if r=='simple' else 'phase'],r)


def execute(models,workload,truth,shifts,mode,r):
    period,width=MODES[mode]
    answers=[]
    clock=[]
    # Only the independent transition recorder sees the stage. It never
    # supplies a value, a reset or a timestamp to the ingress or classifier.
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
        for gen,commands in enumerate(workload):
            setup=now()
            lanes=[Lane(),Lane()]
            watchers=[observer(lane,models,r) for lane in lanes]
            origins={}
            codepath=[]
            ticks=[]
            bound=[0,0]
            sent_count=[0,0]
            transition,focus,quiet=truth[gen]
            start=now()
            active_stage=None
            origins[7]=start
            for step,(i,op,code) in enumerate(commands):
                if step%2==0:
                    # Advance before dispatching either client's work in this round.
                    current=transition[step if i==focus else step+1]
                    if current!=active_stage:
                        active_stage=current
                        origins[current]=now()
                # A cancelled attempt consumes a sender id before every
                # potential outage, but never arrives at the service.
                j=bound[i]
                pos=(j+shifts[gen][i])%period
                lost=pos<width
                sent_count[i]+=1+int(width>0 and pos==0)
                bound[i]+=1
                w=watchers[i]
                line=lanes[i]
                enabled=w is not None and (r=='local' or not lost)
                sent=now()
                ticket=line.accept(op)
                if enabled:
                    mask=w.issue(ticket,sent_count[i] if r=='sender' else None)
                else:
                    mask=63
                issued=now()
                db.execute('insert into pending values(?,?)',(i,op))
                slot,kind=db.execute('select * from pending').fetchone()
                gate=now()
                value=db.execute('select value from source where slot=?',(slot,)).fetchone()[0]
                db.execute('insert into sink values(?,?,?)',(slot,kind,value))
                db.execute('delete from pending')
                if enabled:
                    w.finish(ticket,code)
                line.release(ticket)
                done=now()
                codepath.append((ticket[0],lost,mask,w.gap if enabled else None))
                ticks.append((sent-start,issued-start,gate-start,done-start))
            if quiet:
                active_stage=8
                origins[active_stage]=now()
            for lane in lanes:
                lane.close()
            stop=now()
            require(all(not w.invalid for w in watchers if w is not None))
            require(set(origins)=={0,1,2,3,4,5,7,8 if quiet else 6})
            answers.append(codepath)
            clock.append((ticks,sorted((s,t-start) for s,t in origins.items()),stop-start,start-setup))
        require(db.execute('select * from received order by rowid').fetchall()==
                [(i,op,2187) for commands in workload for i,op,_ in commands])
    return answers,clock

def fault_checks(model,workload):
    """Replay the same admissions separately from timers, injecting extra notifications."""
    stale=[None,None]
    totals=Counter()
    for commands in workload:
        lanes=[Lane(),Lane()]
        watchers=[Observer(lane,model,'fast') for lane in lanes]
        for j,(i,op,code) in enumerate(commands):
            lane=lanes[i]
            w=watchers[i]
            other=watchers[1-i]
            ticket=lane.accept(op)
            def reject(name,method,*args):
                try:
                    method(*args)
                except ValueError:
                    totals[name]+=1
                    return
                raise AssertionError(name)
            snapshot=(w.last,w.state,other.last,other.state)
            if stale[i] is not None:
                reject('old',w.issue,stale[i])
                stale[i]=None
            reject('cross',other.issue,ticket)
            require(snapshot==(w.last,w.state,other.last,other.state))
            w.issue(ticket)
            reject('repeat',w.issue,ticket)
            w.finish(ticket,code)
            reject('completed',w.issue,ticket)
            lane.release(ticket)
            require(w.gap==0 and w.last==lane.serial)
        for i,lane in enumerate(lanes):
            lane.close()
            # A matching pair of number and type cannot revive an earlier ticket.
            stale[i]=watchers[i].seen
    return totals


def capture(smoke):
    rows=source_rows()
    fits={}
    prep={}
    for src in SOURCES:
        fits[src],prep[src]=build([r for k,r in rows if k[0]!=src])
    records=[]
    pins=[]
    clocks=[]
    for key,workload,shifts,order,truth in sessions(rows,smoke):
        src,_,m=key
        results={}
        times={}
        for rule in order:
            results[rule],times[rule]=execute(fits[src],workload,truth,shifts,m,rule)
        faults=fault_checks(fits[src]['fast'],workload) if m=='full' else {}
        pins.append(seal_digest((key,workload,shifts,order,results,faults,truth)))
        clocks.append(seal_digest(times))
        records.append((results,times,faults))
    return rows,records,pins,clocks,prep


def score(rows,records,pins,clocks,smoke):
    by=defaultdict(Counter)
    cost=defaultdict(Counter)
    faults=Counter()
    for sample,(data,times,extra),pin,clock in zip(sessions(rows,smoke),records,pins,clocks,strict=True):
        key,workload,shifts,order,truth=sample
        require(pin==seal_digest((key,workload,shifts,order,data,extra,truth)) and clock==seal_digest(times))
        src,n,m=key
        period,width=MODES[m]
        faults.update(extra)
        for gen,commands in enumerate(workload):
            actual,focus,quiet=truth[gen]
            control,refstarts,refstop,_=times['open'][gen]
            zeroref=dict(refstarts)
            for r in RULES:
                ticks,starts,stop,init=times[r][gen]
                zero=dict(starts)
                passed=set()
                ranks=[0,0]
                gaps=[0,0]
                last_visible=[0,0]
                sender=[0,0]
                z=cost[f'{m}/{r}']
                z['init']+=init
                for j,((i,op,code),stage,(rank,lost,mask,gap),t,ref) in enumerate(zip(
                        commands,actual,data[r][gen],ticks,control,strict=True)):
                    pos=(ranks[i]+shifts[gen][i])%period
                    sender[i]+=1+int(width>0 and pos==0)
                    ranks[i]+=1
                    require(rank==ranks[i] and lost==(pos<width) and 1<=mask<=63)
                    missing=r=='open' or (r!='local' and lost)
                    after=gaps[i]>0 and not lost
                    if missing:
                        require(gap is None and mask==63)
                    else:
                        want=0 if r in ('blind','local') else gaps[i]
                        if r=='sender':
                            want=sender[i]-last_visible[i]-1
                        require(gap==want)
                        last_visible[i]=sender[i]
                    miscount=not missing and gap!=(0 if r=='local' else gaps[i])
                    gaps[i]=gaps[i]+1 if lost else 0
                    sent,issued,gate,end=t
                    t0,_,gate0,end0=ref
                    require(zero[stage]<=sent<=issued<=gate<=end<=stop)
                    require(zeroref[stage]<=t0<=gate0<=end0<=refstop)
                    first=stage not in passed
                    passed.add(stage)
                    hit=mask==1<<(stage%6 if stage<7 else 0)
                    bad=not mask&(1<<(stage%6 if stage<7 else 0))
                    origin=zero[stage] if first else sent
                    ref_origin=zeroref[stage] if first else t0
                    local=issued<gate and end-origin<LIMIT
                    relative=issued-sent<gate0-t0
                    paired=relative and local and end0-ref_origin<LIMIT
                    cumulative=paired and issued<gate0
                    strict=cumulative and issued-origin<gate0-ref_origin
                    elapsed=issued-origin
                    want=data['phase'][gen][j][2]
                    h=by[f'{m}/{r}/{LABS[stage]}']
                    h.update(n=1,h=int(hit),e=int(bad),missing=int(missing),
                             local=int(hit and local),pair=int(hit and paired),strict=int(hit and strict),
                             cumulative=int(hit and cumulative),possible=int(strict and not missing),w=int(first),first=int(first and hit),
                             excluded=int(first and bad),early=int(first and local and hit),
                             first_pair=int(first and paired and hit),first_strict=int(first and strict and hit),
                             absent=int(first and missing),twin_e=int(not mask&1),
                             after=int(after),after_h=int(after and hit),after_e=int(after and bad),
                             diff=int(mask!=want),vs_short=int(mask!=data['short'][gen][j][2]),
                             counter_error=int(miscount))
                    z.update(n=1,work=end-sent,issue=issued-sent,late=int(end-origin>=LIMIT),
                             regressed=int(gap is not None and gap<0))
                    z['max']=max(z['max'],end-sent)
                    if first:
                        z['first_max']=max(z['first_max'],elapsed)
                require(len(passed)==(7 if quiet else 8))
                if quiet:
                    require(8 in zero and 8 in zeroref)
                    by[f'{m}/{r}/quiet'].update(n=1,w=1,missing=1,absent=1)
    return dict(by=by,cost=cost,faults=faults)

def audit(doc,smoke=False):
    n=2 if smoke else 2*COUNT
    total=doc['cost']['full/open']['n']
    require(doc['faults']==dict(old=n*2,cross=total,repeat=total,completed=total))
    for mode in MODES:
        for r in RULES:
            tag=f'{mode}/{r}'
            z=doc['cost'][tag]
            require(z['n']==total and not z['regressed'] and 0<=z['issue']<=z['work'])
            for lab in LABS:
                v=Counter(doc['by'][tag+'/'+lab])
                require(v['w']==(n if lab in ('quiet','q0') else n*2))
                require(v['first_strict']<=v['first_pair']<=v['early']<=v['first']<=v['h'])
                require(v['first_strict']<=v['strict']<=v['cumulative']<=v['pair']<=v['local']<=v['h'])
                require(v['h']+v['e']+v['missing']<=v['n'])
                require(v['first']+v['excluded']+v['absent']<=v['w'])
                require(v['e']==v['twin_e'] if lab in ('side','start','q0','quiet') else v['h']<=v['twin_e'])
                require(r in ('blind','sender') or not v['counter_error'])
                if mode=='full' and r in ('blind','power','sender'):
                    require(not v['diff'])
                if r=='phase':
                    require(not v['diff'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results466.json'
    mode=sys.argv[1]
    create=mode=='--collect'
    smoke=mode=='--smoke'
    if mode=='--audit':
        doc=load(result.name)
        require(doc['seal']==load('seal466.json'))
        audit(doc)
        return
    if create:
        require(not result.exists() and not (HERE/'seal466.json').exists())
    rows,records,pins,clocks,prep=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES),clock=seal_digest((clocks,prep)))
        seal=commit(pins,meta,'seal466.json') if create else load('seal466.json')
        require(seal['blocks']==len(pins)==COUNT*2*len(MODES) and seal['observations']==seal_digest(pins))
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
            if name not in ('local','pair','strict','cumulative','possible','early','first_pair','first_strict'):
                require(doc['by'][k][name]==value)
    print(saved['by']['three/phase/q3'])


if __name__=='__main__':
    main()
