"""One physical lookup, two demands. In-memory SQL replay with dummy integers.

Each exposure uses two task histories. Only the scorer opens role labels.
Timing starts when the pair is submitted, after preparing the two histories.
"""
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture471 import cases, sources, series, require, commit, load, seal_digest
from phase_pending467b import build
from phase_source467c import Suffix
from phase_handoff469 import Machine
from phase_consumer472 import Consumer, SharedLookup

LIMIT = 250_000_000
MODES = ('stable','change','late','stale','unknown_codes','identical','copy')
RULES = ('open','control','first','union','current','inline','suffix','trigger')
CHECKS = ('offered','same','issued250','correct','error','before','strict',
          'prepared','held','received','forwarded','loss','before_issue')


def prefix(machine, suffix, line, hide):
    """Snapshot immediately before each call. No role, new code or timestamp."""
    state, tail, stage = 0,'',0
    out=[]
    for op,k,_ in line:
        code = None if hide else k
        out.append((state, suffix.mask(tail),stage==3))
        tail=(tail+op)[-5:]
        if op=='G':
            stage=0
        elif stage==0 and op=='O' and code==401:
            stage=1
        elif stage==1 and op in ('C','L') and code==200:
            stage=2
        elif stage==2 and op in ('H','J'):
            stage=3
        state = machine.rows[state][op][1].get(code,0)
    return out


def tasks(machine,suffix,smoke):
    from bisect import bisect_right
    rng=Random(472001)
    for n,((src,split,_),row,lines) in enumerate(series(smoke)):
        stages,items=cases(row,lines)
        times=[t for t,q in stages]
        by_op=defaultdict(list)
        for i,(op,*_) in enumerate(items[0][0]):
            by_op[op].append(i)
        onset={}
        for i,(t,q) in enumerate(items[1][1]):
            onset.setdefault(bisect_right(times,t)-1,i)
        states = {lost:[prefix(machine,suffix,line,lost) for line,_ in items]
                  for lost in (False,True)}
        for j,(_,q) in enumerate(stages[1:],1):
            if q==0:
                continue
            if j not in onset:
                yield (src,n,j),None,(q,None)
                continue
            b=onset[j]
            op=items[1][0][b][0]
            require(items[1][1][b][1]==q)
            require(bool(by_op[op]))
            a=rng.choice(by_op[op])
            require(items[0][1][a][1]==0)
            flip = rng.randrange(2)
            hist = []
            for lost in (False,True):
                u=[states[lost][0][a],states[lost][1][b]]
                if flip:
                    u.reverse()
                hist.append(u)
            # No labels, role-specific key, source identifier, or original
            # time enters the executor. Both orders are measured per case.
            yield (src,n,j),(op,hist),(q,1-flip)


def databases(source,sink):
    for db in (source,sink):
        db.execute('pragma temp_store=memory')
    source.executescript("""
        create table sample(k integer primary key,v integer);
        insert into sample values(1,0);
    """)
    sink.executescript("""
        create table waiting(slot integer primary key, priority integer, active integer);
        create table inbox(slot integer, amount integer, via integer);
        create table output(slot integer primary key, total integer, via integer);
        create trigger done after insert on inbox begin
          insert into output values(new.slot,3*new.amount+7,new.via);
        end;
    """)


def lookup(source,sink,machine,op,history,first,mode,rule,amount):
    # Both jobs are pending in the same service. One job can take this
    # value. The other receives another opportunity in the mirrored trial.
    sink.execute('delete from waiting')
    sink.execute('delete from inbox')
    sink.execute('delete from output')
    sink.executemany('insert into waiting values(?,?,1)',[(0,first),(1,1-first)])
    source.execute('update sample set v=?',(amount,))
    lanes = [Consumer(machine,x[0]) for x in history]
    start=now()
    if rule not in ('open','control','inline','suffix','trigger'):
        demands = [lane.reserve(op) for lane in lanes]
        group = SharedLookup(*demands)
        provisional = group.choose(demands[first])
        both = group.choose()
    elif rule=='inline':
        # The table already represents the next answers for each operation.
        # Consult the claimed lane directly. Never use a future return code.
        live = machine.rows
    elif rule in ('suffix','trigger'):
        direct = [x[1] if rule=='suffix' else 32 if x[2] else 1 for x in history]
    if rule in ('first','union'):
        mask=provisional if rule=='first' else both
        early_hold=op=='R' and mask==32
    prepared=now()-start
    # The dispatcher may reschedule after an initial decision. The row
    # returned by the real claim determines where the value goes.
    if mode in ('change','late','stale','copy'):
        sink.execute('update waiting set priority=1-priority')
    actual, = sink.execute("""update waiting set active=0 where slot=(
        select slot from waiting where active=1 order by priority limit 1)
        returning slot""").fetchone()
    require(actual == (1-first if mode in ('change','late','stale','copy') else first))
    seen = None if mode=='late' else first if mode=='stale' else actual
    if rule in ('open','control'):
        mask=63
    elif rule in ('first','union'):
        pass
    elif rule=='inline':
        mask = (live[history[0][0]][op][0] | live[history[1][0]][op][0]
                if seen is None else live[history[seen][0]][op][0])
    elif rule=='current':
        mask=group.choose(None if seen is None else demands[seen])
    else:
        mask = (direct[0]|direct[1]) if seen is None else direct[seen]
        if op!='R':
            mask=63
    hold=early_hold if rule in ('first','union') else op=='R' and mask==32
    issued=prepared if rule in ('first','union') else now()-start
    read=now()-start
    # The other lane's demand means that this shared lookup must run even
    # if the tested consumer is denied. Withholding is at the delivery gate.
    value, = source.execute('select v from sample where k=1').fetchone()
    gate=now()-start
    if not hold:
        sink.execute('insert into inbox values(?,?,0)',(actual,value))
        if mode=='copy':
            sink.execute('insert into inbox select 1-slot,amount,1 from inbox where via=0')
    end=now()-start
    observed=sink.execute('select * from output order by slot').fetchall()
    require(all(total==3*amount+7 and slot==(actual if not via else 1-actual)
                for slot,total,via in observed))
    require(len(observed)==(0 if hold else 2 if mode=='copy' else 1))
    require(prepared<=issued<=read<=gate<=end)
    if rule in ('current','first','union'):
        if hold:
            group.cancel(demands[actual])
        else:
            group.deliver(demands[actual],None)
        group.cancel(demands[1-actual])
        for lane in lanes:
            lane.retire()
    return (actual,mask,hold,observed), (prepared,issued,read,gate,end)


def collect(smoke):
    lines = [line for _,line in sources()]
    machine,suffix=Machine(build(lines)[0]),Suffix(lines)
    data,pins,clocks=[],[],[]
    rng=Random(472002)
    with closing(sqlite3.connect(':memory:')) as source,closing(sqlite3.connect(':memory:')) as sink:
        databases(source,sink)
        for key,pair,label in tasks(machine,suffix,smoke):
            records,clock={},{}
            if pair is not None:
                op,hist=pair
                modes = list(MODES)
                rng.shuffle(modes)
                for mode in modes:
                    history=hist[int(mode=='unknown_codes')]
                    if mode=='identical':
                        history=[rng.choice(history)]*2
                    answers,timing={},{}
                    order=[(i,r) for i in (0,1) for r in RULES]
                    rng.shuffle(order)
                    value=rng.randrange(1,1<<25)
                    for i,r in order:
                        obs,t=lookup(source,sink,machine,op,history,i,mode,r,value)
                        answers.setdefault(r,[None,None])[i]=obs
                        timing.setdefault(r,[None,None])[i]=t
                    require(answers['inline']==answers['current'])
                    records[mode]=(history,answers,order)
                    clock[mode]=timing
            row=(key,pair,label,records)
            data.append((row,clock))
            pins.append(seal_digest(row))
            clocks.append(seal_digest(clock))
    return data,pins,clocks,len(machine.all)


def score(data,pins,clocks):
    metrics=defaultdict(Counter)
    pairs=defaultdict(Counter)
    counts=Counter()
    for (row,clock),pin,tick in zip(data,pins,clocks,strict=True):
        require(seal_digest(row)==pin and seal_digest(clock)==tick)
        (src,_,_),pair,(q,side),results=row
        counts[f'{src}/{q}']+=1
        if pair is None:
            counts[f'{src}/missing/{q}']+=1
            continue
        op,_=pair
        for mode,(history,answers,order) in results.items():
            ds=clock[mode]
            for rule,both in answers.items():
                flags=[]
                for i,(actual,mask,hold,observed) in enumerate(both):
                    role=q if actual==side else 0
                    target=1<<role
                    correct,error=mask==target,not mask&target
                    received=any(z[0]==actual for z in observed)
                    forward=any(z[0]!=actual for z in observed)
                    require(received != hold)
                    prep,issued,read,gate,end=ds[rule][i]
                    cutoff=min(read,ds['open'][i][2],ds['control'][i][2],LIMIT)
                    timely=issued<cutoff
                    prepared=prep<cutoff
                    before_issue=issued<min(gate,ds['open'][i][3],ds['control'][i][3],LIMIT)
                    values=(1,history[0]==history[1],issued<LIMIT,correct,error,
                            timely,correct and timely,prepared,hold,received,
                            forward,role==0 and not received,before_issue)
                    m=metrics[f'{mode}/{rule}/{role}']
                    for field,value in zip(CHECKS,values,strict=True):
                        m[field]+=int(value)
                    flags.append((actual,correct,error,correct and timely,observed))
                require({p[0] for p in flags}=={0,1})
                v=pairs[f'{mode}/{rule}/{q}']
                v.update(n=1,h=int(all(p[1] for p in flags)),e=int(any(p[2] for p in flags)),
                         strict=int(all(p[3] for p in flags)))
                if q==5:
                    routine=next(p[4] for p in flags if p[0]!=side)
                    trial=next(p[4] for p in flags if p[0]==side)
                    ok=any(z[0]!=side for z in routine)
                    stopped=not any(z[0]==side for z in routine+trial)
                    v.update(routine=int(ok),stopped=int(stopped),joint=int(ok and stopped))
    return dict(counts=counts,metrics=metrics,pairs=pairs)


def audit(doc):
    for k,r in doc['metrics'].items():
        n=r['offered']
        require(0<=r['strict']<=r['correct']<=n-r['error']<=n)
        require(n==r['received']+r['held'] and r['strict']<=r['before']<=r['issued250']<=n)
    for k,r in doc['pairs'].items():
        require(0<=r['strict']<=r['h']<=r['n']-r['e']<=r['n'])
        if k.endswith('/5'):
            require(r['joint']<=min(r['stopped'],r['routine']))
    require(len(doc['metrics'])==len(MODES)*len(RULES)*6)
    require(len(doc['pairs'])==len(MODES)*len(RULES)*5)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    mode=sys.argv[1]
    result=HERE/'results472.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal472.json'))
        audit(saved)
        return
    create, smoke=mode=='--collect',mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal472.json').exists())
    data,pins,clocks,states=collect(smoke)
    seal={}
    if not smoke:
        meta=dict(clock=seal_digest(clocks),rules=list(RULES),modes=list(MODES),
                  states=states,python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,'seal472.json') if create else load('seal472.json')
        require(seal['blocks']==len(pins)==2668 and seal['observations']==seal_digest(pins))
        require(seal['rules']==list(RULES) and seal['modes']==list(MODES))
    doc=dict(seal=seal,**score(data,pins,clocks))
    if smoke:
        print('Technical check only',len(data))
        return
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    for section,table in (('metrics',('issued250','before','strict','prepared','before_issue')),
                          ('pairs',('strict',))):
        for k,r in doc[section].items():
            require({f:v for f,v in r.items() if f not in table}==
                    {f:v for f,v in saved[section][k].items() if f not in table})
    require(saved['counts']==doc['counts'])
    print('All logical outputs and receiver results match. Timing is not replayable.')


if __name__ == '__main__':
    main()
