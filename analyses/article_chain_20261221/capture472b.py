"""Receipt-mediated delivery after a read. No external I/O or user data."""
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
from capture472 import (tasks, sources, Machine, build, Suffix, Consumer, databases,
                        require, seal_digest, load, commit, LIMIT)
from phase_delivery472b import Delivery

MODES = ('stable','switch','forward','hidden','identical','bypass')
RULES = ('open','control','first','once','each','suffix','trigger')
CHECKS = ('offered','same','early_h','early_e','strict','correct','error',
          'issued250','release','held','received','forwarded','loss')


def lookup(source,sink,machine,op,history,first,mode,rule,amount):
    sink.execute('delete from waiting')
    sink.execute('delete from inbox')
    sink.execute('delete from output')
    sink.executemany('insert into waiting values(?,?,1)',[(0,first),(1,1-first)])
    source.execute('update sample set v=?',(amount,))
    lanes = [Consumer(machine,x[0]) for x in history]
    start = now()
    if rule in ('once','each'):
        pending = [lane.reserve(op) for lane in lanes]
        route = Delivery(*pending)
        early = route.early
    elif rule=='first':
        early = machine.rows[history[first][0]][op][0]
    elif rule in ('suffix','trigger'):
        direct = [x[1] if rule=='suffix' else 32 if x[2] else 1 for x in history]
        early = (direct[0] | direct[1]) if op=='R' else 63
    else:
        early = 63
    prepared = now()-start
    read = now()-start
    value, = source.execute('select v from sample where k=1').fetchone()
    fetched = now()-start
    if mode!='stable':
        sink.execute('update waiting set priority=1-priority')
    actual, = sink.execute("""update waiting set active=0 where slot=(
        select slot from waiting where active=1 order by priority limit 1)
        returning slot""").fetchone()
    require(actual == (first if mode=='stable' else 1-first))

    def deliver(slot, via):
        def emit(demand):
            if demand is not None:
                require(demand is pending[slot])
            sink.execute('insert into inbox values(?,?,?)',(slot,value,via))
        if rule in ('once','each'):
            return route.send(pending[slot],emit)
        decision = direct[slot] if rule in ('trigger','suffix') and op=='R' else early
        if op=='R' and decision==32:
            return decision,False
        emit(None)
        return decision,True

    if rule in ('once','each'):
        mask = pending[actual].mask
    elif rule in ('trigger','suffix') and op=='R':
        mask = direct[actual]
    else:
        mask = early
    issued = now()-start
    chosen,sent = deliver(actual,0)
    require(mask==chosen)
    copy = False
    if sent and mode not in ('stable','switch'):
        if mode=='bypass' or rule in ('once','first'):
            sink.execute('insert into inbox select 1-slot,amount,1 from inbox where via=0')
            copy = True
        else:
            _,copy = deliver(1-actual,1)
    end = now()-start
    observed = sink.execute('select * from output order by slot').fetchall()
    require(all(total==3*amount+7 and slot==(actual if not via else 1-actual)
                for slot,total,via in observed))
    require(len(observed)==int(sent)+int(copy))
    require(prepared<=read<=fetched<=issued<=end)
    if rule in ('once','each'):
        route.close()
        for lane in lanes:
            lane.retire()
    return (actual,early,mask,sent,observed), (prepared,read,fetched,issued,end)



def collect(smoke):
    lines = [line for _,line in sources()]
    machine,suffix=Machine(build(lines)[0]),Suffix(lines)
    data,pins,clocks=[],[],[]
    rng=Random(472003)
    with closing(sqlite3.connect(':memory:')) as source,closing(sqlite3.connect(':memory:')) as sink:
        databases(source,sink)
        for key,pair,label in tasks(machine,suffix,smoke):
            records,clock={},{}
            if pair is not None:
                op,hist=pair
                modes = list(MODES)
                rng.shuffle(modes)
                for mode in modes:
                    history=hist[int(mode=='hidden')]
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
                    if mode in ('stable','switch','bypass'):
                        require(answers['each']==answers['once'])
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
        for mode,(history,answers,order) in results.items():
            ds=clock[mode]
            for rule,both in answers.items():
                flags=[]
                for i,(actual,early,mask,sent,observed) in enumerate(both):
                    role=q if actual==side else 0
                    target=1<<role
                    correct,error=mask==target,not mask&target
                    received=any(z[0]==actual for z in observed)
                    forward=any(z[0]!=actual for z in observed)
                    require(received==sent)
                    prep,read,fetched,issued,end=ds[rule][i]
                    cutoff=min(read,ds['open'][i][1],ds['control'][i][1],LIMIT)
                    strict=early==target and prep<cutoff
                    release=correct and issued<min(ds['open'][i][3],ds['control'][i][3],LIMIT)
                    values=(1,history[0]==history[1],early==target,not early&target,
                            strict,correct,error,issued<LIMIT,release,not sent,received,
                            forward,role==0 and not received)
                    m=metrics[f'{mode}/{rule}/{role}']
                    for field,value in zip(CHECKS,values,strict=True):
                        m[field]+=int(value)
                    flags.append((actual,correct,error,strict,observed))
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
        require(0<=r['release']<=r['correct']<=n-r['error']<=n)
        require(0<=r['strict']<=r['early_h']<=n-r['early_e']<=n)
        require(n==r['received']+r['held'] and r['release']<=r['issued250']<=n)
    for k,r in doc['pairs'].items():
        require(0<=r['h']<=r['n']-r['e']<=r['n'])
        if k.endswith('/5'):
            require(r['joint']<=min(r['stopped'],r['routine']))
    require(len(doc['metrics'])==len(MODES)*len(RULES)*6)
    require(len(doc['pairs'])==len(MODES)*len(RULES)*5)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    mode=sys.argv[1]
    result=HERE/'results472b.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal472b.json'))
        audit(saved)
        return
    create, smoke=mode=='--collect',mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal472b.json').exists())
    data,pins,clocks,states=collect(smoke)
    seal={}
    if not smoke:
        meta=dict(clock=seal_digest(clocks),rules=list(RULES),modes=list(MODES),
                  states=states,python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,'seal472b.json') if create else load('seal472b.json')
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
    for section,table in (('metrics',('issued250','strict','release')),
                          ('pairs',('strict',))):
        for k,r in doc[section].items():
            require({f:v for f,v in r.items() if f not in table}==
                    {f:v for f,v in saved[section][k].items() if f not in table})
    require(saved['counts']==doc['counts'])
    print('All logical outputs and receiver results match. Timing is not replayable.')


if __name__ == '__main__':
    main()
