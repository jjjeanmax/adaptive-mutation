"""Two independent in-memory SQLite recipients. No external records or I/O."""
from collections import Counter, defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture473 import commit, require, seal_digest, load
from phase_pending467b import build
from phase_handoff469 import Machine
from phase_reservation475b import RULES, decide, occupied, fit_direct, prepare, signature

BASE = ('open','control')
MODES = ('stable','switch','cancel','busy','decoy')
VIEWS = ('full','missing','late')
PAIRS = ('distinct','inventory','independent')
N = 32
LIMIT = 250_000_000


def training():
    lines = []
    for n in (1,2,3):
        for symbol in 'LC':
            seq = 'GO'+symbol*n+'HJR'
            labels=dict(G=1,O=2,C=3,H=4,J=4,R=5)
            lines.append([(op,200,0 if symbol=='L' else labels[op]) for op in seq])
    return lines


def stores(stack):
    pair = []
    for j in range(2):
        uri = f'file:local_post475b_{j}?mode=memory&cache=shared'
        def connect():
            con=sqlite3.connect(uri,uri=True,isolation_level=None,timeout=0)
            stack.callback(con.close)
            con.execute('PRAGMA temp_store=MEMORY')
            return con
        writer, probe, witness, other = (connect() for _ in range(4))
        writer.executescript('CREATE TABLE ledger(k INTEGER PRIMARY KEY,amount INTEGER);'
                             'CREATE TABLE unrelated(n INTEGER);')
        pair.append((writer,probe,witness,other))
    return pair


def reserve(db,key):
    db.execute('BEGIN IMMEDIATE')
    db.execute('INSERT INTO ledger VALUES (?,NULL)', (key,))


def run(sinks, source, key, pick, mode, view, rule, prepared, direct, order, erased):
    # History was updated at previous completions. No forecast sees pick,
    # condition, current source value, actual write, or the assigned phase.
    start = now()
    if mode!='decoy':
        reserve(sinks[pick][0],key)
    if mode in ('busy','decoy'):
        other=sinks[1-pick][3]
        other.execute('BEGIN IMMEDIATE')
        other.execute('INSERT INTO unrelated VALUES (1)')
    boundary = now()-start
    signals = [None,None]
    deferred = []
    answer = None
    if rule in RULES:
        if rule!='absent':
            for idx in order:
                status = occupied(sinks[idx][1])
                if view=='full' or view=='missing' and idx!=erased:
                    signals[idx]=status
                elif view=='late':
                    deferred.append((idx,status))
        answer = decide(rule,signals,prepared,direct)
    issued = now()-start
    read = now()-start
    value = source[key]
    if rule in RULES and rule!='absent' and view=='late':
        # Both readings become available only after the source call.
        mailbox=dict(deferred)
        require(signals==[None,None] and set(mailbox)=={0,1})
    if mode in ('busy','decoy'):
        other.rollback()
    # Inspect the provisional row from its own connection only after the
    # prediction and the source read. These checks are never model inputs.
    reserved=[]
    for j,(writer,_,_,_) in enumerate(sinks):
        for key0,initial in writer.execute('SELECT k,amount FROM ledger'):
            require(key0==key and initial is None)
            reserved.append(j)
    final = pick
    if mode in ('switch','cancel'):
        sinks[pick][0].rollback()
        final = None if mode=='cancel' else 1-pick
    if mode in ('switch','decoy'):
        reserve(sinks[final][0],key)
    if final is not None:
        writer=sinks[final][0]
        writer.execute('UPDATE ledger SET amount=? WHERE k=?',(value,key))
        writer.commit()
    end = now()-start
    receipt = []
    for j,(writer,probe,witness,other) in enumerate(sinks):
        require(not any(db.in_transaction for db in sinks[j]))
        for k,x in witness.execute('SELECT k,amount FROM ledger'):
            require((k,x)==(key,value))
            receipt.append(j)
        require(witness.execute('SELECT count(*) FROM unrelated').fetchone()==(0,))
        writer.execute('DELETE FROM ledger')
    checked=now()-start
    require(len(receipt)<=1 and 0<=boundary<=issued<=read<=end<=checked)
    return (tuple(signals),answer,receipt,value,reserved), (boundary,issued,read,end,checked)


def execute(sinks,smoke):
    lines=training()
    tables=[Machine(build(lines,direct=d)[0]) for d in (False,True)]
    direct=fit_direct(lines)
    records,pins,ticks=[],[],[]
    for n in range(1 if smoke else N):
        rng=Random(f'475b/{smoke}/{n}')
        k=rng.randrange(1,1<<28)
        source={k:rng.randrange(1,1<<29)}
        count=4+n%4
        design=[(m,v,p) for m in MODES for v in VIEWS for p in PAIRS]
        rng.shuffle(design)
        logical,clocks=[],[]
        for mode,view,kind in design:
            side=rng.randrange(2)
            common=rng.randrange(2)
            histories=['GO'+s*count+'HJ' for s in ('CC' if kind=='inventory' else 'LC')]
            if side:
                histories.reverse()
            prior=tuple(tuple((o,200) for o in seq) for seq in histories)
            order=rng.sample((0,1),2)
            erased=rng.randrange(2)
            pair,times=[],[]
            for q in rng.sample((0,5),2):
                pick=common if kind=='independent' else side ^ int(q==5)
                arms=rng.sample(BASE+RULES,len(BASE+RULES))
                outcomes,ts={},{}
                for arm in arms:
                    inputs=prior
                    if arm in ('last','phase','absent'):
                        inputs=tuple(prepare(tables[int(arm=='last')],h) for h in prior)
                    elif arm=='direct':
                        inputs=tuple(signature(h) for h in prior)
                    outcomes[arm],ts[arm]=run(sinks,source,k,pick,mode,view,
                                               arm,inputs,direct,order,erased)
                pair.append((q,pick,arms,outcomes))
                times.append(ts)
            logical.append((mode,view,kind,prior,order,erased,pair))
            clocks.append(times)
        data=(k,logical)
        records.append((data,clocks))
        pins.append(seal_digest(data))
        ticks.append(seal_digest(clocks))
    return records,pins,ticks,[len(t.all) for t in tables]


def score(records,pins,ticks):
    phase,posting,pairs,observed = (defaultdict(Counter) for _ in range(4))
    for (data,times),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(data)==pin and seal_digest(times)==tick)
        for (m,v,p,prior,order,erased,pair),clocks in zip(data[1],times,strict=True):
            key='/'.join((m,v,p))
            require(sorted(q for q,*_ in pair)==[0,5])
            joint=defaultdict(list)
            for (q,pick,arms,answers),ts in zip(pair,clocks,strict=True):
                receipt=answers['open'][2]
                reserved=answers['open'][4]
                require(all(x[2:]==answers['open'][2:] for x in answers.values()))
                require(receipt==([] if m=='cancel' else [pick ^ int(m=='switch')]))
                require(reserved==([] if m=='decoy' else [pick]))
                actual=4 if not receipt else 1<<receipt[0]
                signals=answers['phase'][0]
                require(all(answers[r][0]==signals for r in RULES if r!='absent'))
                expected=tuple(None if v=='late' or (v=='missing' and j==erased)
                               else m=='busy' or (j!=pick if m=='decoy' else j==pick)
                               for j in range(2))
                require(signals==expected)
                obs=observed[key]
                obs.update(n=1,none=int(None in signals),one=int(None not in signals and sum(signals)==1),
                           both=int(signals==(True,True)),cancel=int(actual==4),
                           changed=int(bool(receipt) and receipt!=[pick]),same_as_control=1)
                for rule in RULES:
                    target,mask=answers[rule][1]
                    boundary,issued,read,end,checked=ts[rule]
                    early=issued<min(read,ts['open'][2],ts['control'][2],LIMIT)
                    # The second clock removes the time spent acquiring
                    # reservations. Compare equivalent boundaries in both arms.
                    lead=issued-boundary<min(read-boundary,LIMIT,
                                             *(ts[r][2]-ts[r][0] for r in BASE))
                    group=key+'/'+rule
                    obs_target=4 if not reserved else (1<<reserved[0])
                    observed[key].update(**{rule+'_reserved':int(target==obs_target),
                                             rule+'_reservation_error':int(not target&obs_target)})
                    for table,forecast,truth,label in ((phase,mask,1<<q,q),
                                                        (posting,target,actual,actual)):
                        h,e=forecast==truth,not forecast&truth
                        table[group+'/'+str(label)].update(n=1,h=int(h),e=int(e),
                            own=int(h and issued<read),h250=int(h and issued<LIMIT),
                            strict=int(h and early),after_lock=int(h and lead),
                            early=int(early),cost_ns=issued,confirmed_ns=checked)
                        if table is phase:
                            joint[rule].append((mask,h,e,h and early,h and lead))
            for rule,items in joint.items():
                if p!='distinct':
                    require(items[0][0]==items[1][0])
                pairs[key+'/'+rule].update(n=1,h=int(all(x[1] for x in items)),
                    e=int(any(x[2] for x in items)),strict=int(all(x[3] for x in items)),
                    after_lock=int(all(x[4] for x in items)))
    return dict(phase=phase,posting=posting,pairs=pairs,observed=observed)


def audit(doc,n):
    require(len(doc['observed'])==len(MODES)*len(VIEWS)*len(PAIRS))
    require(len(doc['pairs'])==len(doc['observed'])*len(RULES))
    for key,x in doc['observed'].items():
        m,v,p=key.split('/')
        require(x['n']==x['same_as_control']==x['one']+x['none']+x['both']==2*n)
        require(x['none']==2*n*(v!='full') and x['both']==2*n*(v=='full' and m=='busy'))
        require(x['cancel']==2*n*(m=='cancel') and x['changed']==2*n*(m=='switch'))
        for rule in RULES:
            unique=(rule!='absent' and v=='full' and m!='busy')
            require(x[rule+'_reserved']==2*n*(unique and m!='decoy'))
            require(x[rule+'_reservation_error']==2*n*(unique and m=='decoy'))
    for k,x in doc['pairs'].items():
        m,v,p,r=k.split('/')
        require(0<=x['strict']<=x['h']<=n-x['e'] and x['n']==n and x['after_lock']<=x['h'])
        if p!='distinct' or v!='full' or m=='busy' or r=='absent':
            require(x['h']==0)
        for table,labels in (('phase','05'),('posting','124')):
            rows=[doc[table].get(k+'/'+label,{}) for label in labels]
            require(sum(y.get('n',0) for y in rows)==n*2)
            for y in filter(bool,rows):
                require(0<=y['strict']<=min(y['own'],y['h250'],y['early']))
                require(max(y['after_lock'],y['own'],y['h250'])<=y['h']<=y['n']-y['e'])
                if table=='posting' and v=='full' and m!='busy' and r!='absent':
                    require(y['h' if m=='stable' else 'e']==y['n'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    action=sys.argv[1]
    target=HERE/'results475b.json'
    name='seal475b.json'
    if action=='--audit':
        saved=load(target.name)
        require(saved['seal']==load(name))
        audit(saved,N)
        return
    create, smoke=action=='--collect', action=='--smoke'
    if create:
        require(not target.exists() and not (HERE/name).exists())
    with ExitStack() as stack:
        records,pins,ticks,sizes=execute(stores(stack),smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES),views=list(VIEWS),pairs=list(PAIRS),
                  states=sizes,clock=seal_digest(ticks),python=sys.version.split()[0],
                  sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(records)==N and seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','modes','views','pairs','states')))
    doc=dict(seal=seal,**score(records,pins,ticks))
    audit(doc,len(records))
    if smoke:
        print('Technical block passed',len(records))
        return
    if create:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(target.name)
    require(saved['seal']==seal)
    audit(saved,N)
    require(saved['observed']==doc['observed'])
    for section in ('phase','posting','pairs'):
        def logical(items):
            return {k:(r['n'],r['h'],r['e']) for k,r in items.items()}
        require(logical(saved[section])==logical(doc[section]))
    print('All logical summaries reproduced. The original clocks are not replayed.')


if __name__ == '__main__':
    main()
