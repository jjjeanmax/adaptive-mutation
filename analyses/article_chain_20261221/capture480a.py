"""Dynamic delegation between two shared executors, in memory only."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
from itertools import product
import json
from pathlib import Path
from queue import Queue
from random import Random
import sqlite3
import sys
from threading import Event, Lock
from time import perf_counter_ns as now, sleep

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest as seal_digest, require
from phase_tree480 import Branch, Recipient, first_read

N=16
LIMIT=250_000_000
MODES=('clean','duplicate','retry','dark','outside')
STARTS=('near','later')
RULES=('tree','direct','counter')
POLICIES=('idle',)+RULES
PHASE=('uncertain','reset')


def load(name):
    return json.loads((HERE/name).read_bytes())


def receipt(value):
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript('PRAGMA temp_store=MEMORY; CREATE TABLE ledger(result INTEGER);')
        db.execute('INSERT INTO ledger VALUES (?)',(value,))
        lo=now()
        db.commit()
        hi=now()
        rows=db.execute('SELECT result FROM ledger').fetchall()
        require(rows==[(value,)])
        return rows[0][0],lo,hi


class Pool:
    """Local queued plus running counts. No issued links are stored here."""
    def __init__(self,executor):
        self.lock=Lock()
        self.executor=executor
        self.local=Counter()

    def idle(self,job):
        with self.lock:
            return self.local[job]==0

    def submit(self,job,fn,*args):
        def run():
            try:
                return fn(*args)
            finally:
                with self.lock:
                    self.local[job]-=1
                    if not self.local[job]:
                        del self.local[job]
        with self.lock:
            self.local[job]+=1
        return self.executor.submit(run)


def receive(mail,notices):
    stamps={}
    while True:
        item=mail.get(timeout=10)
        if item is None:
            return stamps
        name,key,sent=item
        registry,old,new,other=notices[name]
        arrived=registry.remove(key)
        require(key is old and name not in stamps and arrived is not None and
                sent<=arrived and registry.active(other) and all(map(registry.active,new)))
        require(registry.remove(key) is None)
        stamps[name]=(sent,arrived)


def trial(mode,start,x,order,pools):
    a,b,delivery,consumer,starter=pools
    job,foreign=object(),object()
    mail,link=Queue(),Queue()
    notices={}
    for r in POLICIES:
        reg=Recipient()
        notices[r]=(reg,reg.enter(7),(reg.enter(7),reg.enter(7)),reg.enter(7))
    listener=consumer.submit(receive,mail,notices)
    held,release=Event(),Event()

    def other():
        held.set()
        require(release.wait(10))
        return receipt(x+100)

    def retire(rule):
        mail.put((rule,notices[rule][1],now()))

    def transfer():
        # A local instance knows only its child link. B's degree is not
        # registered here. The data message is moved by another executor.
        edge=object()
        root={r:Branch(r) for r in RULES}
        for node in root.values():
            node.delegate(edge)
            require(not node.finish())
        link.put((edge,x))
        return root

    def ack(root,r,edge):
        if root[r].confirm(edge):
            retire(r)

    def branch(edge,value,root):
        # This invocation lives at B. Each completion is relayed to the
        # parent on A's queue. No table of ancestors/descendants is shared.
        children={r:Branch(r) for r in RULES}
        first,second=object(),object()
        for node in children.values():
            node.delegate(first)
            if mode!='outside':
                node.delegate(second)
            require(not node.finish() and not node.confirm(object()))

        def finish(key):
            for r,node in children.items():
                if node.confirm(key):
                    a.submit(job,ack,root,r,edge).result(10)

        acknowledgments=Queue()
        def leaf(token,number,lose):
            written=receipt(number)
            # Retry a lost notification from the worker's local outbox.
            def transmit(drop):
                if not drop:
                    acknowledgments.put(token)
            transmit(lose)
            if mode=='duplicate' and token is first:
                transmit(False)
            if lose and mode=='retry':
                sleep(.002)
                transmit(False)
            return written

        one=a.submit(job,leaf,first,2*value+1,False)
        finish(acknowledgments.get(timeout=10))
        if mode=='duplicate':
            finish(acknowledgments.get(timeout=10))
        left=one.result(10)
        # Second continuation is already outstanding while its dispatch
        # is delayed. In outside it deliberately bypasses all observers.
        sleep(.003)
        two=a.submit(job,leaf,second,3*value+7,mode in ('retry','dark','outside'))
        if mode not in ('dark','outside'):
            finish(acknowledgments.get(timeout=10))
        right=two.result(10)
        require(acknowledgments.empty())
        return left,right

    def route(root):
        edge,value=link.get(timeout=10)
        sleep(.003)
        return b.submit(job,branch,edge,value,root).result(10)

    def new():
        if start=='later':
            sleep(.012)
        # Common pre-read snapshot, independent of whether removal arrived.
        reg,old,keys,_=notices['tree']
        begin=now()
        retired=not reg.active(old)
        ready=now()
        masks=[first_read(retired,name) for name in PHASE]
        issued=now()
        source=(x,)
        result=[]
        for i in order:
            require(reg.active(keys[i]))
            edge=now()
            number,lo,hi=receipt(source[0])
            result.append((i,number,edge,lo,hi))
        return begin,ready,issued,retired,masks,result

    # Genuine unrelated work occupies a worker of A using the same display
    # slot. It has a different subscription and no parent edge in this tree.
    busy=a.submit(foreign,other)
    try:
        require(held.wait(10))
        root=a.submit(job,transfer).result(10)
        # Sample in the constructed transit interval, with A empty for this
        # generation and B yet to receive it. This is a negative control.
        require(a.idle(job) and b.idle(job) and not a.idle(foreign))
        retire('idle')
        dispatch=now()
        outcome=delivery.submit(route,root)
        next_jobs=starter.submit(new)
        old_results=outcome.result(10)
        readings=next_jobs.result(10)
        mail.put(None)
        stamps=listener.result(10)
        require(not busy.done())
        for r,(reg,old,keys,other_key) in notices.items():
            require(reg.active(other_key) and all(map(reg.active,keys)) and
                    reg.active(old)==(r not in stamps))
    finally:
        release.set()
    other_value,other_lo,other_hi=busy.result(10)
    left,right=old_results
    require((left[0],right[0],other_value)==(2*x+1,3*x+7,x+100))
    require(dispatch<=left[1]<=left[2]<=right[1]<=right[2]<=other_lo<=other_hi)
    begin,ready,issued,retired,masks,results=readings
    require(dispatch<=begin<=ready<=issued<=results[0][2])
    require([i for i,*_ in results]==order and all(value==x and edge<=lo<=hi
            for _,value,edge,lo,hi in results))
    require(results[0][-1]<=results[1][2]<=results[1][-1]<=other_lo)
    require(('tree' in stamps)==('direct' in stamps))
    if 'tree' in stamps:
        t=stamps['tree'][1]
        # Clock at remove is taken under the same lock as active().
        require(t<=ready if retired else t>=begin)
    else:
        require(not retired)
    logical=(left[0],right[0],other_value,[(i,v) for i,v,*_ in results],sorted(stamps))
    return logical,(dispatch,old_results,stamps,readings,other_lo,other_hi)


def capture(smoke):
    records,pins,ticks=[],[],[]
    rng=Random(f'480a/{smoke}')
    with ExitStack() as stack:
        aa,bb,delivery,consumer,starter=[stack.enter_context(ThreadPoolExecutor(n))
                                        for n in (2,1,1,1,1)]
        pools=Pool(aa),Pool(bb),delivery,consumer,starter
        for index in range(1 if smoke else N):
            cases=list(product(MODES,STARTS))
            rng.shuffle(cases)
            for mode,start in cases:
                x=rng.randrange(1,1<<20)
                order=rng.sample([0,1],2)
                logical,timing=trial(mode,start,x,order,pools)
                record=(index,mode,start,x,order,logical)
                records.append((record,timing))
                pins.append(seal_digest(record))
                ticks.append(seal_digest(timing))
    return records,pins,ticks


def score(records,pins,ticks):
    retire,phase,both=(defaultdict(Counter) for _ in range(3))
    for (record,timing),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(record)==pin and seal_digest(timing)==tick)
        index,mode,start,x,order,logical=record
        dispatch,(left,right),stamps,readings,_,_=timing
        lo,hi=right[1:]
        begin,ready,issued,retired,masks,results=readings
        require(logical[3]==[(i,x) for i in order] and logical[4]==sorted(stamps))
        prefix=mode+'/'+start+'/'
        for r in POLICIES:
            row=retire[prefix+r]
            row.update(n=1,retained=1,foreign=1)
            if r not in stamps:
                row['missing']+=1
                continue
            sent,arrived=stamps[r]
            outcome='early' if arrived<lo else 'unclear' if arrived<hi else (
                'ok' if arrived<lo+LIMIT else 'late')
            row[outcome]+=1
            row.update(transport_ns=arrived-sent,sent_early=int(sent<lo),duplicate_rejected=1,
                       prior=int(arrived<begin),after=int(arrived>ready),during=int(begin<=arrived<=ready))
        arrival=stamps.get('tree',(None,None))[1]
        good=arrival is not None and hi<=arrival<lo+LIMIT
        for name,mask in zip(PHASE,masks,strict=True):
            hits=errors=0
            for role,number,edge,a,b in results:
                truth=(1,32)[role]
                h=int(mask==truth)
                e=int(not mask&truth)
                hits+=h
                errors+=e
                phase[prefix+name+'/q'+str(role*5)].update(
                    n=1,h=h,e=e,read=int(number==x),retired=int(retired),
                    own=int(h and issued<edge and issued-begin<LIMIT),
                    over=int(edge<lo),after_write=int(edge>=hi),
                    edge_before=int(arrival is not None and edge<arrival),
                    edge_after=int(arrival is not None and edge>arrival),
                    edge_equal=int(arrival is not None and edge==arrival),
                    committed=int(a<=b and b-begin<LIMIT),
                    timely=int(good),joint=int(h and good))
            both[prefix+name].update(n=1,h=int(hits==2),e=int(errors>0),same=1,
                                     restored=int(good),joint=int(good and hits==2))
    return dict(retire=retire,phase=phase,pairs=both)


def audit(doc,n):
    require(len(doc['retire'])==40 and len(doc['phase'])==40 and len(doc['pairs'])==20)
    for mode,start in product(MODES,STARTS):
        prefix=mode+'/'+start+'/'
        for r in POLICIES:
            t=Counter(doc['retire'][prefix+r])
            require(t['n']==n==t['retained']==t['foreign']==
                    sum(t[f] for f in ('early','ok','late','unclear','missing')))
            require(t['prior']+t['after']+t['during']==t['duplicate_rejected']==n-t['missing'])
            if r=='idle':
                require(t['sent_early']==n)
            elif mode=='dark':
                require(t['missing']==n)
            else:
                require(t['missing']==0)
                bypass=mode=='outside' or (mode=='duplicate' and r=='counter')
                require(t['sent_early']==n*int(bypass))
                if not bypass:
                    require(t['early']==t['unclear']==0)
        tree=Counter(doc['retire'][prefix+'tree'])
        for name in PHASE:
            pair=doc['pairs'][prefix+name]
            a,b=[doc['phase'][prefix+name+'/'+q] for q in ('q0','q5')]
            require(pair['n']==pair['same']==n and pair['h']==pair['joint']==0)
            require(pair['restored']==tree['ok']==a['timely']==b['timely'])
            require(a['retired']==b['retired'] and tree['prior']<=a['retired']<=
                    tree['prior']+tree['during'])
            require(pair['e']==n*int(name=='reset'))
            for v in (a,b):
                require(v['n']==v['read']==n and v['h']+v['e']==pair['e'])
                require(v['over']+v['after_write']<=n and v['own']<=v['h'])
                require(v['edge_before']+v['edge_after']+v['edge_equal']==n-tree['missing'])
                require(v['edge_before']<=n-v['retired'] and v['edge_after']>=tree['prior'])
                require(0<=v['committed']<=n)
                require(max(0,v['h']+tree['ok']-n)<=v['joint']<=min(v['h'],tree['ok']))
            require(a['h']==b['e']==a['retired']*int(name=='reset'))
            require(b['h']==a['e'] and a['joint']+b['joint']==tree['ok']*int(name=='reset'))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    action=sys.argv[1]
    target=HERE/'results480a.json'
    name='seal480a.json'
    if action=='--audit':
        saved=load(target.name)
        require(saved['seal']==load(name))
        audit(saved,N)
        return
    smoke,create=action=='--smoke',action=='--collect'
    if create:
        require(not target.exists() and not (HERE/name).exists())
    records,pins,ticks=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(modes=list(MODES),starts=list(STARTS),policies=list(POLICIES),
                  rules=list(PHASE),n=N,clock=seal_digest(ticks),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(records)==10*N and seal['observations']==seal_digest(pins))
        require(all(meta[k]==seal[k] for k in ('modes','starts','policies','rules','n')))
        require(not create or meta['clock']==seal['clock'])
    doc=dict(seal=seal,**score(records,pins,ticks))
    audit(doc,1 if smoke else N)
    if smoke:
        print('Technical pair checks passed:',len(records))
        return
    if create:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(target.name)
    require(saved['seal']==seal)
    audit(saved,N)
    for key,row in doc['retire'].items():
        require(all(row[f]==saved['retire'][key].get(f,0)
                    for f in ('n','retained','foreign','missing','sent_early')))
    print('480a logical outcomes checked. Timings and concurrent snapshots are run-specific.')


if __name__=='__main__':
    main()
