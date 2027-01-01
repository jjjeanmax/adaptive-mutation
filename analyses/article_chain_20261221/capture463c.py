"""Passive recovery after losing the final notification. No disk-backed database."""
from collections import Counter,defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from queue import Empty,SimpleQueue
from random import Random
from threading import Event,Lock,Thread
from time import perf_counter_ns as now
import sqlite3
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture463b import train,warning,wait,require,WINDOW,PREFIX,QUIET,seal_digest,commit,load
from phase_recovery463c import Owner,Latch

BLOCKS = 12
CASES = ('pause','refused','partial','cancelled','fast')
MODES = ('full','drop','restart','outage')
METHODS = ('push','recover','number','write')
PERIOD = 40_000_000


class Consumer:
    """The consumer keeps its key and advice if the subscriber disappears."""
    def __init__(self,key,flags,method,snapshot):
        self.slot = Latch(key,flags,method)
        self.lookup = snapshot
        self.lock = Lock()
        self.thread = None
        self.at = None
        self.cost = []

    def start(self):
        # No replay queue, saved cursor, owner state or close flag carried over.
        self.messages = SimpleQueue()
        self.thread = Thread(target=self.watch,daemon=True)
        self.thread.start()

    def watch(self):
        deadline = now()
        while True:
            if self.slot.method=='recover' and now()>=deadline:
                start = now()
                answer = self.lookup(self.slot.key)
                end = now()
                self.cost.append(end-start)
                with self.lock:
                    if self.slot.reconcile(answer):
                        self.at = now()
                        return
                deadline = end+PERIOD
            timeout = max(0,(deadline-now())/1e9) if self.slot.method=='recover' else None
            try:
                notice = self.messages.get(timeout=timeout)
            except Empty:
                continue
            if notice is None:
                return
            with self.lock:
                if self.slot.notice(*notice):
                    self.at = now()
                    return

    def close(self):
        self.messages.put(None)
        self.thread.join(timeout=3)
        require(not self.thread.is_alive())

    def read(self,key):
        with self.lock:
            return any(self.slot.read(key))


def delay_to(stamp):
    Event().wait(max(0,(stamp-now())/1e9))


def trial(pool,retained,case,k,rng):
    # The small number and the locally assigned generation are both reused.
    old,new = (7,1,2*k),(7,1,2*k+1)
    owner = Owner()
    owner.register(old,0)
    owner.child(old,1)
    owner.done(old,0)
    hint = warning(retained,PREFIX)
    require(all(hint) and not any(warning(retained,QUIET)))
    consumers = {(mode,m):Consumer(old,hint,m,
                 lambda key,enabled=mode!='outage':owner.snapshot(key,available=enabled))
                 for mode in MODES for m in METHODS}
    order = list(consumers)
    rng.shuffle(order)
    entered,go,closed,withdraw = Event(),Event(),Event(),Event()
    times = {}
    seen = {}

    def send(kind,key):
        for mode,m in order:
            if mode!='full' and kind=='close' and key==old:
                continue
            consumers[mode,m].messages.put((kind,key))

    def use(key):
        # Snapshot all alternatives under their application locks. No
        # operation waits on a query to the owner or a prediction.
        locks = [x.lock for x in consumers.values()]
        for lock in locks:
            lock.acquire()
        try:
            flags = [any(x.slot.read(key)) for x in consumers.values()]
            t = now()
            number = (19,)[0]
        finally:
            for lock in reversed(locks):
                lock.release()
        return flags,t,number

    def write(key,value):
        db.execute('insert into sink values(?,?)',(key[2],value))
        send('write',key)

    def work():
        if case=='partial':
            write(old,9)
            times['partial'] = now()
        entered.set()
        wait(go)
        taken = not withdraw.is_set()
        if taken:
            seen['old'],times['read'],number = use(old)
            write(old,number*number)
        times['lo'] = now()
        return taken

    def end(f):
        require(f.done() and not f.cancelled())
        times['hi'] = now()
        require(owner.done(old,1))
        times['sealed'] = now()
        send('close',old)
        closed.set()

    with closing(sqlite3.connect(':memory:',check_same_thread=False,isolation_level=None)) as db:
        db.execute('create table sink(id integer,v integer)')
        for pair in order:
            consumers[pair].start()
        times['start'] = now()
        job = pool.submit(work)
        job.add_done_callback(end)
        wait(entered)
        require(job.running())
        if case=='refused':
            require(not job.cancel())
        owner.register(new,0)
        seen['new'],times['next'],v = use(new)
        write(new,v)
        require(owner.done(new,0) and owner.snapshot(old)==(old,1))
        send('close',new)
        for m in METHODS:
            consumers['restart',m].close()
        if case=='cancelled':
            withdraw.set()
        if case in ('pause','refused','partial'):
            delay_to(times['next']+270_000_000)
        go.set()
        wrote = job.result(timeout=3)
        wait(closed)
        require(wrote==(case!='cancelled'))
        expected = [(new[2],19)]
        if case=='partial':
            expected.insert(0,(old[2],9))
        if wrote:
            expected.append((old[2],361))
        require(db.execute('select * from sink order by rowid').fetchall()==expected)
        delay_to(times['sealed']+70_000_000)
        times['boot'] = now()
        for m in METHODS:
            consumers['restart',m].start()
        delay_to(times['hi']+WINDOW+5_000_000)
        times['stop'] = now()
        for x in consumers.values():
            x.close()
    return dict(case=case,flags=hint,written=wrote,seen=seen,times=times,
                data=[(x.at,x.cost) for x in consumers.values()])


def capture(blocks):
    rng = Random(46303)
    rows = []
    model = train()
    with ThreadPoolExecutor(max_workers=1) as pool:
        for i in range(blocks):
            order = list(CASES)
            rng.shuffle(order)
            for case in order:
                rows.append(trial(pool,model,case,len(rows)+1,rng))
    return rows


def footprint(row):
    # Delivery races and timestamps are included in the separate full seal.
    return row['case'],row['written'],row['flags'],row['seen']['new']


def summary(values):
    z = sorted(values)
    return [len(z),z[0],z[(len(z)-1)//2],z[-1]] if z else [0]*4


def score(rows):
    by = defaultdict(Counter)
    cost = defaultdict(list)
    for row in rows:
        t = row['times']
        case = row['case']
        wrote = row['written']
        lo,hi = t['lo'],t['hi']
        require(t['start']<=t['next']<=lo<=hi<=t['sealed']<=t['boot'])
        require(t['stop']>=hi+WINDOW)
        if wrote:
            require(t['next']<=t['read']<=lo)
        if case=='partial':
            require(t['partial']<=t['next'])
        for i,(at,queries) in enumerate(row['data']):
            mode,m = MODES[i//len(METHODS)],METHODS[i%len(METHODS)]
            name = mode+'/'+m
            if queries:
                require(m=='recover')
                cost[name+'/query'].extend(queries)
            if at is not None:
                require(t['start']<=at)
                if at>=hi:
                    cost[name+'/delay'].append(at-lo)
            if mode=='full' and m=='recover':
                push = row['data'][0][0]
                if push is not None and at is not None:
                    cost['full/difference'].append(at-push)
            foreign = row['seen']['new'][i]
            live = wrote and row['seen']['old'][i]
            if wrote and at!=t['read']:
                require(live==(at is None or t['read']<at))
            for group in ('all',case):
                v = by[group+'/'+name]
                v.update(n=1,written=int(wrote),withdrawn=int(not wrote),
                         foreign=int(foreign),live=int(live),
                         eligible=int(wrote and t['read']-t['start']>WINDOW),
                         lead=int(live and t['read']-t['start']>WINDOW),
                         early=int(at is not None and at<lo),
                         uncertain=int(at is not None and lo<=at<hi),
                         timely=int(at is not None and hi<=at<lo+WINDOW),
                         late=int(at is not None and at>=hi and at>=lo+WINDOW),
                         absent=int(at is None),stale=int(at is None or at>=hi+WINDOW),
                         queries=len(queries),query_ns=sum(queries))
    diff = cost['full/difference']
    return dict(by=by,ns={k:summary(v) for k,v in cost.items()},
                full=dict(paired=len(diff),slower=sum(x>0 for x in diff),
                          faster=sum(x<0 for x in diff),equal=diff.count(0)))


def audit(doc,blocks):
    for mode in MODES:
        for m in METHODS:
            name = mode+'/'+m
            total = doc['by']['all/'+name]
            for k,n in total.items():
                require(n==sum(doc['by'][c+'/'+name][k] for c in CASES))
            for case in (*CASES,'all'):
                v = doc['by'][case+'/'+name]
                n = v['n']
                require(n==(len(CASES)*blocks if case=='all' else blocks))
                require(all(type(x) is int and x>=0 and (x<=n or k in ('queries','query_ns'))
                            for k,x in v.items()))
                require(v['written']+v['withdrawn']==n)
                require(sum(v[k] for k in ('early','uncertain','timely','late','absent'))==n)
                require(v['lead']<=v['live']<=v['written'] and v['lead']<=v['eligible'])
                require(v['absent']<=v['stale'] and v['timely']+v['stale']<=n)
                if case!='all':
                    require(v['withdrawn']==(n if case=='cancelled' else 0))
                if m in ('recover','push'):
                    require(v['foreign']==v['early']==v['uncertain']==0)
                    require(v['lead']==v['eligible'] and v['live']==v['written'])
                if m!='number':
                    require(v['foreign']==0)
                if m=='number':
                    require(v['foreign']==n)
                if m=='push' and mode!='full' or m=='recover' and mode=='outage':
                    require(v['absent']==n)
            require(doc['ns'].get(name+'/query',[0])[0]==total['queries'])
    d = doc['full']
    require(d['paired']==sum(d[k] for k in ('slower','equal','faster')))
    require(d['paired']==doc['ns']['full/difference'][0])
    for n,lo,mid,hi in doc['ns'].values():
        require(n>=0 and lo<=mid<=hi)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results463c.json'
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal463c.json'))
        audit(doc,BLOCKS)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal463c.json').exists())
    blocks = 1 if mode=='--smoke' else BLOCKS
    rows = capture(blocks)
    if mode=='--smoke':
        doc = score(rows)
        audit(doc,blocks)
        print('technical block checked',doc['by']['all/restart/recover'])
        return
    pins = [seal_digest(footprint(r)) for r in rows]
    meta = dict(cycles=blocks,jobs=len(rows),clock=seal_digest(rows))
    seal = commit(pins,meta,'seal463c.json') if mode=='--collect' else load('seal463c.json')
    require(seal['blocks']==seal['jobs']==len(rows)==len(CASES)*blocks and seal['cycles']==blocks)
    require(seal['observations']==seal_digest(pins))
    if mode=='--collect':
        require(seal['clock']==meta['clock'])
    doc = dict(seal=seal,**score(rows))
    audit(doc,blocks)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(result.name)
    require(old['seal']==seal)
    audit(old,blocks)
    for name,row in old['by'].items():
        require(all(doc['by'][name][k]==row[k] for k in ('n','written','withdrawn','foreign')))
    print(doc['by']['all/restart/recover'])


if __name__=='__main__':
    main()
