"""Passive concurrent lifecycle notifications. Only toy numbers in memory."""
from collections import Counter,defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from queue import SimpleQueue
from random import Random
from threading import Event,Lock,Thread,Timer
from time import perf_counter_ns as now
import sqlite3
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture462d import archive,learn,c,require,seal_digest,commit,load
from phase_lifecycle463b import Advice,warning,METHODS,CHANNELS

CASES = ('pause','accepted','refused','after','race','handoff')
WINDOW = 250_000_000
BLOCKS = 10
PREFIX = tuple(zip('GDXGDXGOOOCCCHJ',(200,200,401,200,200,401,200,401,401,200,200,200,200,200,200),strict=True))
QUIET = (('G',200),('O',200),('C',200))


def wait(gate):
    require(gate.wait(3))


def train():
    for path in c.a.PINS:
        if 'r06' not in path:
            p = c.a.BASE/path
            require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    lines = [line for _,line in archive(True,True)]
    require(sum(map(len,lines))==37936)
    return learn(lines)[-1]


class Receiver:
    """Source and monitor communicate only opaque generation and event kind."""
    def __init__(self):
        self.mail = SimpleQueue()
        self.pending = SimpleQueue()
        self.times = {}
        self.used = {}
        self.lock = Lock()
        self.first = Thread(target=self.receive,daemon=True)
        self.second = Thread(target=self.apply,daemon=True)
        self.first.start()
        self.second.start()

    def install(self,key,flags):
        with self.lock:
            self.rules = {(x,y):Advice(key,flags,y) for x in CHANNELS for y in METHODS}
            self.times = {}
            self.used = {}
            return now()

    def send(self,key,kind,channels):
        self.mail.put((key,kind,channels))

    def receive(self):
        while (item:=self.mail.get()) is not None:
            self.pending.put((item,now()))
        self.pending.put(None)

    def apply(self):
        while (packet:=self.pending.get()) is not None:
            (key,kind,channels),received = packet
            if kind=='drain':
                key.set()
                continue
            with self.lock:
                for x in channels:
                    self.times[x,kind] = received
                    for y in METHODS:
                        if self.rules[x,y].apply(key,kind):
                            self.used[x,y] = now()

    def sample(self,key):
        with self.lock:
            live = tuple(any(self.rules[x,y].read(key)) for x in CHANNELS for y in METHODS)
            return now(),live

    def finish(self):
        done = Event()
        self.send(done,'drain',())
        wait(done)
        with self.lock:
            return [[self.times.get((x,'terminal')),self.used.get((x,y))]
                    for x in CHANNELS for y in METHODS]

    def close(self):
        self.mail.put(None)
        self.second.join(timeout=3)
        require(not self.second.is_alive())


def trial(pool,rx,model,key,case):
    started,gate,chosen,resume,parent_done,closed = (Event() for _ in range(6))
    lock = Lock()
    ref = {}
    clocks = {}
    value = (13,)

    def write():
        with rx.lock:
            ref['live'] = tuple(any(rx.rules[x,y].read(key)) for x in CHANNELS for y in METHODS)
            clocks['read'] = now()
            x = value[0]
        db.execute('insert into sink values(?,?)',(key,x*x))
        clocks['commit'] = now()

    def child():
        started.set()
        wait(gate)
        with lock:
            # The dispatcher may withdraw an unclaimed continuation only.
            taken = not ref.get('withdrawn',False)
            ref['taken'] = taken
            clocks['claim'] = now()
        chosen.set()
        if taken:
            wait(resume)
            if case=='handoff':
                pool.submit(write).result(timeout=3)
            else:
                write()
        clocks['lo'] = now()
        return taken

    def end(f):
        require(f.done() and not f.cancelled())
        # Both root and child must have returned. No further work can
        # register on this token. The result is not passed to the monitor.
        wait(parent_done)
        clocks['hi'] = now()
        rx.send(key,'terminal',('full',))
        rx.send(key-1,'terminal',('wrong',))
        ref['timer'] = Timer(.280,rx.send,args=(key,'terminal',('late',)))
        ref['timer'].start()
        closed.set()

    def parent():
        job = pool.submit(child)
        ref['future'] = job
        job.add_done_callback(end)
        return value[0]

    def exit_root(f):
        require(f.done())
        rx.send(key,'parent',CHANNELS)
        parent_done.set()

    def request():
        clocks['request'] = now()
        rx.send(key,'request',CHANNELS)
        if case=='refused':
            require(not ref['future'].cancel())
        else:
            with lock:
                ref['withdrawn'] = not ref.get('taken',False)

    with closing(sqlite3.connect(':memory:',check_same_thread=False,isolation_level=None)) as db:
        db.execute('create table sink(id integer primary key, v integer)')
        flags = warning(model,PREFIX)
        require(all(flags))
        clocks['start'] = rx.install(key,flags)
        root = pool.submit(parent)
        root.add_done_callback(exit_root)
        wait(started)
        wait(parent_done)
        require(root.result(timeout=3)==13 and ref['future'].running())
        if case=='accepted':
            request()
        if case=='race':
            rival = pool.submit(race_request,gate,request)
        gate.set()
        wait(chosen)
        if case=='race':
            rival.result(timeout=3)
        elif case in ('after','refused'):
            request()
        if case in ('pause','refused'):
            # Fixed workload pause. No synchronisation on monitor progress.
            resume.wait(max(0,(clocks['claim']+270_000_000-now())/1e9))
        resume.set()
        wrote = ref['future'].result(timeout=3)
        require(ref['future'].done() and not ref['future'].cancelled())
        rows = db.execute('select * from sink').fetchall()
        require(rows==([(key,169)] if wrote else []) and wrote==ref['taken'])
        require(case=='race' or wrote==(case!='accepted'))
        # Next occupant uses the same slot immediately. Inspect both
        # the previous advice and what would actually match this new key.
        next_flags = warning(model,QUIET)
        require(not any(next_flags))
        with rx.lock:
            active = tuple(any(rx.rules[x,y].read(key)) for x in CHANNELS for y in METHODS)
            foreign = tuple(any(rx.rules[x,y].read(key+1)) for x in CHANNELS for y in METHODS)
            clocks['next'] = now()
            x = value[0]
        db.execute('insert into sink values(?,?)',(key+1,x))
        require(db.execute('select v from sink where id=?',(key+1,)).fetchall()==[(13,)]
                and not any(foreign))
        wait(closed)
        require(clocks['lo']<=clocks['hi'])
        ref['timer'].join(timeout=3)
        require(not ref['timer'].is_alive())
        data = rx.finish()
    return dict(case=case,key=key,flags=flags,next_flags=next_flags,clocks=clocks,
                live=ref.get('live'),active=active,foreign=foreign,delivery=data,wrote=wrote)


def race_request(gate,fn):
    wait(gate)
    fn()


def capture(blocks):
    rng = Random(463)
    rows = []
    model = train()
    with ThreadPoolExecutor(max_workers=3) as pool,closing(Receiver()) as rx:
        for i in range(blocks):
            order = list(CASES)
            rng.shuffle(order)
            for name in order:
                rows.append(trial(pool,rx,model,len(rows)*2+2,name))
    return rows


def footprint(r):
    # The winner of the uncontrollled race is measured, not fixed.
    return (r['case'],r['key'],r['flags'],r['next_flags'],r['foreign'],
            None if r['case']=='race' else r['wrote'],
            [(a is not None,b is not None) for a,b in r['delivery']])


def score(rows):
    by = defaultdict(Counter)
    lag = defaultdict(list)
    for r in rows:
        t = r['clocks']
        lo,hi = t['lo'],t['hi']
        wrote = r['wrote']
        if wrote:
            require(t['start']<=t['claim']<=t['read']<=t['commit']<=lo)
        else:
            require('read' not in t and 'request' in t and t['request']<=t['claim'])
        require(lo<=t['next'] and lo<=hi and all(r['flags']))
        for i,(received,used) in enumerate(r['delivery']):
            x,y = CHANNELS[i//len(METHODS)],METHODS[i%len(METHODS)]
            require((received is None)==(x=='missing'))
            if received is not None:
                require(received>=hi)
            if y=='terminal':
                require((used is not None)==(x in ('full','late')))
                if used is not None:
                    require(used>=received)
                    for stage,value in [('arrival',received-hi),('apply',used-received),('total',used-lo)]:
                        lag[x+'/'+stage].append(value)
            if used is not None:
                require(used>=t['start'])
                if used!=t['next']:
                    require(r['active'][i]==(used>t['next']))
                if wrote and used!=t['read']:
                    require(r['live'][i]==(used>t['read']))
            live = wrote and r['live'][i]
            early = used is not None and used<lo
            boundary = used is not None and lo<=used<hi
            clean = used is not None and hi<=used<lo+WINDOW
            stale = used is None or used>=hi+WINDOW
            for case in ('all',r['case']):
                value = by[f'{case}/{x}/{y}']
                value.update(n=1,written=int(wrote),withdrawn=int(not wrote),
                             receipt=int(received is not None),applied=int(used is not None),
                             premature=int(early),uncertain=int(boundary),timely=int(clean),
                             late=int(used is not None and used>=hi and used>=lo+WINDOW),
                             absent=int(used is None),stale=int(stale),
                             active_at_read=int(live),
                             lead=int(live and t['read']-t['start']>WINDOW),
                             eligible=int(wrote and t['read']-t['start']>WINDOW),
                             stale_at_next=int(r['active'][i]),foreign=int(r['foreign'][i]))
    return dict(by=by,delay_ns={k:[len(v),min(v),sorted(v)[(len(v)-1)//2],max(v)]
                                 for k,v in lag.items()})


def audit(doc,blocks):
    for x in CHANNELS:
        for y in METHODS:
            total = doc['by'][f'all/{x}/{y}']
            require(total['n']==blocks*len(CASES))
            for k,n in total.items():
                require(n==sum(doc['by'][f'{c}/{x}/{y}'][k] for c in CASES))
            for case in (*CASES,'all'):
                v = doc['by'][f'{case}/{x}/{y}']
                n = v['n']
                require(n==(blocks if case!='all' else blocks*len(CASES)))
                require(all(type(z) is int and 0<=z<=n for z in v.values()))
                require(v['written']+v['withdrawn']==n and v['foreign']==0)
                require(sum(v[k] for k in ('premature','uncertain','timely','late','absent'))==n)
                require(v['applied']+v['absent']==n and v['absent']<=v['stale'])
                require(v['lead']<=v['eligible']<=v['written'] and v['lead']<=v['active_at_read'])
                require(v['active_at_read']<=v['written'])
                if y=='terminal':
                    require(v['premature']==v['uncertain']==0 and v['lead']==v['eligible'])
                    require(v['applied']==(n if x in ('full','late') else 0))
                if y=='hold':
                    require(v['absent']==n)
                if case not in ('all','race'):
                    require(v['written']==(0 if case=='accepted' else n))
    for k in ('full','late'):
        for metric in ('arrival','apply','total'):
            n,lo,mid,hi = doc['delay_ns'][k+'/'+metric]
            require(n==blocks*len(CASES) and 0<=lo<=mid<=hi)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results463b.json'
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal463b.json'))
        audit(doc,BLOCKS)
        print('checked saved counts')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal463b.json').exists())
    blocks = 1 if mode=='--smoke' else BLOCKS
    rows = capture(blocks)
    if mode=='--smoke':
        doc = score(rows)
        audit(doc,blocks)
        print('technical block checked',doc['by']['all/full/terminal'])
        return
    pins = [seal_digest(footprint(r)) for r in rows]
    meta = dict(cycles=blocks,jobs=len(rows),clock=seal_digest(rows))
    seal = commit(pins,meta,'seal463b.json') if mode=='--collect' else load('seal463b.json')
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
    for key,v in doc['by'].items():
        fields = ['n','applied','receipt','foreign']
        if key.split('/')[0] not in ('all','race'):
            fields.extend(('written','withdrawn'))
        require(all(old['by'][key][k]==v[k] for k in fields))
    print(doc['by']['all/full/terminal'])


if __name__=='__main__':
    main()
