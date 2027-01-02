"""Paired first calls. Pure arithmetic probes and an independent SQLite receipt."""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture473 import commit, require, seal_digest, load
from phase_joint474b import RULES, probes, decide

LIMIT = 250_000_000
BASE = ('open', 'control')
MODES = ('linked', 'independent', 'inventory', 'swap')
CHANNELS = ('full', 'missing', 'late')
CACHES = ('private', 'shared')
BLOCKS = 32


def issue(db, order, a, b, channel, cache, source, weight, bias, swap):
    # Each invocation uses the same real service and the same two open amounts.
    # Neither a role nor an actual value is passed to the probe observer.
    def request(state):
        return state[a] > 0

    def total(state, z):
        return bias + state[b] * z

    estimates, clocks = {}, {}
    inputs = []
    receipts = []
    for arm in order:
        start = now()
        state = (weight, weight)
        key = cache[source][0]
        require(request(state))
        mailbox = []
        if arm in RULES:
            samples = probes(request, total, state)
            if channel == 'missing':
                samples = tuple((call, None) for call, _ in samples)
            # Late transport withholds the entire vector until after the read.
            if channel != 'late':
                mailbox.append(samples)
            rows = mailbox[0] if mailbox else None
            inputs.append(rows)
            estimates[arm] = decide(rows, arm)
        issued = now()-start
        read = now()-start
        x, = db.execute('select x from sample where k=?', (key,)).fetchone()
        if channel == 'late' and arm in RULES:
            mailbox.append(samples)
            require(len(mailbox)==1 and now()-start >= read)
        # A change of subscriber is applied only after the actual service read.
        consumer = b ^ swap
        db.execute('insert into ledger select id,?+units*? from orders where id=?',
                   (bias,x,consumer))
        db.commit()
        account, value = db.execute('select account,amount from ledger').fetchone()
        require(value == weight*x+bias and 0 <= issued <= read)
        receipts.append((account,value))
        db.execute('delete from ledger')
        db.commit()
        clocks[arm] = issued, read
    require(len(set(receipts)) == 1 and len(set(inputs)) == 1)
    return (order, inputs[0], estimates, receipts[0]), clocks


def execute(db, smoke):
    db.executescript('pragma temp_store=memory; create table sample(k integer primary key,x);'
                     'create table ledger(account,amount);'
                     'create table orders(id integer primary key,units);')
    records, pins, ticks = [], [], []
    for n in range(1 if smoke else BLOCKS):
        rng = Random(f'474b/{smoke}/{n}')
        k = rng.randrange(1, 1 << 20)
        weight, bias = rng.randrange(1, 8192), rng.randrange(1, 8192)
        db.execute('insert into sample values (?,?)', (k,rng.randrange(3,65536)))
        db.executemany('insert into orders values (?,?)', [(0,weight),(1,weight)])
        db.commit()
        data, times = [], []
        design = [(m,c,v,a,b) for m in MODES for c in CACHES for v in CHANNELS
                  for a in range(2) for b in range(2)]
        rng.shuffle(design)
        for mode, storage, view, a, b in design:
            cell = [k]
            cache = (cell,cell if storage == 'shared' else [k])
            require((cache[0] is cache[1]) == (storage == 'shared'))
            assignment = rng.randrange(2)
            pair, elapsed = [], []
            for q in rng.sample((0,1),2):
                # The trial assignment is outside the pure observer.
                cause, sink = q, q
                if mode == 'independent':
                    cause, sink = a, b
                elif mode == 'inventory':
                    cause = sink = 1
                order = rng.sample(BASE+RULES,len(BASE+RULES))
                row, clock = issue(db, order, cause, sink, view, cache, assignment ^ q,
                                   weight, bias, int(mode == 'swap'))
                pair.append((q,row))
                elapsed.append(clock)
            data.append((mode,storage,view,a,b,pair))
            times.append(elapsed)
        db.execute('delete from sample')
        db.execute('delete from orders')
        db.commit()
        logical = (k,weight,bias,data)
        records.append((logical,times))
        pins.append(seal_digest(logical))
        ticks.append(seal_digest(times))
    return records,pins,ticks


def score(records,pins,ticks):
    phase, credit, pairs = (defaultdict(Counter) for _ in range(3))
    for (logical,times),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(logical) == pin and seal_digest(times) == tick)
        for (m,c,v,a,b,pair),clocks in zip(logical[-1],times,strict=True):
            require(sorted(q for q,_ in pair) == [0,1])
            if m in ('independent','inventory'):
                require(pair[0][1][1:3] == pair[1][1][1:3])
            for rule in RULES:
                joined = []
                group = '/'.join((m,c,v,rule))
                for (q,(_,_,answers,(account,value))),clock in zip(pair,clocks,strict=True):
                    issued, read = clock[rule]
                    own = issued < read
                    early = issued < min(read, LIMIT, *(clock[x][1] for x in BASE))
                    for table,mask,truth in ((phase,answers[rule][1],q),(credit,answers[rule][0],account)):
                        h, e = mask == 1 << truth, not mask & (1 << truth)
                        table[group+'/'+str(truth)].update(n=1,h=int(h),e=int(e),
                            h250=int(h and issued<LIMIT),own=int(h and own),
                            strict=int(h and early),early=int(early),cost_ns=issued)
                        if table is phase:
                            joined.append((h,e,h and early))
                pairs[group].update(n=1,h=int(all(x[0] for x in joined)),
                                    e=int(any(x[1] for x in joined)),
                                    strict=int(all(x[2] for x in joined)))
    return dict(phase=phase,credit=credit,pairs=pairs)


def audit(doc,n):
    require(len(doc['pairs']) == len(MODES)*len(CACHES)*len(CHANNELS)*len(RULES))
    for group,r in doc['pairs'].items():
        m,c,v,rule = group.split('/')
        require(r['n'] == 4*n and 0 <= r['strict'] <= r['h'] <= r['n']-r['e'])
        if m in ('independent','inventory') or v == 'late':
            require(r['h'] == 0)
        for table in ('phase','credit'):
            parts = [doc[table].get(group+'/'+str(i),{}) for i in range(2)]
            require(sum(item.get('n',0) for item in parts) == 8*n)
            for item in filter(bool,parts):
                require(0 <= item['strict'] <= min(item['own'],item['h250'],item['early']))
                require(max(item['own'],item['h250']) <= item['h'] <= item['n']-item['e'])
                if v == 'late' or (v == 'missing' and rule != 'cause'):
                    require(item['h'] == item['e'] == 0)
                if m == 'swap' and table == 'credit' and v == 'full':
                    require(item['e'] == item['n'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    action = sys.argv[1]
    target = HERE/'results474b.json'
    name = 'seal474b.json'
    if action == '--audit':
        saved = load(target.name)
        require(saved['seal'] == load(name))
        audit(saved,BLOCKS)
        return
    create, smoke = action == '--collect', action == '--smoke'
    if create:
        require(not target.exists() and not (HERE/name).exists())
    with closing(sqlite3.connect(':memory:')) as db:
        records,pins,ticks = execute(db,smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),modes=list(MODES),channels=list(CHANNELS),
                    caches=list(CACHES),clock=seal_digest(ticks),
                    python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal = commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(records)==BLOCKS and seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','modes','channels','caches')))
    doc = dict(seal=seal,**score(records,pins,ticks))
    audit(doc,len(records))
    if smoke:
        print('Technical block passed',len(records))
        return
    if create:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(target.name)
    require(saved['seal'] == seal)
    audit(saved,BLOCKS)
    for group in ('phase','credit','pairs'):
        def logical(items):
            return {k:(r['n'],r['h'],r['e']) for k,r in items.items()}
        require(logical(saved[group]) == logical(doc[group]))
    print('Reproduced all logical counts. Timing is local to the original collection.')


if __name__ == '__main__':
    main()
