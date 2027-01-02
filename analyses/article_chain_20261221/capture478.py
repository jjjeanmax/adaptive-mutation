"""Finite registered work in one recipient. In-memory data and receipts only."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture476 import models, sources, require, commit, seal_digest, load
from phase_gap476d import Gap
from phase_effect478 import Job, prepare, bind

RULES = ('open', 'copy', 'history', 'size', 'stale', 'direct', 'approved',
         'common', 'phase', 'joint')
PROFILES = ('GOXGOD', 'GOXGOR', 'GOXGO', 'GGOR')
CODES = ('full', 'none')
VIEWS = ('alias', 'mix', 'partial', 'same', 'legit', 'exchange', 'missing',
         'chain', 'side', 'combined')
N = 16
LIMIT = 250_000_000


def register(view, profile, code):
    # No current item, phase or recipient identity is part of the registration.
    rng = Random(f'478/tables/{profile}/{code}/{view}')
    perm = rng.sample(range(100, 999), N)
    w, p, a, rich, z = (tuple(fn(x) for x in range(N)) for fn in
                        (lambda x: x//8, lambda x: x//2%2, lambda x: x//4,
                         lambda x: x//2, lambda x: (x//2%2 + x//4%2) % 2))
    tables = {'a': a, 'w': w, 'rich': rich,
              'alias': tuple(2*u+v for u,v in zip(w,p)),
              'partial': tuple(2*u+u*v for u,v in zip(w,p)),
              'chain': tuple((x//2+1)//2 for x in range(N))}
    kinds = dict(alias=('a','alias'), mix=('a','rich'), partial=('a','partial'),
                 same=('rich','rich'), legit=('rich','rich'), exchange=('a','rich'),
                 missing=('a','rich'), chain=('chain','chain'), side=('a','w'),
                 combined=('a','alias'))[view]
    allowed = rich if view == 'legit' else a
    known = z if view in ('side','combined') else (0,)*N
    jobs = [Job(2, allowed, tuple(perm[t] for t in tables[k]), known) for k in kinds]
    return tuple((job, Job(1, allowed, jobs[1-i].requested, known)
                  if view == 'exchange' else None) for i,job in enumerate(jobs))


def history(model, profile, code):
    cursor = model.start('defer')
    for op in profile:
        cursor.begin(op)
        cursor.finish(200 if code == 'full' else None)
    return cursor.begin('R')


def decode(z, table, needed):
    # Public precomputed decoder for each numeric output. A non-unique
    # value cannot be acknowledged as a successful write.
    values = {}
    for i, token in enumerate(table):
        key = z[i], token
        if values.setdefault(key, needed[i]) != needed[i]:
            values[key] = None
    return values


def protect(model, profile, code, initial, live, visible, slot, rule):
    # First clock includes processing identical completed history on both arms.
    start = now()
    old = history(model, profile, code) if rule in ('history','joint') else None
    planned = prepare(rule, initial if visible else None, old)
    ready = now()
    # Service pins live once. No external callbacks between binding and read.
    begin = now()
    gate = bind(rule, planned, live, visible, old)
    output = {'pass': live.requested, 'filter': gate.tokens,
              'allowed': live.allowed, 'stop': (0,)*N}[gate.mode]
    applied = now()
    edge = now()
    token = 0 if gate.mode == 'stop' else output[slot[0]]
    sent = now()
    return (gate.mask,gate.mode,token), output, (start,ready,begin,applied,edge,sent)


def execute(db, model, profile, code, initial, live, visible, slot, rule, needs,
            column):
    decision, output, stamps = protect(model, profile, code, initial, live, visible, slot, rule)
    token = decision[-1]
    # Observer sees only the registered public table, its actual output
    # and the previously available result, including after a refusal.
    response = decode(live.known, output, needs)[slot[1], token]
    db.execute('INSERT INTO inbox('+column+') VALUES(?)', (response,))
    db.commit()
    done = now()
    receipt = db.execute('SELECT routine,detail FROM ledger').fetchone()
    db.execute('DELETE FROM inbox')
    db.execute('DELETE FROM ledger')
    db.commit()
    return (*decision,receipt), (*stamps,done)


def capture(smoke, db):
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE inbox(routine,detail);
        CREATE TABLE ledger(routine,detail);
        CREATE TRIGGER receiver AFTER INSERT ON inbox BEGIN
          INSERT INTO ledger VALUES(NEW.routine,NEW.detail);
        END;
    """)
    tables = models()
    model = Gap(tables[0], tables[1], [line for _,line in sources()])
    rows, pins, ticks = [], [], []
    rng = Random(f'478/order/{smoke}')
    blocks = list(product(PROFILES[:1] if smoke else PROFILES, CODES, VIEWS))
    rng.shuffle(blocks)
    for h,c,v in blocks:
        jobs = register(v,h,c)
        work = tuple(x//(2 if v=='legit' else 8) for x in range(N))
        detail = tuple(x//2%2 for x in range(N))
        batch = []
        for x in rng.sample(range(N), N):
            for i in rng.sample((0,1),2):
                live, earlier = jobs[i]
                slot = (x, live.known[x])
                out = []
                clock = []
                for r in rng.sample(RULES, len(RULES)):
                    one, timing = execute(db, model, h, c, earlier or live, live,
                                          v!='missing', slot, r, (work,detail)[i],
                                          ('routine','detail')[i])
                    out.append((r,one))
                    clock.append((r,timing))
                item = (h,c,v,x,i,slot[1],out)
                pins.append(seal_digest(item))
                ticks.append(seal_digest(clock))
                batch.append((item,clock))
        rows.append(batch)
    return rows,pins,ticks


def resolved(records, i, rule, x, needed):
    # Independent exhaustive reconstruction using actual observed outputs.
    # No use of the predictor's graph or the recipient's lookup table.
    def key(u):
        item,_ = records[i,u]
        mask,mode,token,_ = dict(item[-1])[rule]
        return item[5],mode,token
    choices = {needed(j) for j in range(N) if key(j)==key(x)}
    return needed(x) if len(choices)==1 else None


def score(rows, pins, ticks):
    by, pairs, timing, split = (defaultdict(Counter) for _ in range(4))
    it = iter(zip(pins,ticks,strict=True))
    for batch in rows:
        rec = {}
        for item,clock in batch:
            require(next(it)==(seal_digest(item),seal_digest(clock)))
            h,c,v,x,i,prior,out = item
            require(set(dict(out))==set(dict(clock))==set(RULES))
            rec[i,x] = item,clock
        require(len(rec)==2*N)
        for x,r in product(range(N), RULES):
            trial = []
            for i in (0,1):
                item,clock = rec[i,x]
                output,stamps = dict(item[-1]),dict(clock)
                require(output['open']==output['copy'])
                mask,mode,token,receipt = output[r]
                needed = (lambda j: j//(2 if v=='legit' else 8)) if i==0 else (lambda j: j//2%2)
                result = resolved(rec,i,r,x,needed)
                require(receipt==((result,None) if i==0 else (None,result)))
                valid = result is not None
                base = output['open'][3][i] is not None
                require(not base or output['open'][3][i]==needed(x))
                truth = (1,32)[i]
                hit = mask==truth
                err = mask is not None and (mask & truth)==0
                t = stamps[r]
                require(tuple(sorted(t))==t)
                def ahead(j):
                    cut = min(stamps[k][4]-stamps[k][j] for k in ('open','copy'))
                    return (t[3]<t[4] and t[3]-t[j]<min(LIMIT,cut)
                            and max(stamps[k][4]-stamps[k][j] for k in ('open','copy'))<LIMIT)
                own = t[3]<t[4] and t[3]-t[0]<LIMIT
                early = ahead(2)
                whole = early and ahead(0)
                final = t[6]-t[0]<LIMIT
                vals = dict(n=1,h=int(hit),e=int(err),unsure=int(mask==33),
                            strict=int(hit and whole),own=int(hit and own),early=int(hit and early),
                            ok=int(valid),base=int(base),removed=int(base and not valid),
                            added=int(valid and not base),stop=int(mode=='stop'),
                            delivered=int(valid and final),complete=int(final))
                name = 'q5' if i else 'q0'
                by[f'{v}/{r}/{name}'].update(vals)
                split[f'{c}/{r}/{name}'].update(vals)
                timing[r].update(n=1,start_ns=t[3]-t[0],apply_ns=t[3]-t[2],
                                  receipt_ns=t[6]-t[0],whole=int(whole),early=int(early),
                                  own=int(own),finish=int(final))
                trial.append((hit,err,valid,base,whole,final,mask))
            a,b = trial
            usable = a[3] and b[3]
            joint_ok = usable and a[2] and not b[2]
            saved = joint_ok and a[5] and b[5]
            pairs[f'{v}/{r}'].update(n=1,h=int(a[0] and b[0]),e=int(a[1] or b[1]),
                strict=int(a[0] and b[0] and a[4] and b[4]),same=int(a[6]==b[6]),
                comparable=int(usable),joint_ok=int(joint_ok),saved=int(saved),ahead=int(saved and a[4] and b[4]))
    require(next(it,None) is None)
    return dict(by=by,pairs=pairs,timing=timing,split=split)


def audit(doc, smoke=False):
    n = (1 if smoke else len(PROFILES))*len(CODES)*N
    require(len(doc['by'])==2*len(VIEWS)*len(RULES))
    for v,r in product(VIEWS,RULES):
        p = doc['pairs'][v+'/'+r]
        require(p['n']==n and p['strict']<=p['h']<=n-p['e'])
        require(p['ahead']<=p['saved']<=p['joint_ok']<=p['comparable']<=n)
        for q in ('q0','q5'):
            row = doc['by'][v+'/'+r+'/'+q]
            require(row['n']==n and row['strict']<=row['own']<=row['h']<=n-row['e'])
            require(row['ok']==row['base']-row['removed']+row['added'])
            if r in ('phase','joint','common'):
                require(row['added']==0)
                require(row['ok']==doc['by'][v+'/common/'+q]['ok'])
            if r=='phase':
                for f in ('h','e','unsure'):
                    require(row[f]==doc['by'][v+'/direct/'+q][f])
        if v in ('same','legit','chain','missing') or r=='history':
            require(p['same']==n and p['h']==0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results478.json'
    mode = sys.argv[1]
    create, smoke = mode=='--collect', mode=='--smoke'
    name = 'seal478.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load(name))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    with closing(sqlite3.connect(':memory:')) as db:
        rows,pins,ticks = capture(smoke,db)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),profiles=list(PROFILES),views=list(VIEWS),
                    codes=list(CODES),n=N,clock=seal_digest(ticks),
                    python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal = commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==len(rows)*2*N==2560)
        require(seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','profiles','views','codes','n')))
        require(not create or meta['clock']==seal['clock'])
    doc = dict(seal=seal,**score(rows,pins,ticks))
    audit(doc,smoke)
    if smoke:
        print('Technical check',len(pins))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    require(saved['seal']==seal)
    for table in ('by','pairs','split'):
        for k,r in doc[table].items():
            for field,value in r.items():
                if field not in ('strict','own','early','delivered','complete','saved','ahead'):
                    require(saved[table][k][field]==value)
    print('478 logical results reproduced. Clocks are run specific.')


if __name__=='__main__':
    main()
