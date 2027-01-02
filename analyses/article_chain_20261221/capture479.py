"""Two clients, SQL receiver, immutable numeric programs. No external actions."""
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
sys.path.insert(0,str(HERE))
from capture476 import commit, seal_digest, load, require
from phase_receiver479 import Request, decide, activate

RULES = ('open','copy','last','few','block','limit','phase','stale','cold')
VIEWS = ('distinct','same','needed','swap','lost','mixed','partial',
         'prior','other','reverse','bridge','contract')
N = 6
X = range(N)
LIMIT = 250_000_000


def setup(db):
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE accept(epoch INTEGER, item INTEGER, code INTEGER,
                        PRIMARY KEY(epoch,item,code));
    CREATE TABLE registry(epoch INTEGER);
    INSERT INTO registry VALUES(0);
    CREATE TABLE pending(epoch, item, code, collected);
    CREATE TABLE receipt(valid, collected);
    CREATE TRIGGER check_write AFTER INSERT ON pending BEGIN
        INSERT INTO receipt VALUES(
            EXISTS(SELECT 1 FROM accept WHERE epoch=NEW.epoch AND
                     item=NEW.item AND code=NEW.code), NEW.collected);
    END;
    """)


def work(db, v, seed, role):
    rng = Random(f'479/service/{seed}')
    values = rng.sample(range(100,999),N)
    names = rng.sample(range(10,99),5)
    row = tuple(i//3 for i in X)
    col = tuple(i%3 for i in X)
    status = tuple(int(i%3==0) for i in X)
    programs = {'coarse':col, 'all':tuple(X), 'row':row,
                'part':(0,1,2,0,1,3), 'constant':(0,)*6}
    z = status if v=='prior' else (0,)*N
    actual = status if v=='other' else row
    if v in ('same','needed','mixed','other','contract'):
        kind = 'all'
    elif v=='reverse':
        kind = ('all','coarse')[role]
    elif v=='partial':
        kind = ('coarse','part')[role]
    elif v=='bridge':
        kind = ('constant','all')[role]
    else:
        kind = ('coarse','all')[role]
    before = ('all','coarse')[role] if v=='swap' else kind
    db.execute('DELETE FROM accept')
    for t in (0,1):
        for i in X:
            choices = (row[i],2+col[i])
            if v=='needed' or (v=='contract' and t==1):
                choices = (row[i],)
            if v=='mixed' and i in (0,4):
                choices = (2+col[i],)
            if v=='bridge':
                choices = ((0,1),(1,2),(0,2))[col[i]]
            for j in choices:
                db.execute('INSERT INTO accept VALUES(?,?,?)',(t,i,names[j]))
    db.commit()

    def register(t,k):
        cases = tuple(frozenset(r[0] for r in db.execute(
            'SELECT code FROM accept WHERE epoch=? AND item=?',(t,i))) for i in X)
        return Request(tuple(values[j] for j in programs[k]),z,row,cases)
    live = register(1,kind)
    old = register(0,before)
    return (old if v in ('swap','contract') else live),live,actual


def snapshot(db,old,live,rule,seen):
    # The cache is compiled at registration, before dispatch. Include its cost
    # in the separate full-clock comparison even for a superseded request.
    db.execute('UPDATE registry SET epoch=0')
    db.commit()
    start = now()
    saved = None if rule=='cold' else decide(old,rule,seen)
    # A missing consumer registration is unavailable to both classifier and
    # selector. Controls keep the separate ability to execute the request.
    db.execute('UPDATE registry SET epoch=1')
    db.commit()
    transition = now()
    epoch, = db.execute('SELECT epoch FROM registry').fetchone()
    require(epoch==1)
    bound = (old,live)[epoch]
    gate = activate(bound,old,saved,rule,seen)
    installed = now()
    return gate,(start,transition,installed)


def execute(db, old, live, rule, seen, slot, target, role):
    # The scoring action and its target are deliberately absent from snapshot.
    gate,stamps = snapshot(db,old,live,rule,seen)
    edge = now()
    value = -1 if gate.stopped else gate.output[slot[0]]
    x = slot[0]  # scorer and independent service may see the item after the edge
    z = live.prior[x]
    # The recipient observes z and one value. A denial is an observable value.
    possible = {target[j] for j in X if live.prior[j]==z and gate.output[j]==value}
    learned = next(iter(possible)) if len(possible)==1 else None
    db.execute('INSERT INTO pending VALUES(1,?,?,?)',
               (x,gate.service[x] if role==0 else None,learned if role else None))
    db.commit()
    receipt_at = now()
    receipt, = db.execute('SELECT valid,collected FROM receipt').fetchall()
    db.execute('DELETE FROM pending')
    db.execute('DELETE FROM receipt')
    db.commit()
    return (gate.phase,value,gate.stopped,receipt),(*stamps,edge,receipt_at)


def capture(smoke,db):
    setup(db)
    rows,pins,ticks = [],[],[]
    rng = Random(f'479/order/{smoke}')
    cases = list(product(range(1 if smoke else 12),VIEWS))
    rng.shuffle(cases)
    for seed,v in cases:
        batch = {}
        for role in rng.sample([0,1],2):
            old,live,target = work(db,v,seed if not smoke else seed+200,role)
            for x in rng.sample(list(X),N):
                out,clock = {},{}
                for r in rng.sample(RULES,len(RULES)):
                    out[r],clock[r] = execute(db,old,live,r,v!='lost',(x,),target,role)
                row = seed,v,role,x,live.prior[x],target[x],out
                pins.append(seal_digest(row))
                ticks.append(seal_digest(clock))
                batch[role,x] = row,clock
        rows.append(batch)
    return rows,pins,ticks


def score(rows,pins,ticks):
    by,pairs,clock = (defaultdict(Counter) for _ in range(3))
    check = iter(zip(pins,ticks,strict=True))
    for batch in rows:
        for (role,x),(row,stamps) in batch.items():
            require(next(check)==(seal_digest(row),seal_digest(stamps)))
            require(row[-1]['open']==row[-1]['copy'])
            require(set(row[-1])==set(stamps)==set(RULES))
        for x,r in product(X,RULES):
            vector = []
            for role in (0,1):
                row,t = batch[role,x]
                seed,v,i,j,z,truth,output = row
                require((i,j)==(role,x))
                mask,value,stopped,(valid,learned) = output[r]
                for step in (r,'open','copy'):
                    require(tuple(sorted(t[step]))==t[step])
                base = output['open'][-1]
                if role:
                    # Reconstruction from delivered observations only.
                    labels = {item[5] for (k,_),(item,_) in batch.items()
                              if k==1 and item[4]==z and item[-1][r][1]==value}
                    require(learned==(truth if len(labels)==1 else None) and not valid)
                else:
                    require(learned is None)
                ok = bool(valid) if role==0 else learned is not None
                was = bool(base[0]) if role==0 else base[1] is not None
                label = (1,32)[role]
                h = mask==label
                e = mask is not None and not mask&label
                a = t[r]

                def ahead(s):
                    limits = [t[k][3]-t[k][s] for k in ('open','copy')]
                    return a[2]<a[3] and a[2]-a[s]<min(limits) and max(limits)<LIMIT

                fresh = a[2]<a[3] and a[2]-a[1]<LIMIT
                early = ahead(1)
                whole = early and ahead(0)
                final = a[4]-a[1]<LIMIT
                vals = dict(n=1,h=int(h),e=int(e),both=int(mask==33),
                            own=int(h and fresh),early=int(h and early),strict=int(h and whole),
                            ok=int(ok),base=int(was),removed=int(was and not ok),
                            added=int(ok and not was),stop=int(stopped),finish=int(final))
                by[f'{v}/{r}/q{5*role}'].update(vals)
                clock[r].update(n=1,prep=a[1]-a[0],apply=a[2]-a[1],receipt=a[4]-a[1],
                                equal=int(a[2]==a[3]),early=int(early),strict=int(whole),
                                own=int(fresh),finish=int(final))
                vector.append((h,e,ok,was,early,whole,final,mask))
            a,b = vector
            comparable = a[3] and b[3]
            saved = comparable and a[2] and not b[2]
            done = saved and a[6] and b[6]
            pairs[f'{v}/{r}'].update(n=1,h=int(a[0] and b[0]),same=int(a[7]==b[7]),
                e=int(a[1] or b[1]),early=int(a[0] and b[0] and a[4] and b[4]),
                strict=int(a[0] and b[0] and a[5] and b[5]),eligible=int(comparable),
                saved=int(saved),done=int(done),timely=int(done and a[4] and b[4]),
                full=int(done and a[5] and b[5]))
    require(next(check,None) is None)
    return dict(by=by,pairs=pairs,clock=clock)


def audit(doc,smoke=False):
    n = N*(1 if smoke else 12)
    require(len(doc['by'])==2*len(VIEWS)*len(RULES))
    for v,r in product(VIEWS,RULES):
        p = doc['pairs'][v+'/'+r]
        require(p['n']==n and p['strict']<=p['early']<=p['h']<=n-p['e'])
        require(p['full']<=p['timely']<=p['done']<=p['saved']<=p['eligible']<=n)
        for q in ('q0','q5'):
            row = doc['by'][v+'/'+r+'/'+q]
            require(row['n']==n and row['strict']<=row['early']<=row['own']<=row['h']<=n-row['e'])
            require(row['ok']==row['base']-row['removed']+row['added'])
            if r in ('phase','cold','block'):
                for f in ('h','e','both'):
                    require(row[f]==doc['by'][v+'/phase/'+q][f])
            if r in ('phase','cold'):
                require(row['ok']==doc['by'][v+'/limit/'+q]['ok'])
        if v in ('same','needed','mixed','other','lost','contract'):
            require(p['same']==n and p['h']==0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results479.json'
    mode = sys.argv[1]
    create, smoke = mode=='--collect', mode=='--smoke'
    name = 'seal479.json'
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
        meta = dict(rules=list(RULES),views=list(VIEWS),n=N,permutations=12,
                    clock=seal_digest(ticks),python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal = commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==len(rows)*2*N==1728)
        require(seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','views','n','permutations')))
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
    for table in ('by','pairs'):
        for k,r in doc[table].items():
            for field,value in r.items():
                if field not in ('strict','own','early','finish','timely','done','full'):
                    require(saved[table][k][field]==value)
    print('479 logical results reproduced. Clocks are run specific.')


if __name__=='__main__':
    main()
