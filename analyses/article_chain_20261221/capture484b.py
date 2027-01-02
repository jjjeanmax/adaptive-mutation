"""Local first-read experiment, four numeric symbols only, no network."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture483 import commit, load, seal_digest, require
from phase_partition484b import estimate, RULES

ARMS = ('open', 'mirror', *RULES)
MODES = ('stable', 'before', 'after', 'hidden', 'lost')
STYLES = ('aligned', 'reverse', 'both', 'neither')
KINDS = ('shift', 'fixed', 'rotate')
DOMAIN = range(4)
LIMIT = 250_000_000
# The same SQL expression describes the registered and executing consumer.
EXPR = dict(equal='(x=r)', shift='(x=(r+1)%4)', fixed='(x=0)',
            rotate='((x+r)%4)', copy='x')
GRID = 'SELECT {} FROM symbols AS a CROSS JOIN operands AS b ORDER BY r,x'
READ = 'SELECT n FROM resource WHERE id=1'


def expression(kind, recode):
    # Four invertible output encodings, two of which depend on the sample.
    if kind == 'copy':
        return 'x'
    return f'(({EXPR[kind]}+{recode%2}+{recode//2}*r)%4)'


def witness(db, sql):
    cells = tuple(x for x, in db.execute(GRID.format(sql)))
    require(len(cells)==16)
    return tuple(cells[j:j+4] for j in range(0,16,4))


def setup(db):
    db.create_function('stamp',0,clock)
    db.executescript("""
      PRAGMA temp_store=MEMORY;
      CREATE TABLE symbols(r INTEGER PRIMARY KEY);
      INSERT INTO symbols VALUES(0),(1),(2),(3);
      CREATE TABLE operands(x INTEGER PRIMARY KEY);
      INSERT INTO operands SELECT r FROM symbols;
      CREATE TABLE resource(id INTEGER PRIMARY KEY,n INTEGER);
      CREATE TABLE sample(id INTEGER PRIMARY KEY,r INTEGER);
      CREATE TABLE start(slot INTEGER, epoch INTEGER, tick INTEGER);
      CREATE TABLE assigned(slot INTEGER,epoch INTEGER);
      CREATE TRIGGER on_start AFTER INSERT ON assigned BEGIN
        INSERT INTO start VALUES(NEW.slot,NEW.epoch,stamp());
      END;
      CREATE TABLE inventory(slot INTEGER,epoch INTEGER,v INTEGER);
      CREATE TABLE relations(slot INTEGER,epoch INTEGER,r INTEGER,v INTEGER);
      CREATE TABLE audit(slot INTEGER,epoch INTEGER,role INTEGER,v INTEGER);
      CREATE TRIGGER on_inventory AFTER INSERT ON inventory BEGIN
        INSERT INTO audit VALUES(NEW.slot,NEW.epoch,0,NEW.v);
      END;
      CREATE TRIGGER on_relations AFTER INSERT ON relations BEGIN
        INSERT INTO audit VALUES(NEW.slot,NEW.epoch,3,NEW.v);
      END;
    """)


def inventory(db, slot, epoch, r, value):
    db.execute('INSERT INTO inventory VALUES(?,?,?)',(slot,epoch,value))


def map_relation(db, slot, epoch, r, value):
    db.execute('INSERT INTO relations VALUES(?,?,?,?)',(slot,epoch,r,value))


def dispatch(db, epoch, slot, arm, mode, kind, alternate, encoding, consume):
    start = clock()
    db.execute('INSERT INTO assigned VALUES(?,?)',(slot,epoch))
    r, = db.execute('SELECT r FROM sample WHERE id=1').fetchone()
    actual = expression(kind,encoding)
    old = expression(alternate,encoding)
    first = old if mode in ('before','after') else actual
    if mode=='hidden':
        first = expression('copy',encoding)
    selected = actual if mode=='before' else first
    flag,mask,issued = None,63,None
    if arm!='open' and mode!='lost':
        initial = witness(db,first)
        current = initial if first==selected else witness(db,selected)
    else:
        initial = current = None
    if arm in RULES:
        flag,mask = estimate(arm,initial,current,r)
        issued = clock()
    if mode=='after':
        selected = actual
    edge = clock()
    x, = db.execute(READ).fetchone()
    value, = db.execute('WITH t(r,x) AS (VALUES(?,?)) SELECT '+selected+' FROM t',(r,x)).fetchone()
    if mode=='hidden':
        require(value==x)
        value, = db.execute('WITH t(r,x) AS (VALUES(?,?)) SELECT '+actual+' FROM t',(r,value)).fetchone()
    consume(db,slot,epoch,r,value)
    db.commit()
    observed = db.execute('SELECT s.slot,s.epoch,s.tick,a.role,a.v FROM start s '
                          'JOIN audit a USING(slot,epoch)').fetchall()
    require(len(observed)==1)
    u,k,t,role,z = observed[0]
    require((u,k,z)==(slot,epoch,value) and start<=t<=edge)
    require(issued is None or t<=issued<=edge)
    for table in ('start','assigned','audit','inventory','relations'):
        db.execute('DELETE FROM '+table)
    db.commit()
    return (flag,mask,r,x,role,z),(0 if issued is None else issued-start,edge-start,t-start)


def oracle(kind,r,x,e):
    raw = {'equal':r==x, 'shift':(x-r)%4==1, 'fixed':not x, 'rotate':x+r}[kind]
    return (raw+(e&1)+(r if e>=2 else 0))%4


def run(smoke):
    rng = Random(484027)
    agenda = list(product(KINDS,STYLES,MODES,DOMAIN,DOMAIN,DOMAIN))
    rng.shuffle(agenda)
    if smoke:
        agenda = [next(a for a in agenda if a[2]==m) for m in MODES]
    items,pins,ticks = [],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        for epoch,(alt,style,mode,r,x,e) in enumerate(agenda,1):
            db.execute('INSERT OR REPLACE INTO sample VALUES(1,?)',(r,))
            db.execute('INSERT OR REPLACE INTO resource VALUES(1,?)',(x,))
            db.commit()
            kinds = dict(aligned=(alt,'equal'),reverse=('equal',alt),
                         both=('equal','equal'),neither=(alt,alt))[style]
            work = list(product(range(2),ARMS))
            rng.shuffle(work)
            first = rng.randrange(2)
            records,timers = {},{}
            for side,arm in work:
                kind = kinds[side]
                other = 'equal' if kind!= 'equal' else alt
                packet,tm = dispatch(db,epoch,side^first,arm,mode,kind,other,e,
                                     (inventory,map_relation)[side])
                require(packet[2:]==(r,x,3*side,oracle(kind,r,x,e)))
                records[side,arm],timers[side,arm] = packet,tm
            data = (alt,style,mode,r,x,e,first,kinds,[records[key] for key in work],work)
            timing = [timers[key] for key in work]
            pins.append(seal_digest(data))
            ticks.append(seal_digest(timing))
            items.append((data,timing))
    return items,pins,ticks


def summarize(items,pins,ticks):
    by,features,paired = (defaultdict(Counter) for _ in range(3))
    times = defaultdict(list)
    for (data,timing),pin,tick in zip(items,pins,ticks,strict=True):
        require(seal_digest(data)==pin and seal_digest(timing)==tick)
        alt,style,mode,r,x,e,first,kinds,packets,work = data
        out = dict(zip(work,packets,strict=True))
        tm = dict(zip(work,timing,strict=True))
        for (_,arm),(issue,edge,t) in tm.items():
            times[arm].append(issue if arm in RULES else edge)
            times['start'].append(t)
        for arm in RULES:
            p = []
            for side in range(2):
                flag,mask,_,_,q,_ = out[side,arm]
                issue,edge,_ = tm[side,arm]
                own = issue<LIMIT and issue<edge
                strict = own and issue<min(tm[side,k][1] for k in ARMS[:2])
                right = flag==(kinds[side]=='equal')
                h,bad = mask==1<<q,not mask & (1<<q)
                by[f'{mode}/{style}/{arm}/q{q}'].update(n=1,h=int(h),e=int(bad),
                                    own=int(h and own),strict=int(h and strict))
                features[f'{mode}/{alt}/{arm}'].update(n=1,right=int(right),
                    wrong=int(flag is not None and not right),unknown=int(flag is None),
                    timed=int(right and strict))
                p.append((h,bad,strict))
            a,b = p
            paired[f'{mode}/{style}/{arm}'].update(n=1,h=int(a[0] and b[0]),
                 e=int(a[1] or b[1]),strict=int(a[0] and b[0] and a[2] and b[2]))
    def quant(values):
        v = sorted(values)
        return [len(v),v[0],v[(len(v)-1)//2],v[(len(v)*95-1)//100],v[-1]]
    return dict(by=by,features=features,paired=paired,
                timing={k:quant(v) for k,v in times.items()})


def audit(d):
    require(d['seal']['rules']==list(ARMS) and d['seal']['blocks']==3840)
    require(len(d['paired'])==120 and len(d['by'])==240 and len(d['features'])==90)
    for k,row in d['paired'].items():
        a,b = [d['by'][k+q] for q in ('/q0','/q3')]
        require(row['n']==a['n']==b['n']==192)
        require(row['strict']<=min(row['h'],a['strict'],b['strict']))
        require(row['h']<=min(a['h'],b['h']) and row['e']>=max(a['e'],b['e']))
        for g in (a,b):
            require(g['strict']<=g['own']<=g['h']<=192-g['e'])
    for row in d['features'].values():
        require(row['n']==512==row['right']+row['wrong']+row['unknown'])
        require(row['timed']<=row['right'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results484b.json'
    name = 'seal484b.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    items,pins,ticks = run(smoke)
    if smoke:
        summarize(items,pins,ticks)
        print('Technical check',len(pins))
        return
    meta = dict(rules=list(ARMS),clock=seal_digest(ticks),
                python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins))
    doc = dict(seal=seal,**summarize(items,pins,ticks))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    if create:
        require(saved==doc)
    for t in ('features','by','paired'):
        def logic(rows):
            return {k:{col:v for col,v in r.items() if col not in ('own','strict','timed')}
                    for k,r in rows.items()}
        require(logic(doc[t])==logic(saved[t]))
    print('484b predictions and observed effects confirmed. Time varies.')


if __name__=='__main__':
    main()
