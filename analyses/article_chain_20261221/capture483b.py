"""Paired numeric transactions. Local memory only. No endpoint or raw export."""
from collections import Counter,defaultdict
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
from capture483 import fit,commit,load,seal_digest,require
from phase_coherent483b import precompute,retrieve,score

STYLES = ('aligned','reverse','both','neither')
CHANNELS = ('intact','missing','partial','stale')
HIST = ('GO','OG','OO','GG')
RULES = ('prefix','copy','single','joint','guard')
ARMS = ('open','mirror',*RULES)
LIMIT = 250000000
SELECT = 'SELECT n FROM numbers WHERE k=?'
# Independent truth oracle on saved instructions. NOT uses the complement
# of each conjunction. No calls to the estimator or its look-up table.
ORACLE = """
WITH args(a,b,c,d) AS (SELECT
  CASE WHEN ? THEN :value ELSE ? END,
  CASE WHEN ? THEN :value ELSE ? END,
  CASE WHEN ? THEN :value ELSE ? END,
  CASE WHEN ? THEN :value ELSE ? END)
SELECT 1-(1-a*b)*(1-c*d) FROM args
"""


def targets(db,row,marks):
    # For unambiguous positional parameters, expand the shared SQLite
    # value to four bound occurrences.
    return tuple(db.execute(ORACLE.replace(':value','?'),
            tuple(z for m,v in zip(marks,row) for z in (m,x,v))).fetchone()[0]
            for x in (0,1))


def cases(db):
    bits = tuple(product((0,1),repeat=4))
    items = []
    for row,x in product(bits,(0,1)):
        banks = [[],[]]
        for m in bits[1:]:
            if not all(not flag or x==v for flag,v in zip(m,row)):
                continue
            k0,k1 = targets(db,row,m)
            banks[k0!=k1].append(m)
        for stable,dynamic in product(*banks):
            items.append((row,x,stable,dynamic))
    require(len(items)==174)
    return items


def setup(db):
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE numbers(k INTEGER PRIMARY KEY,n INTEGER NOT NULL);
        INSERT INTO numbers VALUES(0,127),(1,391);
        CREATE TABLE receipt(k INTEGER PRIMARY KEY,epoch INTEGER,x INTEGER);
        CREATE TABLE reconciliation(epoch INTEGER,slot INTEGER,amount INTEGER);
        CREATE TABLE relations(epoch INTEGER,slot INTEGER,item INTEGER,related INTEGER);
        CREATE TABLE final(slot INTEGER PRIMARY KEY,epoch INTEGER,k INTEGER,n INTEGER);
        CREATE TABLE observed(slot INTEGER PRIMARY KEY,epoch INTEGER,k INTEGER,n INTEGER);
        CREATE TRIGGER observed_delivery AFTER INSERT ON final BEGIN
          INSERT OR REPLACE INTO observed VALUES(NEW.slot,NEW.epoch,NEW.k,NEW.n);
        END;
    """)


def dispatch(db,table,model,method,slot,epoch,row,marks,x,prior,channel,lost,consume):
    # The worker must execute the continuation. Only the delivered prefix
    # or field provenance goes into the estimator, never the callback.
    start = clock()
    address = slot,epoch,1
    db.execute('INSERT OR REPLACE INTO receipt VALUES(?,?,?)',(slot,epoch,x))
    prev = db.execute('SELECT x FROM receipt WHERE k=? AND epoch=?',(slot,epoch)).fetchone()[0]
    # Each selected source is a tagged value, not a phase or a success flag.
    old = tuple((v,None) for v in row)
    received = (prev,address)
    chosen = tuple(received if flag else cell for flag,cell in zip(marks,old))
    fields = tuple(cell[0] for cell in chosen)
    packets = []
    if method!='open':
        trace = tuple(int(cell[1]==address) for cell in chosen)
    if method!='open' and channel=='stale':
        wrong = tuple(1-v for v in trace)
        packets.extend([((slot,epoch-1,1),wrong),((1-slot,epoch,1),wrong),
                        ((slot,epoch,0),wrong)])
    if method!='open' and not lost:
        packets.append((address,trace))
    # Fallible side channel. The estimator gets only the delivered packets.
    issue = ignored = 0
    f = (None,)*3
    decision = 63
    if method not in ('open','mirror'):
        if method!='prefix':
            obs,ignored = retrieve(packets,address)
            if obs is not None:
                f = table[fields,obs]
        mask = None
        if method in ('prefix','guard'):
            bit = model.send(prior,'O',200)
            mask = model.receive('O','C',bit)
        decision = score(f,method,mask)
        issue = clock()
    if method=='mirror':
        fields = tuple(list(fields))
    a,b,c,d = fields
    key = int((a and b) or (c and d))
    params = (key,)
    edge = clock()
    n = db.execute(SELECT,params).fetchone()[0]
    db.execute('INSERT OR REPLACE INTO final VALUES(?,?,?,?)',(slot,epoch,key,n))
    consume(db,epoch,slot,key,n)
    db.commit()
    observed = db.execute('SELECT epoch,k,n FROM observed WHERE slot=?',(slot,)).fetchone()
    require(observed==(epoch,key,n) and prev==x and fields==row)
    require(start<=edge and (not issue or start<=issue<=edge))
    return (decision,f,ignored,key,n),(issue-start if issue else 0,edge-start)


def reconcile(db,epoch,slot,key,n):
    db.execute('INSERT INTO reconciliation VALUES(?,?,?)',(epoch,slot,n-(127,391)[key]))


def map_item(db,epoch,slot,key,n):
    db.execute('INSERT INTO relations VALUES(?,?,?,?)',(epoch,slot,key,n))


def run(smoke):
    rng = Random(483027)
    table,model = precompute(),fit()
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        blocks = cases(db)
        agenda = list(product(range(len(blocks)),STYLES,HIST,CHANNELS))
        rng.shuffle(agenda)
        if smoke:
            agenda = agenda[:7]
        pins,ticks,items = [],[],[]
        for epoch,(i,style,hist,channel) in enumerate(agenda,1):
            row,x,s,d = blocks[i]
            choices = dict(aligned=(s,d),reverse=(d,s),both=(d,d),neither=(s,s))[style]
            # Slots and role order are independent of recipient, history and loss.
            first = rng.randrange(2)
            batch = list(product(range(2),ARMS))
            rng.shuffle(batch)
            record,tm = {},{}
            for side,arm in batch:
                slot = side^first
                lost = channel=='missing' or channel=='partial' and i%4==0
                packet,clocks = dispatch(db,table,model,arm,slot,epoch,row,choices[side],
                                         x,hist[side],channel,lost,(reconcile,map_item)[side])
                record[side,arm],tm[side,arm] = packet,clocks
            output,when = [],[]
            for side,m in enumerate(choices):
                origin = targets(db,row,m)
                dest = record[side,'open'][3:]
                require(dest==(origin[x],(127,391)[origin[x]]))
                require(all(record[side,a][3:]==dest for a in ARMS))
                output.append((origin,[record[side,a] for a in ARMS]))
                when.append([tm[side,a] for a in ARMS])
            require(output[0][1][0][3:]==output[1][1][0][3:])
            usage = db.execute("""SELECT slot,count(*) FROM reconciliation
                WHERE epoch=? AND amount=0 GROUP BY slot
                UNION ALL SELECT slot,count(*) FROM relations
                WHERE epoch=? AND related=(SELECT n FROM numbers WHERE k=item)
                GROUP BY slot""",(epoch,epoch)).fetchall()
            require(usage==[(first,len(ARMS)),(1-first,len(ARMS))])
            db.execute('DELETE FROM reconciliation')
            db.execute('DELETE FROM relations')
            db.commit()
            data = (i,row,x,style,hist,channel,choices,output,usage)
            pins.append(seal_digest(data))
            ticks.append(seal_digest(when))
            items.append((data,when))
    return items,pins,ticks


def summarize(items,pins,ticks):
    by,paired,features,events,matched = (defaultdict(Counter) for _ in range(5))
    times = defaultdict(list)
    for (data,when),pin,tick in zip(items,pins,ticks,strict=True):
        require(seal_digest(data)==pin and seal_digest(when)==tick)
        i,row,x,style,hist,ch,marks,out,usage = data
        for side in range(2):
            events[ch].update(jobs=1,dynamic=int(out[side][0][0]!=out[side][0][1]),
                              uses=usage[side][1])
            for j,arm in enumerate(ARMS):
                issue,edge = when[side][j]
                times[arm+'/issue' if issue else arm+'/edge'].append(issue or edge)
        for j,r in enumerate(ARMS[2:],2):
            success = []
            for side,(origin,packets) in enumerate(out):
                q = (0,3)[side]
                t,edge = when[side][j]
                decision,observed,ignored,_,_ = packets[j]
                truth = 1<<q
                h = decision==truth
                e = not decision & truth
                own = t<LIMIT and t<edge
                strict = own and t<min(when[side][0][1],when[side][1][1])
                success.append((h,e,h and strict))
                by[f'{ch}/{style}/{r}/q{q}'].update(n=1,h=int(h),e=int(e),
                           own=int(h and own),strict=int(h and strict),ignored=ignored)
                if r in ('copy','single','joint'):
                    guess = observed[('copy','single','joint').index(r)]
                    active = origin[0]!=origin[1]
                    features[f'{ch}/{r}'].update(n=1,right=int(guess==active),
                             wrong=int(guess is not None and guess!=active),
                             unknown=int(guess is None),timed=int(guess==active and strict))
            a,b = success
            result = dict(n=1,h=int(a[0] and b[0]),e=int(a[1] or b[1]),
                          strict=int(a[2] and b[2]))
            paired[f'{ch}/{style}/{r}'].update(result)
            if ch=='intact':
                matched[f'{hist}/{style}/{r}'].update(result)
    def quant(a):
        s = sorted(a)
        return [len(a),s[0],s[(len(a)-1)//2],s[(len(a)*95-1)//100],s[-1]]
    return dict(by=by,paired=paired,features=features,events=events,
                matched=matched,timing={k:quant(v) for k,v in times.items()})


def audit(d):
    require(d['seal']['rules']==list(ARMS) and d['seal']['blocks']==11136)
    for ch in CHANNELS:
        require(d['events'][ch]==dict(jobs=5568,dynamic=2784,uses=38976))
        for r in ('copy','single','joint'):
            x = d['features'][f'{ch}/{r}']
            require(x['n']==5568==x['right']+x['wrong']+x['unknown'])
    for k,row in d['paired'].items():
        ch,style,r = k.split('/')
        a,b = [d['by'][k+q] for q in ('/q0','/q3')]
        require(row['n']==a['n']==b['n']==696)
        require(row['strict']<=min(a['strict'],b['strict'],row['h']))
        require(row['h']<=min(a['h'],b['h']) and row['e']>=max(a['e'],b['e']))
        for x in (a,b):
            require(x['strict']<=x['own']<=x['h']<=x['n']-x['e'])
    for row in d['matched'].values():
        require(row['n']==174 and row['strict']<=row['h']<=174-row['e'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results483b.json'
    name = 'seal483b.json'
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
    for t in ('features','by','paired','matched','events'):
        def logic(rows):
            return {k:{col:v for col,v in r.items() if col not in ('own','strict','timed')}
                    for k,r in rows.items()}
        require(logic(doc[t])==logic(saved[t]))
    print('483b assignments, predictions and observed effects confirmed. Time varies.')


if __name__=='__main__':
    main()
