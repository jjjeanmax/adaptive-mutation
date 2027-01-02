"""Passive prefix replay, serial channel, one SQLite numeric read per arm."""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture482a import sources, material, require, commit, seal_digest, load
from capture481a import join
from phase_notice484 import Compiled
from capture476c import passive,read_archive,reference,ARMS as TRUTH,LANES

BASE = ('phase','direct','force','event','simple')
DROPS = tuple('loss'+str(i) for i in range(5))
RULES = BASE + DROPS
REF = (0,1,0,0,1) + (0,)*5
ARMS = ('open','copy','null','feed')
LIMIT = 250_000_000


def train():
    rows = sources()
    model = Compiled([[l for (name,*_),l in rows if name==s] for s in ('r04','r05')])
    require(model.map=={(404,True):1,(404,False):1,(409,False):2})
    hist = [{f'{k}/{int(b)}':{str(q):v for q,v in sorted(c.items())} for (k,b),c in h.items()}
            for h in model.hist]
    return model, dict(phase=len(model.phase),direct=len(model.direct),folds=hist)


def setup(db):
    db.executescript("""
      PRAGMA temp_store=MEMORY;
      CREATE TABLE numbers(k TEXT PRIMARY KEY, n INT);
      CREATE TABLE arrivals(id INTEGER PRIMARY KEY, op TEXT);
      CREATE TABLE observed(id INTEGER PRIMARY KEY,n INT);
      CREATE TABLE result(id INTEGER PRIMARY KEY,n INT);
      CREATE TRIGGER delivered AFTER INSERT ON result BEGIN
        INSERT OR REPLACE INTO observed VALUES(NEW.id,NEW.n);
      END;
    """)
    db.executemany("INSERT INTO numbers VALUES(?,?)",[(c,10+ord(c)) for c in "CGDORXHJL"])
    db.commit()


def dispatch(db,model,line,rng):
    # Three identical uninstrumented arms. 'feed' computes every mask together,
    # including both baselines, so timing must not be used to rank methods.
    lane = None
    out,ticks = bytearray(),[]
    for i,(op,k) in enumerate(line):
        timings = {}
        order = rng.sample(ARMS,4)
        for arm in order:
            mask = None
            start = now()
            if arm=='feed':
                if lane is None:
                    lane = model.start()
                if i:
                    msg = lane.send(k)
                    if msg is not None:
                        require(lane.receive(msg))
                    else:
                        lane.receive(None)
                else:
                    msg = None
                mask = lane.take(op)
                issued = now()
            db.execute("INSERT OR REPLACE INTO arrivals VALUES(?,?)",(i,op))
            at = now()
            value, = db.execute("SELECT n FROM numbers JOIN arrivals ON k=op WHERE id=?",(i,)).fetchone()
            db.execute("INSERT OR REPLACE INTO result VALUES(?,?)",(i,value))
            db.commit()
            pair = db.execute("SELECT op,n FROM arrivals JOIN observed USING(id) "
                              "WHERE id=?",(i,)).fetchone()
            require(pair==(op,10+ord(op)))
            timings[arm] = at-start
            if mask:
                dt = issued-start
                require(0<=dt<=at-start)
                out.extend((*mask,0 if msg is None else msg[2] or 63))
        ticks.append([dt,*[timings[k] for k in ARMS]])
    return out.hex(),ticks


def capture(smoke):
    model,metadata = train()
    rng = Random(484013)
    pins,ticks,docs = [],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        for src,public,raw,stop in material(smoke):
            obs,clocks = zip(*(dispatch(db,model,line,rng) for line in public))
            pins.append(seal_digest((src,public,obs)))
            ticks.append(seal_digest(clocks))
            docs.append((src,public,raw,stop,obs,zlib.compress(json.dumps(clocks).encode(),1)))
    require(len(pins)==(3 if smoke else 324))
    # Other application schedule, previous responses available to the sender.
    other = []
    for row in ([] if smoke else read_archive()):
        cursors = {k:model.start() for k in LANES}
        codes = {}
        output = []
        for lane,op,k in passive(row):
            a = cursors[lane]
            if lane in codes:
                a.receive(a.send(codes[lane]))
            output.append(a.take(op))
            codes[lane] = k
        other.append((row,output))
        pins.append(seal_digest((passive(row),output)))
    # Stress from 443, one unique input, two translations of historical C.
    stress = {}
    for symbol in 'LC':
        a = model.start()
        for k in (200,200,409):
            a.take(symbol)
            a.receive(a.send(k))
        stress[symbol] = list(a.take('G'))
    metadata['stress'] = stress
    return docs,pins,ticks,metadata,other


def score(docs,pins,ticks,other):
    transfer = defaultdict(Counter)
    for (row,output),fp in zip(other,pins[len(docs):],strict=True):
        require(seal_digest((passive(row),output))==fp)
        require(len(list(reference(row)))==len(output))
        for item,values in zip(row["q"],output,strict=True):
            for kind,pos in TRUTH.items():
                for r,v in zip(BASE,values,strict=True):
                    q = item[pos]
                    transfer[f"{kind}/{r}/q{q}"].update(n=1,h=int(v==1<<q),e=int(not v&(1<<q)))
    by,entry,paired,clock,signals,origin,units = (defaultdict(Counter) for _ in range(7))
    times = defaultdict(list)
    for (src,public,raw,stop,obs,blob),pin,tick in zip(docs,pins[:len(docs)],ticks,strict=True):
        t = json.loads(zlib.decompress(blob))
        require(seal_digest((src,public,obs))==pin and seal_digest(t)==tick)
        packets = [bytes.fromhex(s) for s in obs]
        lines = [''.join(o for o,k in line) for line in public]
        stages,labels = raw
        sessions = {k:Counter() for k in RULES}

        def at(side,i):
            p,d,f,e,s,notice = packets[side][6*i:6*i+6]
            dt,a,b,c,x = t[side][i]
            own = dt<LIMIT and dt<x
            strict = own and dt<min(a,b)
            drop = tuple(p if (i-1)%5==z else e for z in range(5))
            return (p,d,f,e,s,*drop),notice,own,strict

        def record(table,phase,side,i,other=None,lag=0,limit=LIMIT):
            if i is None:
                for r in RULES:
                    table[f'{src}/{r}/q{phase}'].update(n=1,empty=1)
                return
            choices,notice,own,strict = at(side,i)
            timed = lag+t[side][i][0]<limit
            left = (1,)*len(RULES)
            if other is not None:
                left,_,other_own,other_strict = at(0,other)
                own = own and other_own
                strict = strict and other_strict
            outcomes = [(m==1<<phase and l==1,not (m&(1<<phase) and l&1))
                        for m,l in zip(choices,left,strict=True)]
            for r,(h,e),j in zip(RULES,outcomes,REF,strict=True):
                a,b = outcomes[j]
                row = dict(n=1,h=int(h),e=int(e),own=int(h and own and timed),
                           strict=int(h and strict and timed),gain=int(h and not a),
                           loss=int(a and not h),fixed=int(b and not e),harm=int(e and not b))
                table[f'{src}/{r}/q{phase}'].update(row)
                if table is by:
                    sessions[r].update(row)

        for side,seq in enumerate(public):
            require(len(packets[side])==6*len(seq)==6*len(t[side])==6*len(labels[side]))
            for i,((op,k),(stamp,q)) in enumerate(zip(seq,labels[side],strict=True)):
                dt,a,b,c,x = t[side][i]
                for r,v in zip(('issue',*ARMS),t[side][i],strict=True):
                    times[src+'/'+r].append(v)
                clock[src].update(n=1,open=int(dt<a),copy=int(dt<b),both=int(dt<min(a,b)),
                     null=int(c<min(a,b)),tie=int(dt==min(a,b)),own=int(dt<x),
                     nulltie=int(c==min(a,b)),ontime=int(dt<LIMIT))
                note = packets[side][6*i+5]
                signals[f'{src}/q{q}'].update(n=1,silent=int(not note),conflict=int(k==409),
                    routine=int(note==1),active=int(note==2),abstain=int(note==63))
                record(by,q,side,i)
        for r,z in sessions.items():
            units[f'{src}/{r}'].update(n=1,improved=int(z['fixed']>z['harm']),
                 worse=int(z['fixed']<z['harm']),new=int(z['harm']>0))
        for j,(q,i,kind,idx) in enumerate(join(lines,raw)[0],1):
            start,target = stages[j]
            require(q==target)
            if i is None:
                record(entry,q,1,None)
                continue
            lag = round((labels[1][i][0]-start)*1e9)
            end = stages[j+1][0] if j+1<len(stages) else stop
            limit = min(LIMIT,round((end-start)*1e9))
            require(0<=lag<limit and q and labels[1][i][1]==q)
            record(entry,q,1,i,lag=lag,limit=limit)
            k = public[1][i][1]
            v,note,_,_ = at(1,i)
            prior = stages[j-1][1]
            origin[f'{src}/q{prior}/q{q}'].update(n=1,conflict=int(k==409),
               active=int(note==2),routine=int(note==1),base=int(v[0]==1<<q),
               force=int(v[2]==1<<q),event=int(v[3]==1<<q))
            if kind=='prior':
                record(paired,q,1,i,idx,lag,limit)
    def quant(v):
        a = sorted(v)
        return [len(a),a[0],a[(len(a)-1)//2],a[(len(a)*95-1)//100],a[-1]]
    return dict(transfer=transfer,by=by,entry=entry,paired=paired,units=units,origin=origin,
                signals=signals,clock=clock,timing={k:quant(v) for k,v in times.items()})


def audit(doc):
    before = load('results482a.json')
    require(doc['seal']['rules']==list(RULES) and doc['seal']['blocks']==336)
    for name in ('by','entry','paired'):
        for k,t in doc[name].items():
            src,r,q = k.split('/')
            base = RULES[REF[RULES.index(r)]]
            b = doc[name][f'{src}/{base}/{q}']
            require(t['n']==b['n'] and t.get('strict',0)<=t.get('own',0)<=t.get('h',0))
            require(t.get('h',0)+t.get('e',0)+t.get('empty',0)<=t['n'])
            for col,up,dn in [('h','gain','loss'),('e','harm','fixed')]:
                require(b.get(col,0)+t.get(up,0)==t.get(col,0)+t.get(dn,0))
            if r==base and name!='paired':
                old = 'base' if base=='phase' else 'plain'
                p = before[name][f'{src}/{old}/{q}']
                require(all(t.get(c,0)==p.get(c,0) for c in ('n','h','e','empty')))
    for src,t in doc['clock'].items():
        require(t['both']<=min(t['open'],t['copy'])<=t['n'])
        require(t['n']==doc['timing'][src+'/issue'][0])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results484.json'
    name = 'seal484.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs,pins,ticks,metadata,other = capture(smoke)
    if smoke:
        score(docs,pins,ticks,other)
        print('Technical check',len(pins))
        return
    meta = dict(rules=list(RULES),clock=seal_digest(ticks),training=metadata,
                python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins) and seal['training']==metadata)
    doc = dict(seal=seal,**score(docs,pins,ticks,other))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    if create:
        require(saved==doc)
    for name in ('by','entry','paired','transfer','signals','units','origin'):
        def logic(rows):
            return {k:{col:v for col,v in r.items() if col not in ('own','strict')}
                    for k,r in rows.items()}
        require(logic(doc[name])==logic(saved[name]))
    print('484 inputs, learned notices, frozen predictions and logical results match. Time varies.')


if __name__=='__main__':
    main()
