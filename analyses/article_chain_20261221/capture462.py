"""First-request policy experiment. Two local SQLite handles. No network activity."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import json
import sqlite3
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture461c import archive,commit,load,seal_digest,require
from phase_retained462b import learn
from phase_projection462 import Prior, action, RULES, SIGNALS, RAW, COMPUTE, DENY

LIMIT = 250_000_000
MODES = ('stable','loss','delete','revision','copy')
TRAIN = ('GOCCCHJ','GOOCCCHJ','GCCOOCCCHJ')
GROUPS = ('regular','task','clean0','clean5','retry0','retry5','shared0','shared5')
SQL = ('select x,null,null from vault where id=?',
       'select null,x>=512,x%2 from vault where id=?',
       'select null,null,null from vault where id=?')
TRIGGERS = """
create table inbox(id integer primary key, raw integer, high integer, odd integer,
                   needs integer, cached integer, other integer);
create table results(id integer primary key, a integer, b integer, original integer, other integer);
create trigger consume after insert on inbox begin
    insert into results
    select new.id,
        case when new.needs & 1 then p else coalesce(p>=512,new.high) end,
        case when new.needs & 2 then p else coalesce(p%2,new.odd) end,
        p,new.other
    from (select coalesce(new.raw,new.cached) as p);
end;
create table receipt(id integer primary key, a integer, b integer, original integer, other integer);
create trigger independent_log after insert on results begin
    insert into receipt values(new.id,new.a,new.b,new.original,new.other);
end;
"""


def connect(source,sink):
    source.executescript("""
        create table vault(id integer primary key,x integer);
        create table queue(id integer primary key,kind text,needs integer);
        insert into vault values(0,0);
    """)
    sink.executescript(TRIGGERS)


def samples(smoke,truth):
    if not smoke:
        for key,line in archive(False,truth):
            prefix = []
            for op,code,q in line:
                if op=='R':
                    yield key,tuple(prefix),q if truth else None
                    break
                prefix.append((op,code))
            else:
                yield key,tuple(prefix),-1 if truth else None
    for i,word in enumerate(TRAIN):
        h = tuple((o,401 if o=='O' and j<word.rindex('O') or
                     o=='C' and j<word.rindex('O') else 200) for j,o in enumerate(word))
        for t in range(2 if smoke else 64):
            for q in (0,5):
                yield ('extra',i,t,q//5),h,q if truth else None


def compile_history(retained,h,mode):
    p = Prior(retained)
    for t,(op,code) in enumerate(h):
        lost = t%5==4
        if mode=='delete' and lost:
            continue
        p.begin(op)
        p.finish(None if mode=='loss' and lost else code)
    return p,p.prepare()


def attempt(source,sink,mode,needs,x,y,model,flags,rule):
    # All arms see, enqueue and dequeue the identical request.
    source.execute('delete from queue')
    source.execute('update vault set x=?',(x,))
    for table in ('receipt','results','inbox'):
        sink.execute('delete from '+table)
    command = (0,'R',needs)
    start = now()
    slot,op,needed = command
    source.execute('insert into queue values(?,?,?)',command)
    if rule=='open':
        phase = None
        move = RAW
    else:
        phase = model.estimate() if rule=='late' else None
        move = action(rule,needed,flags,phase)
    issued = now()
    actual,kind,required = source.execute('select id,kind,needs from queue').fetchone()
    require((actual,kind,required)==command)
    sql = SQL[move]
    before = now()
    wire = source.execute(sql,(actual,)).fetchone()
    sink.execute('insert into inbox values(1,?,?,?,?,?,?)',(*wire,required,None,y))
    accepted = now()
    revised = required|2 if mode=='revision' else required
    backup = x if mode=='copy' else None
    wire2 = source.execute(sql,(actual,)).fetchone()
    sink.execute('insert into inbox values(2,?,?,?,?,?,?)',(*wire2,revised,backup,y))
    rows = sink.execute('select * from receipt order by id').fetchall()
    require(len(rows)==2)
    require(rows==sink.execute('select * from results order by id').fetchall())
    require(wire==wire2 and wire==((x,None,None),(None,int(x>=512),x%2),(None,None,None))[move])
    require(start<=issued<=before<=accepted)
    return (move,phase,rows),(issued-start,before-start,accepted-start,None)


def judge(result,mode,needs,x,y):
    # Check values and availability independently of the SQL producer.
    move,_,rows = result
    readings = []
    got = False
    for j,(idx,a,b,v,w) in enumerate(rows):
        exact = move==RAW or (j==1 and mode=='copy')
        need = needs|2 if j==1 and mode=='revision' else needs
        av = x if need&1 else int(x>511)
        bv = x if need&2 else int(x&1)
        require(idx==j+1 and w==y and v==(x if exact else None))
        require(a==(av if exact or (move==COMPUTE and not need&1) else None))
        require(b==(bv if exact or (move==COMPUTE and not need&2) else None))
        got |= v==x and w==y
        readings.append((a==av,b==bv,got))
    return readings


def capture(smoke):
    train = [line for _,line in archive(True,True)]
    require(sum(map(len,train))==37936)
    retained = learn(train)[-1].__wrapped__  # no cache across repeated decisions
    inputs = []
    for key,h,_ in samples(smoke,False):
        inputs.append((key,h))
    # Eligibility (there is a first R) uses only the observed operation sequence.
    eligible = {key for key,line in archive(False,False) if any(o=='R' for o,_,_ in line)} if not smoke else set()
    rng = Random(462031)
    rng.shuffle(inputs)
    values = {}
    records,pins,clocks = [],[],[]
    with closing(sqlite3.connect(':memory:')) as source,closing(sqlite3.connect(':memory:')) as sink:
        connect(source,sink)
        for key,h in inputs:
            is_new = key[0]=='extra'
            with_request = is_new or key in eligible
            index = key[:3] if is_new else key
            if index not in values:
                values[index] = (rng.randrange(1024),rng.randrange(2048,3072))
            x,y = values[index]
            states = {m:compile_history(retained,h,m) for m in MODES[:3]}
            prepared = {m:v[1] for m,v in states.items()}
            grid = list(product(MODES,range(4))) if with_request else []
            rng.shuffle(grid)
            data,ns = [],[]
            for m,need in grid:
                model,flags = states.get(m,states['stable'])
                order = list(RULES)
                rng.shuffle(order)
                rows,timing,by_move = {},{},{}
                for name in order:
                    row,stamp = attempt(source,sink,m,need,x,y,model,flags,name)
                    require(row[2]==by_move.setdefault(row[0],row[2]))
                    judge(row,m,need,x,y)
                    rows[name],timing[name] = row,stamp
                require(set(by_move)=={RAW,COMPUTE,DENY})
                # A separate, immediate read only after the policy comparisons.
                command = (0,'R',need)
                start = now()
                slot,op,needed = command
                fast = now()
                direct, = source.execute('select x from vault where id=?',(slot,)).fetchone()
                require(direct==x)
                timing['open'] = timing['open'][:3]+(fast-start,)
                data.append((m,need,order,rows))
                ns.append(timing)
            content = (x,y,prepared,data)
            pins.append(seal_digest((key,h,content)))
            records.append((key,zlib.compress(json.dumps(content,separators=(',',':')).encode(),1)))
            clocks.append(ns)
    return records,pins,clocks

def score(records,pins,clocks,smoke):
    totals,signals,pairs = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    truth = {key:(h,q) for key,h,q in samples(smoke,True)}
    times = defaultdict(list)
    shared = {}
    counts = Counter()
    for (key,blob),pin,stamps in zip(records,pins,clocks,strict=True):
        h,q = truth.pop(key)
        content = json.loads(zlib.decompress(blob))
        require(seal_digest((key,h,content))==pin)
        x,y,prepared,data = content
        group = ('none' if q==-1 else 'regular' if q==0 else 'task')
        if key[0]=='extra':
            group = ('clean','retry','shared')[key[1]]+str(q)
            require((h,x,y,prepared)==shared.setdefault(key[:3],(h,x,y,prepared)))
        counts[group] += 1
        require(len(data)==(0 if q==-1 else 20))
        for mode,flags in prepared.items():
            s = signals[mode+'/'+group]
            s.update(n=1,**dict(zip(SIGNALS,map(int,flags),strict=True)))
        for (m,need,order,rows),tm in zip(data,stamps,strict=True):
            control = tm['open']
            require(set(order)==set(RULES)==set(rows)==set(tm))
            phase = rows['late'][1]
            flags = prepared.get(m,prepared['stable'])
            got = {}
            for rule in order:
                row = rows[rule]
                require(row[0]==action(rule,need,tuple(flags),phase))
                require(row[1]==(phase if rule=='late' else None))
                first,end = judge(row,m,need,x,y)
                if key[0]=='extra':
                    index = key[:3]+(m,need,rule)
                    require(row==shared.setdefault(index,row))
                a,b,raw = first
                c,d,ever = end
                issue,read,done,_ = tm[rule]
                early = issue<min(read,control[1],LIMIT) and max(done,control[2])<LIMIT
                immediate = early and issue<control[3]
                got[rule] = row[0],early and not raw,ever,a,b,c,d
                base = m+'/'+group+'/'
                t = totals[base+rule]
                t.update(n=1,project=int(row[0]==COMPUTE),miss1=int(not a),miss2=int(not b),
                         missed=int(not(a and b)),held=int(not raw),end_held=int(not ever),
                         end1=int(not c),end2=int(not d),end_missed=int(not(c and d)),
                         early=int(early),timely=int(early and not raw),
                         fast=int(immediate and not raw),late=int(done>=LIMIT))
                if rule=='late':
                    t.update(h=int(phase==1<<q),e=int(not phase & (1<<q)),
                             correct_in_time=int(phase==1<<q and early))
                if m=='stable' and group in ('regular','task'):
                    times[rule].append(issue)
                    if rule=='open':
                        times['read'].append(read)
                        times['fast'].append(control[3])
                if need==0 and rule in ('compatible',*SIGNALS,'late'):
                    require(a and b and not raw)
            for name in ('direct','single','compatible','late'):
                u,v = got['chain'],got[name]
                p = pairs[base+name]
                p.update(n=1,diff=int(u[0]!=v[0]),win=int(u[1] and not v[1]),
                         lose=int(v[1] and not u[1]),extra=int(v[2] and not u[2]),
                         leak=int(u[2] and not v[2]))
    require(not truth)
    def summary(v):
        v.sort()
        return [len(v),v[(len(v)-1)//2],v[(95*len(v)-1)//100],v[-1]]
    return dict(counts=counts,signals=signals,totals=totals,pairs=pairs,
                ns={k:summary(v) for k,v in times.items()})


def audit(doc,smoke):
    groups = {g:(2 if smoke else 64) for g in GROUPS[2:]}
    if not smoke:
        groups.update(regular=324,task=54,none=270)
    require(doc['counts']==groups)
    for k,s in doc['signals'].items():
        m,g = k.split('/')
        require(s['n']==groups[g] and all(0<=s[f]<=s['n'] for f in SIGNALS))
    n = 0
    for k,t in doc['totals'].items():
        mode,g,name = k.split('/')
        a = groups[g]*4
        require(a==t['n'] and t['fast']<=t['timely']<=t['early']<=a-t['late'])
        require(t['timely']<=t['held']<=a and t['end_held']==(0 if mode=='copy' else t['held']))
        require(t['missed']==max(t['miss1'],t['miss2']) or
                max(t['miss1'],t['miss2'])<t['missed']<=t['miss1']+t['miss2'])
        require(max(t['end1'],t['end2'])<=t['end_missed']<=t['end1']+t['end2'])
        if name=='open':
            require(t['held']==t['missed']==t['end_missed']==0)
        if name=='compatible':
            require(t['held']==groups[g] and t['missed']==0)
        if name=='late':
            require(t['correct_in_time']<=t['h']<=a-t['e'])
        if k in doc['pairs']:
            p = doc['pairs'][k]
            ref = doc['totals'][mode+'/'+g+'/chain']
            require(p['n']==a and p['win']-p['lose']==ref['timely']-t['timely'])
            require(p['extra']-p['leak']==ref['end_held']-t['end_held'])
            require(p['extra']+p['leak']<=p['diff']<=a)
        n += a
    require(n==(12 if smoke else 762)*20*len(RULES))


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--audit'],['--verify']))
    mode = sys.argv[1]
    result = HERE/'results462.json'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal462.json'))
        audit(saved,False)
        return
    create,smoke = mode=='--collect',mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal462.json').exists())
    records,pins,clocks = capture(smoke)
    if smoke:
        audit(score(records,pins,clocks,True),True)
        print('checked synthetic inputs only')
        return
    meta = dict(clock=seal_digest(clocks),modes=list(MODES),rules=list(RULES))
    seal = commit(pins,meta,'seal462.json') if create else load('seal462.json')
    require(seal['observations']==seal_digest(pins) and seal['blocks']==len(records)==1032)
    require(not create or seal['clock']==meta['clock'])
    doc = dict(seal=seal,**score(records,pins,clocks,False))
    audit(doc,False)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(result.name)
    audit(old,False)
    for k in ('seal','counts','signals'):
        require(doc[k]==old[k])
    for key,excluded in [('totals',('early','timely','late','correct_in_time','fast')),
                         ('pairs',('win','lose'))]:
        for tag,v in doc[key].items():
            require(all(old[key][tag][k]==n for k,n in v.items() if k not in excluded))
    print(old['signals']['stable/task'],old['totals']['stable/task/chain'])


if __name__=='__main__':
    main()
