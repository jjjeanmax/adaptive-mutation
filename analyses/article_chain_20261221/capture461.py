"""Two local SQLite databases, first decision before any release, synthetic values."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture458c import items, LocalTable, fit, NAMES, examples, require, commit, load, seal_digest
from phase_release461 import A, B, AB, Gate, RULES

CASES = ('stable','before','after','missing','revised','backup','loss')
LIMIT = 250_000_000
# Each non-null field is an integer; NULL means that it was withheld.
SCHEMA = """
create table pending(primary_field integer, wants integer, old_a integer, old_b integer);
create table reserve(second_a integer, second_b integer);
create table inbox(a integer, b integer);
create table outputs(id integer primary key, first_value integer, second_a integer, second_b integer);
create trigger consume after insert on inbox begin
    insert into outputs(first_value,second_a,second_b)
    select case primary_field when 1 then new.a else new.b end,
           case when wants in (1,3) then coalesce(old_a,new.a) end,
           case when wants in (2,3) then coalesce(old_b,new.b) end
    from pending;
end;
create table observations(id integer, f integer, a integer, b integer);
create trigger log after insert on outputs begin
    insert into observations values (new.id,new.first_value,new.second_a,new.second_b);
end;
"""
SQL = ('select x,y from source where slot=?',
       'select null,y from source where slot=?',
       'select x,null from source where slot=?')


def fixture(source,sink):
    source.execute('create table source(slot integer primary key, x integer, y integer)')
    source.execute('insert into source values(0,0,0)')
    sink.executescript(SCHEMA)


def one(source,sink,model,h,rule,scene,first,old,want,values):
    a,b = values
    source.execute('update source set x=?, y=?',(a,b))
    for table in ('observations','outputs','inbox','pending','reserve'):
        sink.execute('delete from '+table)
    sink.execute('insert into pending values(?,?,?,?)',
                 (first,want,a if old==A else None,b if old==B else None))
    # A separate, pre-existing backup stores just the complementary field.
    sink.execute('insert into reserve values(?,?)',(a if old==B else None,b if old==A else None))
    def swap():
        sink.execute("""update pending set old_a=case when old_a is null then ? end,
                         old_b=case when old_b is null then ? end""",(a,b))
    if scene=='before':
        swap()
    # Service-owned queue registration and resolution are common to all arms.
    snapshot = sink.execute('select wants, case when old_a is null then 2 else 1 end from pending').fetchone()
    if scene=='missing':
        snapshot = None
    start = now()
    command = (0, first, snapshot)
    sent = now()
    slot,requested,registered = command
    if rule=='open':
        action,q = 0,None
    else:
        action,q = model.issue(h,requested,registered,rule)
    issue = now()
    # An unreported change is applied after issue, even in the open arm.
    if scene=='after':
        swap()
    if scene=='revised':
        sink.execute('update pending set wants=case when wants=3 then ? else 3 end',(AB-old,))
    t = now()
    row = source.execute(SQL[action],(slot,)).fetchone()
    sink.execute('insert into inbox values(?,?)',row)
    receipt = now()
    if scene=='backup':
        sink.execute("""update pending set old_a=coalesce(old_a,(select second_a from reserve)),
                      old_b=coalesce(old_b,(select second_b from reserve))""")
    repeat = source.execute(SQL[action],(slot,)).fetchone()
    sink.execute('insert into inbox values(?,?)',repeat)
    end = now()
    actual, = sink.execute('select wants from pending').fetchone()
    out = sink.execute('select * from observations order by id').fetchall()
    require(out==sink.execute('select * from outputs order by id').fetchall())
    require(len(out)==2 and out[0][0]==1 and out[1][0]==2 and row==repeat)
    require(start<=sent<=issue<=t<=receipt<=end)
    return (action,q,registered,actual,tuple(r[1:] for r in out)),(
        issue-start,t-start,issue-sent,t-sent,receipt-start,end-start)


def check_run(record,first,old,want,scene,values):
    chosen,q,snap,actual,receipts = record
    require(chosen in (0,A,B))
    active = AB-old if scene in ('before','after') else old
    require((None if snap is None else tuple(snap)) ==
            (None if scene=='missing' else (want, AB-old if scene=='before' else old)))
    require(actual==((AB-old if want==AB else AB) if scene=='revised' else want))
    for k,out in enumerate(receipts):
        visible = AB if k and scene=='backup' else active | (AB-chosen)
        expected = (values[first-1] if chosen!=first else None,
                    *(values[i] if visible & actual & (1<<i) else None for i in (0,1)))
        require(tuple(out)==expected)


def capture(smoke):
    train = list(examples())
    require(len(train)==36043)
    tab = LocalTable(fit().issue, {h for h,op,q in train})
    model = Gate(tab,NAMES.index('anchored'),train)
    jobs = list(items(False,smoke))
    rng = Random(461019)
    rng.shuffle(jobs)
    records, pins, times = [], [], []
    with closing(sqlite3.connect(':memory:')) as source,closing(sqlite3.connect(':memory:')) as sink:
        fixture(source,sink)
        for key,(h,status) in jobs:
            require(status==200)
            loss = rng.randrange(len(h)) if h else None
            plan = list(product(CASES,(A,B),(A,B),(False,True)))
            rng.shuffle(plan)
            vals = rng.sample(range(100,999999),2)
            data,clocks = [],[]
            for scene,first,old,whole in plan:
                x = h if scene!='loss' or loss is None else h[:loss]+h[loss+1:]
                want = AB if whole else AB-old
                order = list(RULES)
                rng.shuffle(order)
                outcomes,stamps = {},{}
                by_action = {}
                for rule in order:
                    row,ns = one(source,sink,model,x,rule,scene,first,old,want,vals)
                    check_run(row,first,old,want,scene,vals)
                    require(row[2:]==by_action.setdefault(row[0],row[2:]))
                    outcomes[rule],stamps[rule] = row,ns
                require(set(by_action)=={0,A,B})
                data.append((scene,first,old,want,x,order,outcomes))
                clocks.append(stamps)
            pins.append(seal_digest((key,vals,data)))
            records.append((key,zlib.compress(json.dumps((vals,data),separators=(',',':')).encode(),1)))
            times.append(clocks)
    require(len(pins)==(6 if smoke else 570))
    return records,pins,times


def received(r,index):
    # Count achieved outcomes directly from the independently logged fields.
    _,_,_,wanted,log = r
    primary,pair,both,second = False,False,False,False
    for first,a,b in log[:index+1]:
        primary |= first is not None
        pair |= a is not None and b is not None
        complete = int(a is not None)+2*int(b is not None)==wanted
        second |= complete
        both |= first is not None and complete
    return primary,pair,both,second


def strict(time,ref):
    issue,own,cmd,read,_,_ = time
    return issue<min(own,ref[1],LIMIT) and cmd<min(read,ref[3],LIMIT)


def tally(counter,values):
    counter.update({k:int(v) for k,v in values.items()})


def score(records,pins,times,smoke):
    labels = dict(items(True,smoke))
    totals, actions, monitors, pairs = (defaultdict(Counter) for _ in range(4))
    elapsed = defaultdict(list)
    by_input = {}
    collisions = defaultdict(lambda: {0:Counter(),5:Counter()})
    for (key,raw),pin,clock in zip(records,pins,times,strict=True):
        vals,data = json.loads(zlib.decompress(raw))
        require(seal_digest((key,vals,data))==pin)
        true = labels.pop(key)
        group = 'r'+key[1] if key[0]=='routine' else ('task' if true==5 else 'regular')
        require(true in (0,5))
        for (case,first,old,want,x,order,result),stamps in zip(data,clock,strict=True):
            control = result['open']
            deadline = stamps['open']
            for name in order:
                row,time = result[name],stamps[name]
                check_run(row,first,old,want,case,vals)
                available = (name,first,tuple(row[2] or ()),tuple(map(tuple,x)))
                require(row[:2]==by_input.setdefault(available,row[:2]))
                timely = strict(time,deadline)
                elapsed[name].append(time[0] if name!='open' else time[1])
                mask = row[1]
                if name in ('phase','demand'):
                    ok = mask==1<<true
                    tally(monitors[f'{case}/{group}/{name}'],dict(n=1,h=ok,
                          e=not mask & (1<<true),timely=ok and timely))
                    if case=='stable' and group in ('r3','task') and x==[['H',200],['J',200]]*3:
                        k = name,first,old,want
                        collisions[k][true][mask] += 1
                f,g,w,s = received(row,0)
                tally(actions[f'{case}/{group}/{name}'],dict(n=1,timely=timely,
                      changed=row[0]!=0,late=time[4]>=LIMIT,hide_A=row[0]==A,
                      ontime_pair=g and time[4]<LIMIT,ontime_first=f and time[4]<LIMIT,
                      ontime_second=s and time[4]<LIMIT,ontime_both=w and time[4]<LIMIT,
                      timely_held=timely and not g and received(control,0)[1] and deadline[4]<LIMIT))
                for i,stage in enumerate(('initial','retry')):
                    primary,pair,both,second = received(row,i)
                    eligible = received(control,i)[1]
                    require(not pair or eligible)
                    tally(totals[f'{case}/{group}/{stage}/{name}'],dict(n=1,available=eligible,
                          assembled=pair,held=eligible and not pair,primary_missed=not primary,
                          missed=not both,secondary_missed=not second))
                    if name in ('effect','binary','demand','hide_A','hide_B','open'):
                        p = result['phase']
                        different = row[0]!=p[0]
                        f,g,h,j = received(p,i)
                        require(different or (f,g,h,j)==(primary,pair,both,second))
                        if name=='demand':
                            require(not different or result['effect'][0]==row[0])
                        tally(pairs[f'{case}/{group}/{stage}/{name}'],dict(
                            n=1,diff=different,phase_stops=pair and not g,other_stops=g and not pair,
                            phase_keeps=f and not primary,other_keeps=primary and not f,
                            phase_secondary=j and not second,other_secondary=second and not j,
                            phase_complete=h and not both,other_complete=both and not h))
    require(not labels)
    common = defaultdict(Counter)
    for (name,*_),sides in collisions.items():
        a,b = sides[0],sides[5]
        tally(common[name],dict(pairs=sum(a.values())*sum(b.values()),h=a[1]*b[32],
             same=sum(n*b[k] for k,n in a.items())))
    def summary(v):
        v.sort()
        return [len(v),v[(len(v)-1)//2],v[(95*len(v)-1)//100],v[-1]]
    return dict(totals=totals,actions=actions,phases=monitors,comparisons=pairs,
                common=common,ns={k:summary(v) for k,v in elapsed.items()})


def audit(d,smoke=False):
    sizes = dict(r1=2,r2=2,r3=2) if smoke else dict(task=54,regular=324,r1=64,r2=64,r3=64)
    for case,group,name in product(CASES,sizes,RULES):
        n = sizes[group]*8
        k = f'{case}/{group}'
        a = d['actions'][k+'/'+name]
        require(a['n']==n and 0<=a['hide_A']<=a['changed']<=n)
        require(0<=a['timely']<=n and 0<=a['late']<=n)
        r0 = d['totals'][k+'/initial/'+name]
        for field,x in (('ontime_pair',r0['assembled']),('ontime_first',n-r0['primary_missed']),
                        ('ontime_second',n-r0['secondary_missed']),('ontime_both',n-r0['missed'])):
            require(0<=a[field]<=x<=a[field]+a['late'])
        require(0<=a['timely_held']<=min(a['timely'],r0['held']))
        if name in ('phase','demand'):
            m = d['phases'][k+'/'+name]
            require(m['n']==n and 0<=m['timely']<=min(m['h'],a['timely']) and m['h']+m['e']<=n)
        prev = None
        for t in ('initial','retry'):
            base = f'{case}/{group}/{t}/'
            v = d['totals'][base+name]
            require(v['n']==n and v['available']==n//2==v['held']+v['assembled'])
            require(0<=v['primary_missed']<=v['missed']<=n and 0<=v['held']<=n//2)
            require(0<=v['secondary_missed']<=v['missed']<=v['primary_missed']+v['secondary_missed'])
            if name=='open':
                require(v['missed']==v['held']==0)
            if name=='demand':
                require(v==d['totals'][base+'effect'])
            if prev is not None:
                require(v['primary_missed']==prev['primary_missed'])
                if case=='backup':
                    require(v['held']==v['secondary_missed']==0)
                else:
                    require(v==prev)
            if name!='phase':
                p = d['totals'][base+'phase']
                cmp = d['comparisons'][base+name]
                require(cmp['n']==n and 0<=cmp['diff']<=n)
                for key,gain,loss in (('assembled','phase_stops','other_stops'),
                                      ('primary_missed','phase_keeps','other_keeps'),
                                      ('secondary_missed','phase_secondary','other_secondary'),
                                      ('missed','phase_complete','other_complete')):
                    require(cmp[gain]-cmp[loss]==v[key]-p[key])
                    require(cmp[gain]+cmp[loss]<=cmp['diff'])
            prev = v
    for name in RULES:
        count,med,p95,peak = d['ns'][name]
        require(count==sum(sizes.values())*8*len(CASES) and 0<=med<=p95<=peak)
    if not smoke:
        for name in ('phase','demand'):
            co = d['common'][name]
            require(co['pairs']==co['same']==51*64*8 and co['h']==0)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    path = HERE/'results461.json'
    if mode=='--audit':
        audit(load(path.name))
        return
    smoke = mode=='--smoke'
    create = mode=='--collect'
    if create:
        require(not path.exists() and not (HERE/'seal461.json').exists())
    records,pins,times = capture(smoke)
    if smoke:
        audit(score(records,pins,times,True),True)
        print('Toy chains, receipts, swaps, missing snapshots and backups checked')
        return
    meta = dict(conditions=list(CASES),rules=list(RULES),clock=seal_digest(times))
    seal = commit(pins,meta,'seal461.json') if create else load('seal461.json')
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
    require(all(seal[k]==v for k,v in meta.items() if k!='clock' or create))
    doc = dict(seal=seal,**score(records,pins,times,False))
    audit(doc)
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    audit(old)
    for field in ('seal','common','comparisons','totals'):
        require(old[field]==doc[field])
    for field in ('actions','phases'):
        for k,r in doc[field].items():
            require(all(old[field][k][i]==v for i,v in r.items() if not i.startswith(('timely','late','ontime'))))
    print(old['common'],old['ns'])


if __name__=='__main__':
    main()
