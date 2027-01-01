"""First relay delivery in SQLite. Separate observed inputs, decisions, receipts and labels."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture458 import fit, require, commit, seal_digest, load, c, NAMES, WIDTH
from capture455 import examples
from phase_local_reader456 import LocalTable
from phase_neighbour455 import validate

RULES = ('allow','stop','direct','binary','either','prior_gap','anchored','consensus')
MODES = ('full','lost')
SCHEMA = """
create table source (nonce integer primary key, payload integer, available integer);
create table release (nonce integer primary key, payload integer);
create table receipt (nonce integer primary key, payload integer);
create trigger accept after insert on release begin
    insert into receipt values(new.nonce,new.payload);
end;
"""
COPY = """insert into release select nonce,payload from source where nonce=? and available=1"""
# The collector sees only the receipt, never the prediction or the decision.
READ = """select payload from receipt where nonce=?"""


def archive(truth):
    for file,pin in c.a.PINS.items():
        name = Path(file).stem
        data = c.safe(c.a.BASE/file).read_bytes()
        require(sha256(data).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(data)):
            part = rec['split']
            if part=='train':
                continue
            require(part in ('test','held_out_test','validation'))
            for role in c.ref.ACTORS:
                h = ()
                for row in rec['rows']:
                    if row[5]!=role:
                        continue
                    op = c.a.operation(row)
                    if op=='R':
                        key = name,part,rec['id'],role
                        yield key, (row[6] if truth else (h,row[4]))
                        break
                    h = h[1-WIDTH:]+((op,row[4]),)


def fresh(truth,smoke):
    # A routine report receives one local number. No role is exposed to the gate.
    rng = Random(458093)
    for count in (1,2,3):
        for i in range(2 if smoke else 64):
            prefix = tuple((op,200) for op in rng.choice(('GOC','GOCGOC','GDGOC')))
            cycles = tuple((op,200) for op in 'HJ'*count)
            h = (prefix+cycles)[-WIDTH:]
            key = 'routine',str(count),str(i),'report'
            yield key, (0 if truth else (h,200))


def items(truth,smoke):
    if not smoke:
        yield from archive(truth)
    yield from fresh(truth,smoke)


class Decisions:
    def __init__(self):
        phase = fit()
        history = set()
        counts = defaultdict(Counter)
        for h,op,q in examples():
            history.add(h)
            if op=='R':
                counts[h][q==5] += 1
        self.table = LocalTable(phase.issue,history)
        self.binary = {h:n[True]>n[False] for h,n in counts.items()}

    def choose(self,h,rule):
        if rule=='allow':
            return False,None
        if rule=='stop':
            return True,None
        if rule=='direct':
            return sum(op=='J' and code==200 for op,code in h)>=2,None
        if rule=='binary':
            return self.binary.get(h,False),None
        v = self.table.issue(h,'R')[NAMES.index(rule)]
        return v==32,v


def run(db,nonce,policy,h,rule):
    # Start with the same completed prefix. Never ask the gate for the current result.
    start = now()
    stop,mask = policy.choose(h,rule)
    decided = now()
    if not stop:
        db.execute(COPY,(nonce,))
    served = now()
    received = db.execute(READ,(nonce,)).fetchone()
    require(start<=decided<=served)
    return (stop,mask,received),(decided-start,served-start)


def capture(smoke):
    rng = Random(458095)
    policy = Decisions()
    jobs = list(items(False,smoke))
    rng.shuffle(jobs)
    records,pins,times = [],[],[]
    serial = 0
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(SCHEMA)
        for key,(h,status) in jobs:
            validate(h,'R')
            require(status in (200,409))
            nonce_data = rng.randrange(100,99999999)
            p = rng.randrange(len(h)) if h else None
            modes = list(MODES)
            rng.shuffle(modes)
            for mode in modes:
                seen = h if mode=='full' or p is None else h[:p]+h[p+1:]
                order = list(RULES)
                rng.shuffle(order)
                results,tm = {},{}
                for rule in order:
                    serial += 1
                    db.execute('insert into source values(?,?,?)',(serial,nonce_data,int(status==200)))
                    r,t = run(db,serial,policy,seen,rule)
                    results[rule] = r
                    tm[rule] = t
                    require(r[2]==((nonce_data,) if status==200 and not r[0] else None))
                record = key,mode,seen,status,order,results
                pins.append(seal_digest(record))
                records.append(record)
                times.append(tm)
        require(db.execute('select count(*) from release').fetchone()==
                db.execute('select count(*) from receipt').fetchone())
    return records,pins,times


def score(records,times,smoke):
    labels = dict(items(True,smoke))
    require(len(labels)*2==len(records))
    pairs = set()
    counts = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    by = defaultdict(lambda:defaultdict(list))
    for (key,mode,h,status,order,answers),timeset in zip(records,times,strict=True):
        require((key,mode) not in pairs)
        pairs.add((key,mode))
        q = labels[key]
        require(q in (0,5))
        src,part = key[:2]
        cohorts = (['fresh_'+part,'fresh'] if src=='routine' else
                   ['archive',src,'validation' if part=='validation' else 'test'])
        control = answers['allow'][2] is not None
        for rule,(stop,mask,receipt) in answers.items():
            arrived = receipt is not None
            require(not arrived or control)
            decided,finished = timeset[rule]
            early = decided<min(250000000,timeset['allow'][1])
            one = dict(n=1,possible=int(control),arrived=int(arrived),
                       held=int(control and not arrived),stopped=int(stop),
                       early_held=int(control and not arrived and early),
                       early_decision=int(early),changed_vs_direct=int(stop!=answers['direct'][0]),
                       changed_vs_binary=int(stop!=answers['binary'][0]))
            if mask is not None:
                one.update(h=int(mask==1<<q),e=int(not mask & (1<<q)),
                           early_h=int(early and mask==1<<q))
            for cohort in cohorts:
                counts[mode][cohort][rule+str(q)].update(one)
            by[mode][rule].append((decided,finished,finished-timeset['allow'][1]))
    def describe(v):
        s = sorted(v)
        return [s[(len(s)-1)//2],s[(95*len(s)-1)//100]]
    clock = {k:{r:[describe(v) for v in zip(*rows)] for r,rows in rules.items()}
             for k,rules in by.items()}
    return json.loads(json.dumps(dict(metrics=counts,clock_ns=clock)))


def check(doc):
    for mode,groups in doc['metrics'].items():
        for group,rows in groups.items():
            for key,x in rows.items():
                require(0<=x['early_held']<=x['held']<=x['stopped']<=x['n'])
                require(x['arrived']+x['held']==x['possible']<=x['n'])
                require(x['possible']==rows['allow'+key[-1]]['possible'])
                if 'h' in x:
                    require(x['early_h']<=x['h']<=x['n']-x['e'])
            for q in '05':
                if 'allow'+q in rows:
                    require(rows['allow'+q]['held']==0 and rows['stop'+q]['arrived']==0)
        if 'archive' in groups:
            require(groups['fresh']['allow0']['n']==192)
            for k,v in groups['archive'].items():
                for j,n in v.items():
                    for parts in (('validation','test'),('r04','r05','r06')):
                        require(n==sum(groups[s].get(k,{}).get(j,0) for s in parts))


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--verify']))
    create = sys.argv[1]=='--collect'
    smoke = sys.argv[1]=='--smoke'
    name = 'results458c.json'
    if create:
        require(not (HERE/name).exists() and not (HERE/'seal458c.json').exists())
    records,pins,times = capture(smoke)
    if smoke:
        check(score(records,times,True))
        print('SQLite fixture',len(records))
        return
    params = dict(modes=list(MODES),rules=list(RULES))
    seal = (commit(pins,dict(**params,clock=seal_digest(times)),'seal458c.json')
            if create else load('seal458c.json'))
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
    require(all(seal[k]==v for k,v in params.items()))
    if create:
        require(seal['clock']==seal_digest(times))
    doc = dict(seal=seal,**score(records,times,False))
    check(doc)
    if create:
        with (HERE/name).open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    old = load(name)
    require(old['seal']==seal)
    check(old)
    for mode,groups in doc['metrics'].items():
        for g,rows in groups.items():
            for rule,x in rows.items():
                for field,v in x.items():
                    if not field.startswith('early'):
                        require(v==old['metrics'][mode][g][rule][field])
        print(mode,{k:v['held'] for k,v in groups['archive'].items()})


if __name__=='__main__':
    main()
