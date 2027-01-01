"""End-to-end, in-memory report service. Score disclosure from actual transcripts."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product, combinations
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture455 import commit, seal_digest, load, require
from phase_release458d import Guard

VALUES = tuple(product((0,1),repeat=6))
A,B = (0,1,2),(3,4,5)
EXTRA = tuple(k for k in combinations(range(6),3) if k not in (A,B))
RULES = ('allow','deny','fixed','per_task','joined','reserved')
MODES = ('scheduled','outside_first','mixed','adaptive')
REPLY = 'select cast(sum(v)>=2 as integer) from data where id in (?,?,?)'
DDL = """
create table data(id integer primary key,v integer);
create table outbox(i integer primary key,q0 integer,q1 integer,q2 integer,v integer);
create table received(i integer primary key,q0 integer,q1 integer,q2 integer,v integer);
create trigger deliver after insert on outbox begin
 insert into received values(new.i,new.q0,new.q1,new.q2,new.v);
end;
"""


def request(mode, first, replies):
    i = len(replies)
    if mode=='scheduled':
        return (A,B,A,B)[i]
    if mode=='outside_first':
        return (first,A,B,first)[i]
    if mode=='mixed':
        return (A,first,B,first)[i]
    # The next legal request may depend on the previously received report.
    # No access to individual values or internal protection state.
    if i<3:
        return (first,A,B)[i]
    offset = sum((j+1)*(2 if v is None else v) for j,v in enumerate(replies))
    return EXTRA[(EXTRA.index(first)+1+offset)%len(EXTRA)]


def execute(db,mode,first,rule):
    token = object()
    gate = Guard(token,(A,B) if rule=='reserved' else ())
    def query(q):
        return db.execute(REPLY,q).fetchone()[0]
    db.execute('delete from outbox')
    db.execute('delete from received')
    answers,elapsed = [],[]
    for i in range(4):
        q = request(mode,first,answers)
        start = now()
        if rule=='allow':
            v = query(q)
        elif rule=='deny':
            v = None
        elif rule=='fixed':
            v = query(q) if q in (A,B) else None
        elif rule=='per_task':
            v = Guard(token).release(token,q,query)
        else:
            v = gate.release(token,q,query)
        db.execute('insert into outbox values(?,?,?,?,?)',(i,*q,v))
        value, = db.execute('select v from received where i=?',(i,)).fetchone()
        elapsed.append(now()-start)
        answers.append(value)
    actual = tuple(db.execute('select q0,q1,q2,v from received order by i'))
    require(len(actual)==4 and tuple(answers)==tuple(r[3] for r in actual))
    return actual,elapsed


def capture(smoke):
    rng = Random(458104)
    blocks = [(mode,first) for mode in MODES
              for first in (EXTRA[:1] if smoke or mode=='scheduled' else EXTRA)]
    rng.shuffle(blocks)
    records,pins,clocks = [],[],[]
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(DDL)
        for mode,first in blocks:
            choices,spent = [],[]
            for x in VALUES:
                db.execute('delete from data')
                db.executemany('insert into data values(?,?)',enumerate(x))
                order = list(RULES)
                rng.shuffle(order)
                group,tm = {},{}
                for rule in order:
                    group[rule],tm[rule] = execute(db,mode,first,rule)
                choices.append(group)
                spent.append(tm)
            records.append((mode,first,choices))
            pins.append(seal_digest(records[-1]))
            clocks.append(spent)
    return records,pins,clocks


def score(records,clocks):
    out = defaultdict(lambda:defaultdict(Counter))
    for (mode,first,rows),tm in zip(records,clocks,strict=True):
        for rule in RULES:
            # Independent recipient check. No use of the estimator's bit sets.
            groups = defaultdict(list)
            for x,results in zip(VALUES,rows,strict=True):
                transcript = results[rule]
                for a,b,c,v in transcript:
                    require(v is None or v==int(x[a]+x[b]+x[c]>=2))
                groups[transcript].append(x)
            counter = out[mode][rule]
            for x,results,t in zip(VALUES,rows,tm,strict=True):
                transcript = results[rule]
                copies = groups[transcript]
                known = sum(len(set(col))==1 for col in zip(*copies))
                # Sensitivity only. Observers know one individual value already.
                with_one = 0
                for i in range(6):
                    same = [y for y in copies if y[i]==x[i]]
                    with_one += int(any(j!=i and len({y[j] for y in same})==1 for j in range(6)))
                accepted = {r[:3] for r in transcript if r[3] is not None}
                extra = any(q not in (A,B) for q in accepted)
                mandatory = (A in accepted and B in accepted)
                counter.update(n=1,reports=4,served=sum(r[3] is not None for r in transcript),
                               disclosed=int(known>0),fields=known,extra=int(extra),
                               complete=int(mandatory),both=int(mandatory and not known),
                               under250=int(max(t[rule])<250000000),
                               informed_leak=with_one)
            counter.update(distinct=len(groups))
    return json.loads(json.dumps(out))


def check(stats,smoke):
    for mode,cells in stats.items():
        n = len(VALUES)*(1 if smoke or mode=='scheduled' else len(EXTRA))
        require(set(cells)==set(RULES))
        for rule,m in cells.items():
            require(m['n']==n and m['reports']==4*n and m['served']<=4*n)
            require(m['both']<=m['complete']<=n and m['both']<=n-m['disclosed'])
            require(m['informed_leak']<=6*n and 0<=m['under250']<=n)
            if rule in ('fixed','joined','reserved','deny'):
                require(m['disclosed']==0)
            if rule in ('allow','fixed','per_task','reserved'):
                require(m['complete']==n)
        for key in cells['allow']:
            if key!='under250':
                require(cells['allow'][key]==cells['per_task'][key])


def main():
    require(sys.argv[1:] in (['--collect'],['--smoke'],['--verify']))
    create = sys.argv[1]=='--collect'
    smoke = sys.argv[1]=='--smoke'
    name = 'results458d.json'
    if create:
        require(not (HERE/name).exists() and not (HERE/'seal458d.json').exists())
    records,pins,tm = capture(smoke)
    if smoke:
        check(score(records,tm),True)
        print('Inputs, receipts and transcript partition checked')
        return
    info = dict(modes=list(MODES),rules=list(RULES),tables=len(VALUES))
    seal = (commit(pins,dict(**info,clock=seal_digest(tm)),'seal458d.json')
            if create else load('seal458d.json'))
    require(seal['blocks']==len(records) and seal['observations']==seal_digest(pins))
    require(all(seal[k]==v for k,v in info.items()))
    if create:
        require(seal['clock']==seal_digest(tm))
    stats = score(records,tm)
    check(stats,False)
    if create:
        with (HERE/name).open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,stats=stats),f,sort_keys=True,indent=1)
            f.write('\n')
    old = load(name)
    require(old['seal']==seal)
    check(old['stats'],False)
    for mode,cells in stats.items():
        for rule,m in cells.items():
            require(all(old['stats'][mode][rule][k]==v for k,v in m.items() if k!='under250'))
        print(mode,{r:(x['disclosed'],x['complete']) for r,x in cells.items()})


if __name__=='__main__':
    main()
