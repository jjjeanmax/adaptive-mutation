"""Local arithmetic workload only. Two matched runs without action or network."""
from contextlib import closing
from itertools import product
from random import Random
from pathlib import Path
import sqlite3
import sys
import live209c as x
from live209c import HERE, check, t, p, digest, Grant, now
from phase_request_contribution import assess, Evidence, Mandate, encode, SCALE

VALUES = tuple(base+dx for base in range(0,40,10) for dx in (4,5,9,8))
DATA = ','.join(f'({j},?,?)' for j in range(8))
QUERY = f"""with inputs(idx,a,b) as (values {DATA})
            select sum(case when (? >> (idx/2)) & 1 then {{right}} else {{left}} end)
            from inputs"""
PLAIN = QUERY.format(left='a',right='b')
OBSERVED = QUERY.format(left='observe(idx*2,a)',right='observe(idx*2+1,b)')


def pins():
    return dict(parent=x.pins(),capture=digest(Path(__file__)),plan=digest(HERE/'PLAN210B.md'),
                model=digest(p.LAB/'phase_request_contribution.py'))


def schedule():
    cases = list(product(range(16),range(16),range(4)))
    Random(270210).shuffle(cases)
    return cases


def contract(bits):
    return tuple(int((bits>>(i//4))%2==i%2) for i in range(16))


def provision(db):
    db.execute('create table catalogue(id integer primary key,value integer)')
    db.executemany('insert into catalogue values (?,?)',enumerate(VALUES,1))
    db.execute('create table local_sum(k integer primary key,val integer,mask integer,hyp integer)')
    db.execute('create table log(k integer primary key,val integer,mask integer,hyp integer,at integer)')
    db.create_function('stamp',0,now)
    db.execute("""create trigger store after insert on local_sum begin
                  insert into log values(new.k,new.val,new.mask,new.hyp,stamp());
                  end""")


def one(db,models,k,expected,chosen,observe):
    key = x.work(k)
    owner = Grant(key,'local_sum',1,True)
    mandate = Mandate(owner,now(),contract(expected))
    counts = [0]*16

    def observe_field(i,v):
        counts[i] += 1
        return v

    if observe:
        db.create_function('observe',2,observe_field)
    begin = now()
    stream,r,values = x.issue(db,models,k)
    values = tuple(values)
    check(values==VALUES)
    start = now()
    if observe:
        encoded = encode(values)
        prepared = now()
        packed, = db.execute(OBSERVED,(*encoded,chosen)).fetchone()
        seen = now()
        evidence = Evidence(key,'local_sum',seen,packed,tuple(counts),True)
        total = packed//SCALE
        cut = now()
        result = assess(key,r.opened,r,mandate,owner,evidence,values,cut,trusted=True)
        mask,hypothesis = result.phases,result.trial
        flag = result.agreement
    else:
        prepared = now()
        total, = db.execute(PLAIN,(*values,chosen)).fetchone()
        seen = now()
        cut = seen
        packed = None
        mask = hypothesis = r.phases
        flag = None
    ready = now()
    write = now()
    with db:
        db.execute('insert into local_sum values (?,?,?,?)',(k,total,mask,hypothesis))
    done = now()
    check(stream.close((x.Link('metric','line'),),now(),{'metric':200},verified=True))
    stamps = [mandate.observed,begin,r.opened,r.issued,start,prepared,seen,cut,ready,write,done]
    return [k,stamps,r.phases,packed,counts,flag,total,mask,hypothesis]


def capture():
    stamp = pins()
    models = p.build()
    logs = []
    with closing(sqlite3.connect(':memory:')) as db:
        with db:
            provision(db)
        for i,(expected,chosen,rep) in enumerate(schedule()):
            rows = [one(db,models,i*2+j,expected,chosen,j==rep%2) for j in (0,1)]
            # Post-commit interventions on the original plain arithmetic expression.
            checks = []
            for j in range(16):
                altered = list(VALUES)
                altered[j] += 1
                checks.append(db.execute(PLAIN,(*altered,chosen)).fetchone()[0])
            logs.append([rows,checks])
        uses = db.execute('select * from log order by k').fetchall()
        check([r[:4] for r in uses]==db.execute('select * from local_sum order by k').fetchall())
    check(pins()==stamp)
    return dict(pins=stamp,sqlite=sqlite3.sqlite_version,observed=t.coded(logs),uses=t.coded(uses))


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live210b.json').exists())
    t.save('live210b',capture(),sys.argv[1:])
