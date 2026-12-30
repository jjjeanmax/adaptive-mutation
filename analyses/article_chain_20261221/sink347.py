"""Two versioned destination instances, identical source values and read operation."""
from contextlib import closing
import json
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as now
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live347 import ROOT,check,H,blob
import phase_insert_effect as fx

PRE=ROOT/'sink_before.z'
POST=ROOT/'sink_after.z'
TARGET=frozenset(range(5))
CONDS=('purpose','audit','mistake','permitted')
MODES=('control','full','filter')
GROUP=('paired','changed')


def pins():
    check(ROOT.resolve(strict=True).drive.upper()=='G:')
    return {f.name:H(f.read_bytes()) for f in (HERE/'PLAN347P.md',HERE/'sink347.py',
            HERE/'judge347.py',Path(fx.__file__))}


def design():
    rng=random.Random(277391)
    cases=[]
    for i in range(32):
        doc=rng.sample(range(100,99999),4)
        for group in GROUP:
            for field in (3,5):
                for cond in CONDS:
                    cases.append((i,group,field,cond,doc))
    rng.shuffle(cases)
    return cases


def scope(k,v):
    return (str(k)+'/'+str(v)).encode()


def save(effect):
    return [sorted(a) for a in effect]


def forecast(db,k,v,agreement,old):
    full=frozenset(z[0] for z in db.execute(
        'SELECT pos FROM store WHERE client=? AND ver=?',(k,v)))
    empty=TARGET-full
    context=scope(k,v)
    exact=fx.forecast(TARGET,full,empty,scope=context,observed=context)
    # Omit the observation of both pairs' second keys, including negative reports.
    hidden=frozenset((2,4))
    partial=fx.forecast(TARGET,full-hidden,empty-hidden,scope=context,observed=context)
    stale=fx.forecast(TARGET,old,TARGET-old,scope=context,observed=scope(k,v-1))
    by_key=frozenset(z[0] for z in db.execute(
        'SELECT DISTINCT pos FROM store WHERE client=?',(k,)))
    by_count=db.execute('SELECT COUNT(*) FROM store WHERE client=?',(k,)).fetchone()[0]
    return (save(exact),save(partial),save(stale),sorted(TARGET-by_key),
            by_count,exact.outside(agreement).category())


def snapshot(db):
    return sorted(db.execute('SELECT client,ver,pos,x FROM store').fetchall())


def runpair(item,group,field,doc,opening,authorization,mode,order):
    # All simulation data stay in SQLite memory until the local sealed archives.
    uri='file:sink347?mode=memory&cache=shared'
    with closing(sqlite3.connect(uri,uri=True,isolation_level=None)) as db, \
         closing(sqlite3.connect(uri,uri=True,isolation_level=None)) as audit:
        db.execute('CREATE TABLE store(client INT, ver INT, pos INT, x INT, PRIMARY KEY(client,ver,pos))')
        db.execute('CREATE TABLE source(pos INT PRIMARY KEY,x INT)')
        db.executemany('INSERT INTO source VALUES(?,?)',enumerate(doc,1))
        v=10+item
        for k in (0,1):
            # Each key has exactly one prior value, either here or in the neighbouring edition.
            for pos in range(1,5):
                version=v-1 if k==opening and pos in ({1,2} if field==3 else {3,4}) else v
                db.execute('INSERT INTO store VALUES(?,?,?,?)',(k,version,pos,doc[pos-1] if version==v else -doc[pos-1]))
        old=snapshot(audit)
        if group=='changed':
            # Issue a new edition, rotating the destination still missing a pair.
            db.execute('UPDATE store SET ver=ver+1,client=client+2')
            db.execute('UPDATE store SET client=3-client')
            v+=1
        before=snapshot(audit)
        previous=[frozenset(x[2] for x in old if x[0]==k and x[1]==v-1) for k in (0,1)]
        evidence=[]
        for k in order:
            start=now()
            db.execute('BEGIN IMMEDIATE')
            prediction=None if mode=='control' else forecast(db,k,v,authorization,previous[k])
            evidence.append([k,prediction,start])
            registered=now()
            first=now()
            cursor=db.execute('SELECT pos,x FROM source ORDER BY pos')
            raw=cursor.fetchall()
            received=now()
            rows=[(0,sum(x for j,x in raw))]+raw
            to_store=[(k,v,j,x) for j,x in rows if mode!='filter' or j in authorization]
            db.executemany('INSERT OR IGNORE INTO store VALUES(?,?,?,?)',to_store)
            db.execute('COMMIT')
            evidence[-1].extend([registered,first,received,now()])
        return evidence,[v,old,before,snapshot(audit),list(audit.execute('SELECT * FROM source ORDER BY pos'))]


def run():
    pin=pins()
    check(not PRE.exists() and not POST.exists())
    rng=random.Random(776347)
    assignment={(i,g,f):rng.randrange(2) for i in range(32) for g in GROUP for f in (3,5)}
    pre,post=[],[]
    for i,(item,group,field,cause,doc) in enumerate(design()):
        allow=TARGET if cause in ('audit','permitted') else frozenset((0,))
        opening=assignment[item,group,field]
        modes=list(MODES)
        rng.shuffle(modes)
        for mode in modes:
            order=[0,1]
            rng.shuffle(order)
            # Intent never enters runpair. Only the ledger and the actual destination differ.
            a,b=runpair(item,group,field,doc,opening,allow,mode,order)
            pre.append([i,mode,sorted(allow),a])
            post.append([i,mode,1-opening if group=='changed' else opening,b])
    for dest,rows in ((PRE,pre),(POST,post)):
        with dest.open('xb') as f:
            f.write(blob(dict(pins=pin,rows=rows)))
    check(pin==pins())
    print(json.dumps({f.name:H(f.read_bytes()) for f in (PRE,POST)}))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    run()
