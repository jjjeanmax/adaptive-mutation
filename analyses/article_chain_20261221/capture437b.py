"""437B. Two controls and an observed job. A cache completion need not access the source."""
from collections import Counter, defaultdict
from pathlib import Path
import json
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture436 import sha256, fit, DATA, require, commit, digest, records, matches, window
from phase_early_assignment437 import Binding, valid
from phase_read_path437 import Generation, Read, SOURCE, COPY, EITHER, path

M = 5938
RECEIPTS = ('always','early','uncertain','missing_source','missing_copy','final','version_only')
LIMIT = 250_000_000


def database():
    db = sqlite3.connect(':memory:',isolation_level=None)
    db.executescript("""
    PRAGMA temp_store=MEMORY;
    CREATE TABLE original(k INTEGER PRIMARY KEY, body BLOB);
    CREATE TABLE cached(k INTEGER PRIMARY KEY, body BLOB);
    CREATE TABLE versions(k INTEGER PRIMARY KEY, src_gen INTEGER, src_rev INTEGER,
                          cache_gen INTEGER, cache_rev INTEGER);
    CREATE TABLE requests(cmd INTEGER PRIMARY KEY, gen INTEGER, step INTEGER, version INTEGER,
                          owner INTEGER, channel INTEGER, op TEXT);
    CREATE TABLE done(cmd INTEGER PRIMARY KEY, gen INTEGER, owner INTEGER, body BLOB);
    """)
    log = []
    def record(k,payload):
        log.append(k)
        return payload
    db.create_function('access',2,record)
    for table in ('original','cached'):
        db.execute('INSERT INTO '+table+' VALUES(1,?)',(DATA,))
    return db,log


def play(db,log,model,changes,hist,versions,edit,observed):
    sql = db.execute
    log.clear()
    sql('DELETE FROM versions')
    sql('DELETE FROM requests')
    sql('DELETE FROM done')
    sql('INSERT INTO versions VALUES(1,?,?,?,?)',versions)
    arrived = now()
    sql('INSERT INTO requests VALUES(?,?,?,?,?,?,?)',changes[0])
    for change in changes[1:]:
        require(sql('UPDATE requests SET gen=?,step=?,version=?,owner=?,channel=?,op=? '
                    'WHERE cmd=? AND gen=?',(*change[1:],change.command,change.generation-1)).rowcount==1)
    final = Binding(*sql('SELECT * FROM requests').fetchone())
    require(valid(final) and final==changes[-1])
    raw = sql('SELECT src_gen,src_rev,cache_gen,cache_rev FROM versions').fetchone()
    frozen = now()
    if observed:
        r = Read(model.table,hist[final.step],final,Generation(*raw[:2]),Generation(*raw[2:]))
        stage = r.initial
        provisional = r.mask
        preview = now()
    if edit:
        # Application writer receives an update, or another reader refreshed
        # the cache. Neither branch is selected by the predictor.
        if edit=='refresh':
            sql('UPDATE versions SET cache_gen=src_gen,cache_rev=src_rev WHERE k=1')
        elif edit=='roll':
            sql('UPDATE versions SET src_gen=src_gen+1 WHERE k=1')
        else:
            require(edit=='write')
            sql('UPDATE versions SET src_rev=src_rev+1 WHERE k=1')
    sql('BEGIN')
    active = Binding(*sql('DELETE FROM requests WHERE cmd=? AND gen=? RETURNING *',
                          (final.command,final.generation)).fetchone())
    selected = sql('SELECT src_gen,src_rev,cache_gen,cache_rev,'
                   'CASE WHEN src_gen=cache_gen AND src_rev=cache_rev THEN 2 ELSE 1 END '
                   'FROM versions WHERE k=1').fetchone()
    sql('COMMIT')
    current = now()
    if observed:
        source,cached = Generation(*selected[:2]),Generation(*selected[2:4])
        decision,mask = r.close(active,source,cached)
        received = now()
    read = now()
    if selected[4]==2:
        body, = sql('SELECT access(2,body) FROM cached WHERE k=1').fetchone()
    else:
        body, = sql('SELECT access(1,body) FROM original WHERE k=1').fetchone()
    sql('INSERT INTO done VALUES(?,?,?,?)',(active.command,active.generation,active.owner,body))
    dest, = sql('SELECT * FROM done').fetchall()
    require(active==final and dest==(*final[:2],final.owner,DATA) and len(log)==1)
    actual, = log
    require(actual==selected[4] and actual in (SOURCE,COPY))
    if not observed:
        return actual,(read-arrived,read-frozen,read-current)
    require(frozen<=preview<=current<=received<=read)
    require(decision==actual and (mask is None)==(actual==COPY))
    require(mask is None or mask==model.table.get((hist[active.step],active.operation),63))
    outputs = (SOURCE,stage,r.possibilities(),path(None,cached),path(source,None),
               decision,COPY if source.version==cached.version else SOURCE)
    return (actual,outputs,provisional,mask,
            (preview-arrived,preview-frozen,read-preview),
            (received-arrived,received-frozen,received-current,read-received))


def trial(db,log,model,rng,op,histories,target,case,alternate):
    steps = rng.sample(range(1,2**30),2)
    owners = rng.sample(range(1,2**30),2)
    revision = rng.sample(range(1,2**30),2)
    cmd,sess,v = rng.sample(range(2,2**30),3)
    hist = dict(zip(steps,histories))
    chain = ((target,),(1-target,target),(target,1-target,target))[case]
    changes = tuple(Binding(cmd,i,steps[j],revision[j],owners[j],sess,op)
                    for i,j in enumerate(chain,1))
    counter = 0
    tests = []
    for initial in (False,True):
        version = (v,v,v,v) if not initial else ((v,v,v-1,v) if alternate else (v,v,v,v-1))
        for changed in (False,True):
            update = ('refresh' if initial else ('roll' if alternate else 'write')) if changed else None
            for arm in range(3):
                tests.append((initial,changed,version,update,arm))
    rng.shuffle(tests)
    outcomes = {}
    for initial,changed,version,update,arm in tests:
        outcomes[initial,changed,arm] = play(db,log,model,changes,hist,version,update,arm==2)
        counter += 1
    cells = []
    for x in (False,True):
        for y in (False,True):
            a,b,c = (outcomes[x,y,i] for i in range(3))
            require(a[0]==b[0]==c[0]==(SOURCE if x!=y else COPY))
            require(c[1][1]==(SOURCE if x else COPY))
            cells.append((a[1],b[1],c))
    require(counter==12)
    return cells


def collect(smoke):
    rng = Random(43702)
    model = fit()
    db,log = database()
    count = 0
    rows = []
    for name,key,lines in records():
        pairs = []
        for i,j in matches(lines):
            op = lines[0][i][1]
            require(op==lines[1][j][1])
            if op not in 'HJR' and sha256(f'424b/{key}/{i}/{j}'.encode()).digest()[-1]%32:
                continue
            histories = [window(line,pos,0,False) for line,pos in zip(lines,(i,j))]
            case = rng.randrange(3)
            alternate = rng.randrange(2)
            cells = [None,None]
            for t in rng.sample([0,1],2):
                cells[t] = trial(db,log,model,rng,op,histories,t,case,alternate)
            pairs.append((i,j,case,alternate,cells))
            count += 1
            if smoke and count==16:
                db.close()
                return
        rows.append((name,key,pairs))
    db.close()
    require(count==M and len(rows)==276)
    return rows


def tally(rows):
    by_path = {m:{k:Counter() for k in ('source','copy')} for m in RECEIPTS}
    phases = {str(q):Counter() for q in range(6)}
    clock = Counter()
    cells = defaultdict(Counter)
    for (name,key,pairs),(ref,token,truth) in zip(rows,records(True),strict=True):
        require((ref,token)==(name,key))
        for i,j,case,alternate,sides in pairs:
            for q,tests in zip((truth[0][i],truth[1][j]),sides):
                for cell,(a,b,observation) in enumerate(tests):
                    actual,outputs,estimate,mask,preview,final = observation
                    clock['jobs'] += 1
                    gaps = tuple(min(x,y)-v for x,y,v in zip(a,b,final))
                    faster = tuple(v<min(x,y) for x,y,v in zip(a,b,preview[:2]))
                    first = preview[2]>0 and preview[0]<=LIMIT and all(faster)
                    strict = final[3]>0 and final[0]<=LIMIT and min(gaps)>0
                    clock['preview_in_time'] += first
                    clock['final_in_time'] += strict
                    clock['ceiling'] += (final[3]+final[2]>0 and final[0]-final[2]<=LIMIT
                                         and min(gaps)+final[2]>0)
                    clock['control_a_first'] += all(x<y for x,y in zip(a,b))
                    clock['control_b_first'] += all(y<x for x,y in zip(a,b))
                    clock['equal_clocks'] += a==b
                    clock['equal_route'] += actual==outputs[5]  # trial() checked both controls
                    clock['tie_at_last'] += int(gaps[-1]==0)
                    for k,g in enumerate(gaps):
                        clock['faster_'+str(k)] += g>0
                    for m,guess in zip(RECEIPTS,outputs,strict=True):
                        slot = by_path[m]['source' if actual==SOURCE else 'copy']
                        slot['n'] += 1
                        slot['exact'] += guess==actual
                        slot['excluded'] += not (guess & actual)
                        slot['ambiguous'] += guess==EITHER
                    c = cells[str(cell)]
                    c['jobs'] += 1
                    c['source'] += actual==SOURCE
                    c['copy'] += actual==COPY
                    c['version_alias'] += outputs[-1]!=actual
                    c['swap'] += outputs[1]!=actual
                    c['preview_exact_time'] += first and actual==outputs[1]
                    c['strict_path'] += strict and actual==outputs[5]
                    if actual==COPY:
                        clock['copy_phase'] += mask is not None
                        continue
                    v = phases[str(q)]
                    hit = mask==1<<q
                    v['n'] += 1
                    v['correct'] += hit
                    v['excluded'] += not (mask & (1<<q))
                    v['ambiguous'] += mask.bit_count()>1
                    v['preview'] += first and outputs[1]==SOURCE and estimate==1<<q
                    v['strict'] += strict and hit
                    v['local'] += final[3]>0 and final[0]<=LIMIT and hit
                    v['ceiling'] += (final[3]+final[2]>0 and final[0]-final[2]<=LIMIT
                                     and min(gaps)+final[2]>0)
    return dict(by_path=by_path,phases=phases,clock=clock,cells=cells)


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    rows = collect(smoke)
    if smoke:
        print('16 pairs, 384 completed jobs')
        return
    hashes = [digest(r) for r in rows]
    seal = commit(hashes,dict(pairs=M,jobs=M*2*4*3,controls=2,seed=43702),'seal437b.json')
    doc = dict(seal=seal,**tally(rows))
    require(hashes==[digest(r) for r in rows])
    with (HERE/'results437b.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    print(doc['clock'])


if __name__=='__main__':
    main()
