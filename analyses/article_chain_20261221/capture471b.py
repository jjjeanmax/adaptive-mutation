"""Paired in-memory calculations with or without a valid replacement input.

Only anonymous integers are used. SQLite materializes actual receiver results
after the decision. No networking, file-backed database, or actuator.
"""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture471 import setup, require, commit, seal_digest, load, Return
from phase_substitute471b import SOURCES, estimate, available

ARMS = ('open', 'base', 'pooled', 'operation', 'switch', 'direct', 'snapshot',
        'current', 'gated')
MODES = ('stable', 'missing', 'changed', 'late')
HISTORIES = ('GDOCCHJ', 'GDOCCHJHJ', 'GDOOCCHJH', 'GOCLHJ')
LIMIT = 250_000_000


def database():
    db = sqlite3.connect(':memory:')
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE inventory(lv INTEGER, cv INTEGER, av INTEGER,
                               old INTEGER, duplicate INTEGER, factor INTEGER);
        CREATE TABLE fresh(n INTEGER);
        CREATE TABLE decision(hold INTEGER);
        CREATE TABLE recipient(kind INTEGER);
        CREATE TABLE registered(kind INTEGER, result INTEGER);
        CREATE TABLE receipt(source TEXT, total INTEGER, extra INTEGER);
        CREATE VIEW old_result AS
          SELECT CASE WHEN lv=2 THEN 'old'
                      WHEN cv=2 AND av=2 THEN 'copy' END AS source,
                 CASE WHEN lv=2 THEN old
                      WHEN cv=2 AND av=2 THEN duplicate * factor END AS amount
          FROM inventory;
        CREATE VIEW observed AS SELECT lv,cv,av FROM inventory;
        CREATE TRIGGER consume AFTER INSERT ON decision BEGIN
          INSERT INTO receipt
          SELECT coalesce(source,CASE WHEN n IS NOT NULL THEN 'fresh' END),
                 coalesce(amount,n)+7, n
          FROM old_result LEFT JOIN fresh ON true;
          INSERT INTO registered SELECT kind, n+11 FROM recipient CROSS JOIN fresh
                                 WHERE kind IN (1,5);
        END;
    """)
    return db


def train_state(model, support, history, notice, arm):
    rule = 'pooled' if arm == 'gated' else arm
    if rule not in Return.MODES:
        return None
    state = Return(model, support, rule)
    for i, x in enumerate(history):
        state.begin(x)
        state.finish(None, notice=notice and i == len(history)-1)
    return state


def observe(db, mode):
    versions = db.execute('SELECT * FROM observed').fetchone()
    checks = dict(zip(SOURCES, (v == 2 for v in versions), strict=True))
    if mode == 'missing':
        checks['local'] = None
    if mode == 'late':
        checks['adapter'] = None
    return checks


def predict(db, state, op, arm, saved, mode):
    if arm == 'open':
        return 63
    if arm in ('base','pooled','operation','switch'):
        return state.begin(op)
    if arm == 'snapshot':
        return estimate(op, available(saved))
    checks = observe(db, mode)
    if arm == 'direct':
        # Explicit comparison at the same information as the phase rule.
        a, b, c = checks.values()
        if a is True or (b is True and c is True):
            return 32 if op == 'R' else 2
        if a is False and (b is False or c is False):
            return 1
        return 33 if op == 'R' else 3
    mask = estimate(op, available(checks))
    if arm == 'gated':
        other = state.begin(op)
        return mask if mask == other else mask | other
    require(arm == 'current')
    return mask


def single(db, model, support, cell, arm, value, role):
    history, op, notice, initial, mode = cell
    state = train_state(model, support, history, notice, arm)
    for table in ('inventory','fresh','decision','receipt','registered','recipient'):
        db.execute('DELETE FROM '+table)
    db.execute('INSERT INTO recipient VALUES (?)',(role,))
    db.execute('INSERT INTO inventory VALUES (?,?,?,?,?,?)',
               (*[1+v for v in initial], value, value//2, 2))
    saved = observe(db, mode) if arm == 'snapshot' else None
    start = now()
    db.execute('UPDATE inventory SET lv=CASE WHEN ? THEN 3-lv ELSE lv END',
               (mode=='changed',))
    mask = predict(db,state,op,arm,saved,mode)
    hold = mask in (2,32)
    issued = now()-start
    # The control read starts here even when a different policy withholds it.
    read = now()-start
    if not hold:
        db.execute('INSERT INTO fresh VALUES (?)',(value,))
    db.execute('INSERT INTO decision VALUES (?)',(hold,))
    end = now()-start
    source, total, extra = db.execute('SELECT * FROM receipt').fetchone()
    require(source in (None,'old','copy','fresh') and total in (None,value+7))
    require(extra in (None,value) and hold == (extra is None))
    require(0 <= issued <= read <= end)
    record = db.execute('SELECT kind,result FROM registered').fetchall()
    require(record in ([],[(role,value+11)]))
    return (mask,source,total,extra), (issued,read,end),record


def capture(smoke):
    model, support = setup()
    db = database()
    rng = Random(471002)
    cells = list(product(HISTORIES,'CDXR',(False,True),
                         list(product((False,True),repeat=3)),MODES))
    rng.shuffle(cells)
    records, pins, clocks = [], [], []
    try:
        for index, cell in enumerate(cells[:2] if smoke else cells):
            value = (index+1)*2
            labels = [0,5 if cell[1]=='R' else 1]
            rng.shuffle(labels)
            order = list(product(range(2), ARMS))
            rng.shuffle(order)
            sinks = [{},{}]
            responses, times = [{},{}], [{},{}]
            for i,arm in order:
                answers, t, sinks[i][arm] = single(db, model, support, cell, arm, value, labels[i])
                responses[i][arm] = answers
                times[i][arm] = t
            require(responses[0] == responses[1])
            row = (cell,labels,order,responses,value,sinks)
            pins.append(seal_digest(row))
            clocks.append(seal_digest(times))
            records.append((row,times))
    finally:
        db.close()
    return records,pins,clocks


def score(records, pins, clocks):
    rows, time_rows = defaultdict(Counter),defaultdict(Counter)
    for (row,times),pin,clock in zip(records,pins,clocks,strict=True):
        require(seal_digest(row)==pin and seal_digest(times)==clock)
        (history,op,notice,initial,mode),labels,_,responses,value,sinks = row
        for role,answers,t,sink in zip(labels,responses,times,sinks,strict=True):
            control = t['open'][1]
            reference = answers['open'][1]
            require(reference in ('old','copy','fresh'))
            usable = reference != 'fresh'
            require(answers['direct']==answers['current'])
            for arm,(mask,source,total,extra) in answers.items():
                key = f'{mode}/{arm}/{role}'
                h = mask == (1 << role)
                issued, read, end = t[arm]
                timely = issued <= LIMIT
                margin = issued < control and issued < read
                done = sink[arm]==[(role,value+11)]
                require(done == (role!=0 and extra is not None))
                rows[key].update(secondary=int(done),n=1,h=int(h),e=int(not mask & (1<<role)),
                                 usable=int(usable),old=int(source=='old'),
                                 copy=int(source=='copy'),routine=int(total==value+7),
                                 fresh=int(source=='fresh'),received=int(extra==value),
                                 lost=int(total is None),hold=int(extra is None),
                                 safe=int(extra is None and total==value+7))
                time_rows[key].update(timely=int(timely),h250=int(h and timely),
                                      early=int(margin and timely),
                                      strict=int(h and margin and timely),
                                      finished=int(end <= LIMIT))
    return dict(rows=rows,time=time_rows)


def audit(doc):
    for k, r in doc['rows'].items():
        t = doc['time'][k]
        require(r['n']==r['received']+r['hold']==r['lost']+r['routine'])
        require(r['routine']==r['old']+r['copy']+r['fresh'])
        require(0<=t['strict']<=t['h250']<=r['h']<=r['n']-r['e'])
        require(t['strict']<=t['early']<=t['timely']<=r['n'])
        require(r['usable']==r['old']+r['copy'] and r['hold']==r['safe']+r['lost'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    mode = sys.argv[1]
    result = HERE/'results471b.json'
    if mode == '--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal471b.json'))
        audit(saved)
        return
    create, smoke = mode=='--collect', mode=='--smoke'
    if create:
        require(not result.exists() and not (HERE/'seal471b.json').exists())
    records,pins,clocks = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(clock=seal_digest(clocks),arms=list(ARMS),modes=list(MODES),
                    sqlite=sqlite3.sqlite_version,python=sys.version.split()[0])
        seal = commit(pins,meta,'seal471b.json') if create else load('seal471b.json')
        require(seal['blocks']==len(pins)==1024 and seal['observations']==seal_digest(pins))
        require(seal['arms']==list(ARMS) and seal['modes']==list(MODES))
    doc = dict(seal=seal,**score(records,pins,clocks))
    audit(doc)
    if smoke:
        print('Two technical pairs passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    require(saved['seal']==seal and saved['rows']==doc['rows'])
    print('All logical outputs and receipts match. Timing is not replayable.')


if __name__ == '__main__':
    main()
