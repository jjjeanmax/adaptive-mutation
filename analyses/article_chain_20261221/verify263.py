"""Independent SQL tally of frozen applications. No estimator imports."""
from pathlib import Path
import hashlib
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('Mismatch in 263 independent tally')


def audit(root):
    db = sqlite3.connect(':memory:')
    db.executescript('''
        CREATE TABLE ref (id TEXT PRIMARY KEY, label TEXT, grp TEXT, track TEXT);
        CREATE TABLE forecast(id TEXT PRIMARY KEY, code TEXT);
        CREATE TABLE runs (id INTEGER PRIMARY KEY, a TEXT, b TEXT, mode TEXT,
            policy TEXT, finish INTEGER, UNIQUE(a,b,mode,policy));
        CREATE TABLE message (run INTEGER, revision INTEGER, lane TEXT, answer TEXT,
            issued INTEGER, received INTEGER, stored INTEGER);
        CREATE TABLE decisions (run INTEGER, cut INTEGER, used INTEGER, answer TEXT,
            dx TEXT, mask INTEGER);
    ''')
    for line in (root/'test.jsonl').read_bytes().splitlines():
        case = json.loads(line)
        token = hashlib.sha256(case['input'].encode()).hexdigest()
        source = case['label']
        check(source in ('ALLOW','BLOCK'))
        db.execute('INSERT INTO ref VALUES(?,?,?,?)',
                   (token,source,case['group_id'],case['track']))
    for suffix in ('','b','c'):
        db.execute('DELETE FROM forecast')
        pred = read('forecasts263'+suffix+'.json')
        k = pred['arms'].index('current' if not suffix else 'resolved')
        db.executemany('INSERT INTO forecast VALUES (?,?)',
                       [(token,values[k]) for token,values in pred['rows']])
        n,correct,lost = db.execute('''
            SELECT COUNT(*), SUM((code IN ('consistent','present') AND label='ALLOW') OR
            (code IN ('conflict','absent') AND label='BLOCK')), SUM(code='unknown')
            FROM ref JOIN forecast USING(id)''').fetchone()
        doc = read('score263'+suffix+'.json')
        result = doc['counts']['all/resolved'] if suffix else doc['full']['methods']['current']
        check((n,correct,lost)==(160 if not suffix else 1215,result['correct'],result['unknown']))
        g,whole = db.execute('''
            SELECT COUNT(*),SUM(good) FROM
              (SELECT grp,MIN((code IN ('consistent','present') AND label='ALLOW') OR
                 (code IN ('conflict','absent') AND label='BLOCK')) AS good
               FROM ref JOIN forecast USING(id) GROUP BY grp HAVING COUNT(DISTINCT label)>1)'''
        ).fetchone()
        expected = doc['counts']['contrasts/resolved'] if suffix else result
        check(g==(40 if not suffix else 22) and whole==expected.get('whole',0))
    data = read('timing263d.json')
    for i,(a,b,mode,policy,_,records,uses,end,total) in enumerate(data['rows']):
        db.execute('INSERT INTO runs VALUES (?,?,?,?,?,?)',(i,a,b,mode,policy,end))
        for packet,received in records:
            if packet:
                rev,lane,answer,_,issued,stored = packet
                db.execute('INSERT INTO message VALUES (?,?,?,?,?,?,?)',
                           (i,rev,lane,answer,issued,received,stored))
        for u in uses:
            db.execute('INSERT INTO decisions VALUES (?,?,?,?,?,?)',[i]+u)
    check(db.execute('SELECT COUNT(*) FROM runs').fetchone()==(1032,))
    check(db.execute('''
        SELECT COUNT(*) FROM decisions d WHERE answer!='unknown' AND NOT EXISTS
        (SELECT 1 FROM message m WHERE d.run=m.run AND m.revision=2 AND m.lane='work'
        AND m.issued<=m.received AND m.received<=d.cut AND d.cut<=d.used AND m.stored=1
        AND m.answer=d.answer)''').fetchone()==(0,))
    db.executescript('''
        CREATE VIEW ordered AS
        SELECT r.id,r.mode,r.policy,r.a,r.b,ra.label<>rb.label AS changed,r.finish,
          MIN(r.finish,s.finish,250000000) AS bound,
          MIN(CASE WHEN (rb.label='ALLOW' AND d.answer='present') OR
                        (rb.label='BLOCK' AND d.answer='absent') THEN d.used END) AS valid,
          MAX(CASE WHEN (rb.label='ALLOW' AND d.answer='absent') OR
                        (rb.label='BLOCK' AND d.answer='present') THEN 1 ELSE 0 END) AS wrong
        FROM runs r JOIN runs s ON r.a=s.a AND r.b=s.b AND r.mode=s.mode AND r.policy<>s.policy
        JOIN ref ra ON ra.id=r.a JOIN ref rb ON rb.id=r.b JOIN decisions d ON d.run=r.id
        GROUP BY r.id;
    ''')
    result = {}
    original = read('score263d.json')
    for part,cond in (('all','1'),('change','changed'),('unchanged','NOT changed')):
        rows = db.execute('''
           SELECT mode,policy,COUNT(*),COUNT(valid),SUM(wrong),
             SUM(CASE WHEN valid<MIN(finish,250000000) THEN 1 ELSE 0 END),
             SUM(CASE WHEN valid<bound THEN 1 ELSE 0 END)
           FROM ordered WHERE '''+cond+' GROUP BY mode,policy').fetchall()
        check(len(rows)==12)
        for mode,policy,n,correct,wrong,timely,paired in rows:
            key = '/'.join((mode,part,policy))
            baseline = original['totals'][key]
            check([n,correct,wrong,timely]==[baseline[k] for k in ('n','correct','wrong','timely')])
            result[key] = paired
    check(sum(v for k,v in result.items() if k.endswith('/change/immediate'))>0)
    transitions = {}
    for mode,hits,gains,losses,neither in db.execute('''
         WITH pairs AS (
           SELECT a.mode,COALESCE(a.valid<a.bound,0) AS old,COALESCE(b.valid<b.bound,0) AS new
           FROM ordered a JOIN ordered b ON a.a=b.a AND a.b=b.b AND a.mode=b.mode
           WHERE a.policy='batch' AND b.policy='immediate' AND a.changed)
         SELECT mode,SUM(old AND new),SUM(NOT old AND new),SUM(old AND NOT new),
                SUM(NOT old AND NOT new) FROM pairs GROUP BY mode'''):
        check(hits+gains+losses+neither==44)
        transitions[mode]=[hits,gains,losses,neither]
    db.close()
    return dict(common_end=result,change_pairs=transitions)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    data = audit(Path(sys.argv[1]))
    path = HERE/'verify263.json'
    if len(sys.argv)==3:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    check(read('verify263.json')==data)
    print(data['change_pairs'])
