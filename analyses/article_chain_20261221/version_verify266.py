"""Cross-check version comparisons with an exact code join and time ranges in SQLite."""
from collections import Counter
import csv
from io import StringIO
import json
from pathlib import Path
import sqlite3
import sys

import version_capture266 as t
from version_score266 import DEST,LOCK,check,a


def audit(folder):
    check(a.c.digest(t.DEST)==LOCK)
    db = sqlite3.connect(':memory:')
    db.executescript("""
    CREATE TABLE pages(id TEXT PRIMARY KEY,cohort TEXT,url TEXT UNIQUE,old TEXT,new TEXT,
                       first0 REAL,first1 REAL,start REAL,stop REAL,body TEXT,author TEXT);
    CREATE TABLE codes(id TEXT, v INT, token TEXT UNIQUE, PRIMARY KEY(id,v));
    CREATE TABLE deliveries(url TEXT, stamp REAL, tag TEXT, spent REAL);
    CREATE INDEX by_url ON deliveries(url,stamp);
    """)
    for g in ('s1','s2','s3','b1','b2','b3'):
        source = json.loads(t.records(folder,f'correction-{g}.state.json'))
        for p in source['pages']:
            w,r = p['warm'],p['reasks'][0]
            if r['status']!='done':
                check(p['status']=='void')
                continue
            check(w['done_unix']<p['flip_unix']<r['sent_unix'])
            db.execute("INSERT INTO pages VALUES(?,?,?,?,?,?,?,?,?,?,?)",(
                p['page_id'],g,p['url'],p['etag_a'],p['etag_b'],w['sent_unix'],w['done_unix'],
                r['sent_unix'],r['done_unix'],r.get('answer',''),r['version']))
    for c in csv.DictReader(StringIO(t.records(folder,'page-codes.csv').decode())):
        if c['depth']=='50' and '-cv-' in c['page_id']:
            db.execute("INSERT INTO codes VALUES(?,?,?)",(c['page_id'],c['version'],c['code']))
    for fn in ('probe.jsonl','probe-vps.jsonl'):
        for line in t.records(folder,fn).splitlines():
            e = json.loads(line)
            if '/correction/' in e['url'] and e['method']=='GET' and e['status_code']==200 and e['bytes_sent']>0:
                db.execute("INSERT INTO deliveries VALUES(?,?,?,?)",(
                    e['url'],e['ts_unix'],e['etag_sent'],e['elapsed_s']))
    summary = json.loads(DEST.read_bytes())
    db.execute("""CREATE VIEW scored AS
        SELECT p.*, (instr(body,a.token)>0)+2*(instr(body,b.token)>0) y
        FROM pages p JOIN codes a ON p.id=a.id AND a.v=1
                     JOIN codes b ON p.id=b.id AND b.v=2""")
    check(db.execute("SELECT COUNT(*) FROM scored").fetchone()==(320,))
    check(db.execute("""SELECT count(*) FROM scored
                     WHERE y!=CASE author WHEN 'A' THEN 1 WHEN 'B' THEN 2 ELSE 0 END""").fetchone()==(0,))
    check(db.execute("""SELECT count(*) FROM scored p WHERE NOT EXISTS(
                      SELECT 1 FROM deliveries d WHERE d.url=p.url AND d.tag=p.old
                      AND d.stamp>first0 AND d.stamp<first1)""").fetchone()==(0,))
    for period,condition in (('full','stamp>start AND stamp<stop'),
                             ('early','stamp>start AND stamp<min(stop,start+0.25)'),
                             ('margin','stamp>start+1 AND stamp<stop-1'),
                             ('interior','stamp-spent>start AND stamp+spent<stop')):
        result = db.execute(f"""SELECT cohort, y, count(d.tag), count(distinct d.tag),
               sum(d.tag=p.old), sum(d.tag=p.new) FROM scored p
               LEFT JOIN deliveries d ON d.url=p.url AND {condition} GROUP BY p.id""").fetchall()
        check(len(result)==320)
        for group in ('main','earlier','all'):
            visible = Counter()
            strata = Counter()
            for cohort,y,count,sides,old,new in result:
                if group!='all' and (cohort in ('b2','b3'))!=(group=='main'):
                    continue
                check(not old and (not count or count==new and sides==1))
                visible[f'{2 if count else 0}/{y}'] += 1
                if y in (1,2):
                    strata[f'1/{2 if count else 0}/{min(2,count)}/{y}'] += 1
            if period=='interior':
                print('additional symmetric duration check',group,dict(sorted(visible.items())))
                continue
            target = summary['groups'][group]['50/'+period]
            check(visible=={k:v for k,v in target['observed'].items() if k!='no_window'})
            check(strata==target['visibility'])
    db.close()
    print('SQL confirmed 320 answers, first deliveries and the three window comparisons')


if __name__=='__main__':
    audit(Path(sys.argv[1]))
