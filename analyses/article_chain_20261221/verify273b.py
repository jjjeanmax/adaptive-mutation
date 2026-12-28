"""Independent clock decoder and SQL recount for 273B, including first responses."""
from base64 import b64decode
from collections import defaultdict
import json
from pathlib import Path
import sqlite3
import struct
import sys
import zlib
from verify272c import archive,unpack

from score264 import a, HERE, check, MODES, SIZES, earlier, reference

SERIES = ('264','264b','265','265b','265c','265d','266c','268a','269b','270b','270d','272b','273b')
FIELDS = ('correct','eligible','on_time','strict','shared_old','shared_now')
LIMIT = 250_000_000


def decode(source,key,layout,count):
    n,digest,raw = source.pop(key)
    data = b64decode(raw,validate=True)
    check(a.pin(data)==digest and n==count and len(data)==n*struct.calcsize(layout))
    return struct.iter_unpack(layout,data)


def read():
    streams = []
    for name in SERIES:
        p = HERE/f'records{name}.zb64'
        doc = json.loads((HERE/f'score{name}.json').read_bytes())
        check(a.c.digest(p)==doc['seal'])
        payload = json.loads(zlib.decompress(b64decode(p.read_bytes().strip(),validate=True)))
        streams.append(payload['runs'])
    check(payload['corporate'] is payload['original_delivery'] is None)
    check(tuple(doc['fields'])==FIELDS)
    return streams,payload['new_telemetry'],doc


def ingest(db,root,streams,telemetry):
    db.execute("""CREATE TABLE events (
      tag,i,pos,q,y,mask,pick,prev,issued,receipt,hit,start,stop,done,deadline,
      tight,common,latest,prevuse,first,offered,poll,fallback,back,PRIMARY KEY(tag,i,pos))""")
    sources = iter(earlier.evidence())
    controls=archive("272c")["controls"]
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        for mode in MODES:
            for size in SIZES:
                ii,name,k,c,b = next(sources)
                check((ii,name,k)==(i,mode.partition('/')[0],size))
                tag = f'{mode}/{size}'
                key = f'{i}/{tag}'
                rows = [decode(s,key,'<11Q3B' if j<4 else '<14Q4B' if j==4 else '<19Q4B',len(refs))
                        for j,s in enumerate(streams)]
                clocks = decode(telemetry,key,'<QQqB',len(refs))
                limits=[unpack(segment,'<13Q3B',len(refs)) for segment in controls.pop(key)]
                check(len(limits)==4)
                seen = set()
                for pos,(r,b1,c1,aux,*allrows) in enumerate(zip(refs,b,c,clocks,*rows,strict=True),1):
                    prev,x = allrows[-2:]
                    c2,d2,l,h,index,start,probe,stop,issue,apply,end,sent,got,use,done,back,nprobe,spent,total,mask,here,pick,hit = x
                    marker,offered,poll,fallback = aux
                    check(pos==marker==index==prev[4] and min(c2,d2,l,h)>0)
                    check(0<=offered<=issue and poll<=start and fallback in (0,1))
                    check(not fallback or start-poll>=250_000)
                    check(total*4==size and 1<=nprobe<=total//128+1 and spent<=stop-start)
                    check(all(mask==v[-3 if j<4 else -4] for j,v in enumerate(allrows[:-1])))
                    check(1<=mask<=63 and hit in (0,1) and (hit or nprobe==total//128+1))
                    check(start<=probe<=use<=done<=stop<=back and issue<=got<=back and issue<=sent<=apply<=end<=back)
                    check(probe<=got<=use if hit else stop<=got)
                    check(here==(mask if apply<LIMIT else 63) and pick==(mask if hit and use<LIMIT else 63))
                    cut = min(c2,d2,l,h,stop,LIMIT)
                    older = (ns for j,v in enumerate(allrows[:-1]) for ns in v[:2 if j<=4 else 4])
                    extra=[next(series) for series in limits]
                    check(all(c[0]==pos and c[3]>0 and c[-2]==c[-3]==63 for c in extra))
                    tight = min(cut,*b1[1:3],*c1[1:3],*older,*(c[3] for c in extra))
                    first = r[2]=='agent' and r[7]>0 and not r[5] and r[7] not in seen
                    if first:
                        seen.add(r[7])
                    db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                               (tag,i,pos,r[3],1<<r[3],mask,pick,prev[-2],issue,got,hit,start,stop,
                                done,cut,tight,min(tight,prev[7]),max(prev[5],start),
                                prev[14] if prev[-1] and prev[8]<prev[12] else 0,
                                first,offered,poll,fallback,back))
    check(not controls and not any(streams) and not telemetry and next(sources,None) is None)


def reconcile(db,doc):
    db.execute("""CREATE VIEW scored AS SELECT *,hit AND issued<receipt AND start<done
                  AND done<stop AND done<250000000 AND pick=y AS ok FROM events""")
    sums = """count(*),sum((mask&y)=0),sum((pick&y)=0),sum(mask=y),sum(ok),
              sum(ok AND done<deadline),sum(ok AND done<tight),
              sum(prev=y AND latest<prevuse AND prevuse<common),
              sum(ok AND latest<done AND done<common)"""

    def compare(cell,row):
        check(tuple(cell[k] for k in ('n','excluded','accepted_excluded',*FIELDS))==row)

    passing = defaultdict(list)
    count = 0
    for tag,i,q,*total in db.execute('SELECT tag,i,q,'+sums+' FROM scored GROUP BY tag,i,q'):
        compare(doc['runs'][tag][i][q],tuple(total))
        n,miss,late,*totals = total
        passing[tag,i].append([5*v>=4*n and 20*max(miss,late)<=n for v in totals])
        count += n
    tags = {f'{mode}/{size}' for mode in MODES for size in SIZES}
    check(count==24352 and set(doc['full_pass'])==tags)
    for tag in tags:
        complete = [p for (group,i),p in passing.items() if group==tag and len(p)==6]
        check(len(complete)==4)
        for j,key in enumerate(FIELDS):
            check(doc['full_pass'][tag][key]==sum(all(c[j] for c in run) for run in complete))
        for sub,condition,n in [('all','1',6088),('first','first',93)]:
            row = db.execute('SELECT '+sums+' FROM scored WHERE tag=? AND '+condition,(tag,)).fetchone()
            check(row[0]==n)
            compare(doc['calls'][tag][sub],row)
        for q,*total in db.execute('SELECT q,'+sums+' FROM scored WHERE tag=? GROUP BY q',(tag,)):
            compare(doc['calls'][tag][f'q{q}'],tuple(total))

        counts = db.execute("""
            WITH ordered AS (
                SELECT fallback, start>100000 AS late,
                       lag(back-stop,1,0) OVER (PARTITION BY i ORDER BY pos)>=200000 AS slow
                FROM events WHERE tag=?
            )
            SELECT count(*),sum(fallback),sum(late),sum(late AND fallback),sum(slow),sum(late AND slow)
            FROM ordered""",(tag,)).fetchone()
        actual = doc['new_telemetry'][tag]['counts']
        check(tuple(actual[k] for k in ('n','fallback','late_arrive','late_after_fallback',
                                       'slow_previous','late_after_slow'))==counts)


def audit(root):
    streams,telemetry,doc = read()
    db = sqlite3.connect(':memory:')
    try:
        ingest(db,root,streams,telemetry)
        reconcile(db,doc)
    finally:
        db.close()
    print('SQL verified 24352 checks, polling clocks, shared windows, first responses and full-run gates')


if __name__ == '__main__':
    audit(Path(sys.argv[1]))
