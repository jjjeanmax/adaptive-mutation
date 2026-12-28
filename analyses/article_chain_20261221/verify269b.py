"""Separate extraction of clocks and SQL scoring of the in-work checkpoint."""
from collections import defaultdict
import json
import sqlite3
import struct
import sys
import zlib
from base64 import b64decode
from pathlib import Path

import score269b as new
from score264 import t, a, HERE, check, MODES, SIZES, earlier, reference


def audit(root):
    db = sqlite3.connect(':memory:')
    db.execute('create table events(tag,i,q,y,mask,pick,prev,issued,receipt,hit,start,stop,'
               'used,deadline,strict,common,latest,prevuse)')
    streams = []
    for name in ('264','264b','265','265b','265c','265d','266c','268a','269b'):
        p = HERE/f'records{name}.zb64'
        check(a.c.digest(p)==json.loads((HERE/f'score{name}.json').read_bytes())['seal'])
        streams.append(json.loads(zlib.decompress(b64decode(p.read_bytes())))['runs'])
    sources = iter(earlier.evidence())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        for mode in MODES:
            for size in SIZES:
                ii,name,k,c,b = next(sources)
                check((ii,name,k)==(i,mode.partition('/')[0],size))
                tag = f'{mode}/{size}'
                rows = []
                for j,source in enumerate(streams):
                    n,digest,raw = source.pop(f'{i}/{tag}')
                    data = b64decode(raw,validate=True)
                    check(a.pin(data)==digest and n==len(refs))
                    rows.append(struct.iter_unpack('<19Q4B' if j>=5 else '<14Q4B' if j==4 else '<11Q3B',data))
                for pos,(r,b1,c1,v,w,t1,s,u,d,z,b2,x) in enumerate(zip(refs,b,c,*rows,strict=True),1):
                    c2,d2,l,h,index,start,probe,stop,issue,apply,end,sent,got,use,done,back,nprobe,spent,total,mask,here,pick,hit = x
                    check(total*4==size and 1<=nprobe<=total//128+1 and spent<=stop-start)
                    check(pos==index and mask==b2[-4]==z[-4]==d[-4]==u[-4]==s[-3]==v[-3]==w[-3]==t1[-3])
                    check(start<=probe<=use<=done<=stop<=back and issue<=got<=back and issue<=sent<=apply<=end<=back)
                    check((probe<=got<=use if hit else stop<=got and pick==63))
                    cut = min(c2,d2,l,h,stop,250000000)
                    strict = min(cut,*b1[1:3],*c1[1:3],*v[:2],*w[:2],*t1[:2],*s[:2],*u[:2],*d[:4],*z[:4],*b2[:4])
                    db.execute('insert into events values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                               (tag,i,r[3],1<<r[3],mask,pick,b2[-2],issue,got,hit,start,stop,
                                done,cut,strict,min(strict,b2[7]),max(b2[5],start),
                                b2[14] if b2[-1] and b2[8]<b2[12] else 0))
    check(not any(streams) and next(sources,None) is None)
    doc = json.loads(new.DEST.read_bytes())
    db.execute("create view scored as select *,hit AND issued<receipt AND start<used "
               "AND used<stop AND used<250000000 AND pick=y as ok from events")
    query = """
    SELECT tag,i,q,count(*),sum((mask&y)=0),sum((pick&y)=0),sum(mask=y),sum(ok),
           sum(ok AND used<deadline),sum(ok AND used<strict),
           sum(prev=y AND latest<prevuse AND prevuse<common),
           sum(ok AND latest<used AND used<common)
    FROM scored GROUP BY tag,i,q"""
    passing = defaultdict(list)
    count = 0
    for tag,i,q,n,miss,late,*totals in db.execute(query):
        cell = doc['runs'][tag][i][q]
        check((cell['n'],cell['excluded'],cell['accepted_excluded'])==(n,miss,late))
        check(totals==[cell[k] for k in new.FIELDS])
        passing[tag,i].append([v >= (4*n+4)//5 and max(miss,late)<=n//20 for v in totals])
        count += n
    for tag in doc['full_pass']:
        complete = [p for (group,i),p in passing.items() if group==tag and len(p)==6]
        check(len(complete)==4)
        for j,key in enumerate(new.FIELDS):
            check(doc['full_pass'][tag][key]==sum(all(c[j] for c in run) for run in complete))
    db.close()
    check(count==24352)
    print('SQL verified',count,'individual checks plus paired controls and all full-run gates')


if __name__ == '__main__':
    audit(Path(sys.argv[1]))
