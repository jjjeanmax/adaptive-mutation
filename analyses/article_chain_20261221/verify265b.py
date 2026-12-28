"""Cross-check sealed timing tables with a separate SQL query."""
from base64 import b64decode
from pathlib import Path
import json
import sqlite3
import struct
import sys
import zlib

import score264 as first
import score264b as second
import score265 as third
import score265b as fourth
from score264 import t, a, HERE, check, MODES, SIZES, earlier, reference


def audit(root):
    db = sqlite3.connect(':memory:')
    db.execute('create table observed (variant, mode, run, phase, mask, leftm, rightm, '
               'cut, strict, leftend, rightend, received, pos, arrival, ready)')
    data = {}
    masks = json.loads(t.DEST.read_bytes())['records']
    old = iter(earlier.evidence())
    for module,file in ((first,first.run.DEST),(second,second.candidate.DEST),(third,third.candidate.DEST),(fourth,fourth.trial.DEST)):
        check(a.c.digest(file)==module.LOCK)
        data[module] = json.loads(zlib.decompress(b64decode(file.read_bytes())))['runs']
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        for mode in MODES:
            expected = t.unpack(masks[f'{i}/{mode}'])
            for size in SIZES:
                ii,name,k,c,b = next(old)
                check((ii,name,k)==(i,mode.partition('/')[0],size))
                tag = f'{mode}/{size}'
                prior = [min(u[1],u[2],v[1],v[2]) for u,v in zip(c,b,strict=True)]
                for module in (first,second,third,fourth):
                    length,digest,raw = data[module].pop(f'{i}/{tag}')
                    stream = b64decode(raw,validate=True)
                    check(a.pin(stream)==digest and length==len(refs))
                    for pos,(row,r,exp) in enumerate(zip(struct.iter_unpack('<11Q3B',stream),
                                                         refs,expected,strict=True)):
                        x,y,arrived,ready,issued,use,end,recv,use2,end2,back,mask,lm,rm = row
                        check(issued<=use<=end<=recv<=use2<=end2<=back and arrived<=ready)
                        check(exp[4]==mask)
                        limit = min(x,y,ready,250000000)
                        db.execute('insert into observed values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                                   (module.__name__,tag,i,r[3],mask,lm,rm,limit,
                                    min(limit,prior[pos]),end,end2,recv,pos,arrived,ready))
                        prior[pos] = min(prior[pos],x,y)
    check(next(old,None) is None and not any(data.values()))
    query = """
    SELECT variant,mode,run,phase,count(*),sum((mask & (1<<phase))=0),
           sum(mask=(1<<phase)),sum(leftm=(1<<phase) AND leftend<cut),
           sum(rightm=(1<<phase) AND rightend<cut),
           sum(leftm=(1<<phase) AND leftend<strict),
           sum(rightm=(1<<phase) AND rightend<strict)
    FROM observed GROUP BY variant,mode,run,phase"""
    reports = {m.__name__:json.loads(m.DEST.read_bytes()) for m in data}
    rows = 0
    for v,m,i,q,*counts in db.execute(query):
        check(counts==reports[v]['runs'][m][i][q])
        rows += counts[0]
    check(rows==97408)
    for (name,doc) in reports.items():
        for tag,runs in doc['runs'].items():
            check(sum(r[0] for series in runs for r in series)==6088)
            for j,metric in enumerate(doc['fields'][2:],2):
                count = sum(all(n[0] and 100*n[j]>=80*n[0] and 100*n[1]<=5*n[0]
                                for n in series) for series in runs)
                check(count==doc['full_pass'][tag][metric])
    extra = """
    SELECT a.mode,a.run,a.phase,count(*),
    SUM(a.rightend<MIN(b.strict,a.ready) AND a.rightm=(1<<a.phase)),
    SUM(b.rightend<MIN(b.strict,a.ready) AND b.rightm=(1<<b.phase)),
    SUM(b.arrival<b.rightend AND b.rightend<b.cut AND b.rightm=(1<<b.phase)),
    SUM(b.arrival<b.rightend AND b.rightend<b.strict AND b.rightm=(1<<b.phase)),
    SUM(b.arrival<b.rightend AND b.rightend<MIN(b.strict,a.ready) AND b.rightm=(1<<b.phase))
    FROM observed AS a JOIN observed AS b ON a.run=b.run AND a.mode=b.mode
    AND a.pos=b.pos AND a.phase=b.phase
    WHERE a.variant='score265' AND b.variant='score265b'
    GROUP BY a.mode,a.run,a.phase"""
    extra_n = 0
    for m,i,q,n,*vals in db.execute(extra):
        table = reports['score265b']['paired'][m]['details'][i][q]
        check(table['n']==n and vals==[table[f] for f in fourth.FIELDS])
        extra_n += n
    check(extra_n==24352)
    db.close()
    print('SQL verified',rows,'records, four variants and both consumer paths')


if __name__ == '__main__':
    audit(Path(sys.argv[1]))
