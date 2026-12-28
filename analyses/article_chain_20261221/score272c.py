"""Audit task-bound registration by a separate reader on archived numerical work."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
import struct
import sys
import zlib

import live272c as trial
import score272b as previous
from score270b import (a, t, check, HERE, reference, MODES, groups, strata, bounds, earlier)
from phase_request_decision_counter import LIMIT, ALL

DEST = HERE/'score272c.json'
LOCK = '8a6940e77ee908aeb7fadc36003ccdf0e52f09c06b5804a41d46b918b4e02b03'
FIELDS = ('correct','active','on_time','strict','shared_now','shared_old')


def read():
    check(a.c.digest(trial.DEST)==LOCK and trial.LAST==previous.LOCK)
    data = json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==trial.pins() and data['original_delivery'] is data['corporate'] is None)
    old = previous.evaluator().read()
    check(data['binary']==old['binary'] and data['delivery']==old['delivery'])
    return data


def control(entry):
    n,digest,raw = entry
    data = b64decode(raw,validate=True)
    check(n>0 and len(data)==n*trial.CONTROL.size and digest==a.pin(data))
    for j,row in enumerate(trial.CONTROL.iter_unpack(data),1):
        trial.validate(row)
        check(row[0]==j and row[-3]==row[-2]==ALL)
        yield row


def batches():
    doc = read()
    for i,mode,size,old,_,deadlines in previous.evaluator().batches():
        key = f'{i}/{mode}/{size}'
        current = list(trial.unpack(doc['runs'].pop(key)))
        ctr = [control(x) for x in doc['controls'].pop(key)]
        check(len(ctr)==4)
        limits = []
        for x,y,p,*controls in zip(old,current,deadlines,*ctr,strict=True):
            check(x[-4]==y[-3] and x[4]==y[4] and y[:4]==tuple(c[3] for c in controls))
            limits.append(min(p,*x[:4]))
        yield i,mode,size,current,old,limits
    check(not doc['runs'] and not doc['controls'])


def evaluate(row,old,prior_end,q):
    c1,c2,l,r,pos,arrival,progress,ready,issue,sent,seen,got,test,use,done,read,back,mask,chosen,ended = row
    truth = 1<<q
    eligible = not ended and progress<use<=done<min(ready,LIMIT) and issue<got
    accepted = chosen if eligible else ALL
    active = eligible and accepted==truth
    boundary = min(c1,c2,l,r,ready,LIMIT)
    tight = min(boundary,prior_end)
    common = min(tight,old[7])
    start = max(progress,old[5])
    before = old[-1] and old[-2]==truth and old[8]<old[12] and start<old[13]<=old[14]<common
    now = active and start<use<=done<common
    return Counter(n=1,correct=int(mask==truth),active=int(active),
                   eligible=int(eligible),on_time=int(active and done<boundary),
                   strict=int(active and done<tight),shared_old=int(before),shared_now=int(now),
                   gain=int(now and not before),loss=int(before and not now),
                   shared_excluded_old=int(not old[-2]&truth),
                   excluded=int(not mask&truth),accepted_excluded=int(not chosen&truth),
                   active_excluded=int(not accepted&truth),
                   already_closed=ended,write_race=int(not ended and done>=ready),
                   after_completion=int(done>=ready),started_after_end=int(use>=ready),
                   issue_read_tie=int(issue==got),start_tie=int(progress==use),
                   late_read=int(got>=tight),late_record=int(got<tight<=done),
                   late_correct_read=int(mask==truth and got>=tight),
                   late_correct_record=int(mask==truth and got<tight<=done),
                   issued_before_progress=int(issue<progress),received_before_end=int(got<ready),
                   check_after_end=int(test>=ready),confirmed_late=int(progress>=tight))


def passes(cell,field):
    # For the predecessor compare errors of its own chosen outputs.
    miss = cell['shared_excluded_old' if field=='shared_old' else 'accepted_excluded']
    return bool(cell['n'] and 5*cell[field]>=4*cell['n'] and
                20*max(cell['excluded'],miss)<=cell['n'])


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    paired = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    runs = defaultdict(list)
    failed = defaultdict(list)
    usage = read()['usage']
    elapsed = defaultdict(lambda:defaultdict(Counter))
    inputs = iter(batches())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        _,first = groups(refs)
        for mode in MODES:
            for size in trial.SIZES:
                ii,mm,ss,rows,old,limits = next(inputs)
                check((ii,mm,ss)==(i,mode,size))
                key = f'{mode}/{size}'
                readings = usage.pop(f'{i}/{key}')
                for part,timing in zip(('before','before_blocks','active','after_blocks','after'),
                                           readings,strict=True):
                    for role,(cpu,wall) in zip(('worker','reader'),timing,strict=True):
                        check(cpu>=0 and wall>0)
                        elapsed[key][part+'/'+role].update(cpu_ns=cpu,wall_ns=wall)
                pieces = [Counter() for q in range(6)]
                values = []
                for j,(r,b,p,v) in enumerate(zip(rows,old,limits,refs,strict=True)):
                    q = v[3]
                    output = evaluate(r,b,p,q)
                    pieces[q].update(output)
                    values.append(output)
                    calls[key]['all'].update(output)
                    calls[key][f'q{q}'].update(output)
                    if j in first:
                        calls[key]['first'].update(output)
                    timing = dict(before=r[0],after=r[1],block_before=r[2],block_after=r[3],
                                  arrive=r[5],progress=r[6],ready=r[7],issue=r[8],sent=r[9],
                                  progress_read=r[10],receipt=r[11],test=r[12],use=r[13],
                                  recorded=r[14],read_end=r[15],back=r[16],receipt_to_done=r[14]-r[11],
                                  active=r[7]-r[5],from_issue=r[11]-r[8],
                                  excess=r[7]-max(r[:4]),cut=min(p,*r[:4],r[7],LIMIT))
                    for metric,x in timing.items():
                        delays[key][metric].append(x)
                for (q,_,_),(left,right) in strata(refs,'inside').items():
                    if left and right:
                        for field in FIELDS:
                            stats = bounds(*([bool(values[j][field]) for j in side]
                                             for side in (left,right)))
                            for tag in ('all',f'q{q}'):
                                paired[key][tag][field].update(stats)
                if all(pieces):
                    for q,c in enumerate(pieces):
                        if not passes(c,'strict'):
                            failed[key].append(dict(i=i,q=q,need=(4*c['n']+4)//5,**c))
                runs[key].append(pieces)
    check(next(inputs,None) is None and not usage)
    full_pass = {}
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'])==(6088,93))
        check(paired[k]['all']['correct']['pairs']==524)
        check(paired[k]['q3']['strict']['pairs']==3)
        for v in c.values():
            check(v['shared_now']<=v['strict']<=v['on_time']<=v['active']<=v['correct'])
            check(v['shared_now']==v['shared_old']+v['gain']-v['loss'])
            check(v['active_excluded']<=v['accepted_excluded']<=v['excluded'])
            check(v['after_completion']==v['already_closed']+v['write_race'])
        full = [line for line in runs[k] if all(line)]
        check(len(full)==4)
        full_pass[k]={f:sum(all(passes(cell,f) for cell in line) for line in full) for f in FIELDS}
        failed[k]
    return dict(calls=calls,pairs=paired,usage=elapsed,fields=FIELDS,runs=runs,
                full_pass=full_pass,shortfall=failed,
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                seal=LOCK,scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None,
                prior=previous.LOCK,earlier_method=a.c.digest(Path(previous.__file__)))

def verify_sql(root,result):
    """Second decoding and SQL predicates. Reuse reference binding and older limits."""
    db = sqlite3.connect(':memory:')
    try:
        db.execute("""CREATE TABLE log (
            tag,i,j,q,y,first,mask,pick,progress,ready,issued,got,stamp,done,
            closed,deadline,tight,PRIMARY KEY(tag,i,j))""")
        saved = read()['runs']
        older = iter(previous.evaluator().batches())
        for i,rec in enumerate(a.ARCH.m.source(root)):
            refs=reference(rec)
            for mode in MODES:
                for size in trial.SIZES:
                    ii,mm,ss,prior,_,limits=next(older)
                    key=f'{mode}/{size}'
                    n,digest,raw=saved.pop(f'{i}/{key}')
                    data=b64decode(raw,validate=True)
                    check((ii,mm,ss,n)==(i,mode,size,len(refs)) and a.pin(data)==digest)
                    seen=set()
                    clocks=struct.iter_unpack('<17Q3B',data)
                    for j,(r,row,old,p) in enumerate(zip(refs,clocks,prior,limits,strict=True),1):
                        l,h,b,d,idx,arr,prog,ready,issued,sent,opened,got,test,use,done,end,back,mask,pick,closed=row
                        check(idx==j and arr<=prog<=opened<=got<=test<=use<=done<=back)
                        check(prog<=ready<=end<=back and issued<=got and issued<=sent<=back)
                        check(test<=end<=use if closed else done<=end)
                        check(pick==(63 if closed or use>=250000000 else mask) and mask==old[-4])
                        first=r[2]=='agent' and r[7]>0 and not r[5] and r[7] not in seen
                        if first:
                            seen.add(r[7])
                        cut=min(l,h,b,d,ready,250000000)
                        tight=min(cut,p,*old[:4])
                        db.execute('INSERT INTO log VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (key,i,j,r[3],1<<r[3],first,mask,pick,prog,ready,issued,got,use,done,
                             closed,cut,tight))
        check(not saved and next(older,None) is None)
        db.execute("""CREATE VIEW scored AS SELECT *,closed=0 AND issued<got AND
                      progress<stamp AND stamp<=done AND done<ready AND done<250000000 AS ok
                      FROM log""")
        sums="""count(*),sum((mask&y)=0),sum((pick&y)=0),sum(ok AND (pick&y)=0),
                sum(mask=y),sum(ok AND pick=y),sum(ok AND pick=y AND done<deadline),
                sum(ok AND pick=y AND done<tight),sum(done>=ready),sum(closed),
                sum(closed=0 AND done>=ready)"""
        def compare(c,row):
            keys=('n','excluded','accepted_excluded','active_excluded','correct','active',
                  'on_time','strict','after_completion','already_closed','write_race')
            check(tuple(c[k] for k in keys)==tuple(row))
        passed=defaultdict(list)
        count=0
        for tag,i,q,*total in db.execute('SELECT tag,i,q,'+sums+' FROM scored GROUP BY tag,i,q'):
            count+=total[0]
            compare(result['runs'][tag][i][q],total)
            n,miss,applied=total[:3]
            passed[tag,i].append(tuple(5*value>=4*n and 20*max(miss,applied)<=n
                                       for value in total[4:8]))
        check(count==24352)
        for tag,group in result['calls'].items():
            for kind,where in [('all','1'),('first','first')]:
                compare(group[kind],db.execute('SELECT '+sums+' FROM scored WHERE tag=? AND '+where,
                                                (tag,)).fetchone())
            full=[rows for (name,i),rows in passed.items() if tag==name and len(rows)==6]
            check(len(full)==4)
            for j,name in enumerate(FIELDS[:4]):
                check(result['full_pass'][tag][name]==sum(all(c[j] for c in rows) for rows in full))
    finally:
        db.close()
    print('SQL verified 24352 registrations, first responses, expiry and strict deadlines')


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    result = score(root)
    verify_sql(root,result)
    print(t.verify_or_write(DEST,result,len(sys.argv)==3))
