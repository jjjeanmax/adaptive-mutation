"""Assess successive nonblocking checks before work ends. Late audits never earn credit."""
from base64 import b64decode
from collections import defaultdict, Counter
from pathlib import Path
import json
import sys
import zlib

import live266c as trial
import score265d as prior
from score264 import t, a, HERE, check, MODES, earlier, run, reference, groups, strata, bounds

DEST = HERE/'score266c.json'
LOCK = '44c1af13f568f3d30ee0f6fee1b10ddf604086e282e8d303e52ba9981a4d8bf0'
FIELDS = ('correct','eligible','on_time','strict','shared_old','shared_now')


def read():
    check(a.c.digest(trial.DEST)==LOCK and prior.LOCK==trial.LAST)
    data = json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==trial.pins() and data['original_delivery'] is data['corporate'] is None)
    check(data['binary']==prior.read()['binary'])
    return data


def batches():
    records = read()['runs']
    for i,mode,size,old,_,deadlines in prior.batches():
        key = f'{i}/{mode}/{size}'
        current = list(trial.unpack(records.pop(key)))
        limits = []
        for x,y,p in zip(old,current,deadlines,strict=True):
            check(x[-4]==y[-4] and y[-5]*4==size)
            limits.append(min(p,*x[:4]))
        yield i,mode,size,current,old,limits
    check(not records)


def evaluate(row,old,prior_end,q):
    a1,a2,l,r,pos,arrive,probe,ready,issue,apply,end,sent,received,use,done,back,tries,spent,count,mask,here,chosen,hit = row
    truth = 1<<q
    eligible = hit and arrive<done<min(ready,run.LIMIT) and issue<received and chosen==truth
    boundary = min(a1,a2,l,r,ready,run.LIMIT)
    tight = min(boundary,prior_end)
    common = min(tight,old[7])
    start = max(arrive,old[5])
    previous = old[-1] and old[-2]==truth and old[8]<old[12] and start<old[14]<common
    now = eligible and start<done<common
    return dict(n=1,excluded=int(not mask&truth),accepted_excluded=int(not chosen&truth),
                correct=int(mask==truth),present=hit,missed=1-hit,
                eligible=int(eligible),on_time=int(eligible and done<boundary),
                strict=int(eligible and done<tight),shared_old=int(previous),shared_now=int(now),
                gain=int(now and not previous),loss=int(previous and not now),
                work_before=int(mask==truth and arrive<tight),
                issue_before=int(mask==truth and issue<tight),
                both_before=int(mask==truth and max(issue,arrive)<tight),
                early_right=int(tries==1 and eligible and done<tight),
                inside_right=int(tries>1 and eligible and done<tight),
                late_correct=int(not hit and mask==truth),
                slower_than_all=int(ready>max(a1,a2,l,r)),
                first_hit=int(hit and tries==1),later_hit=int(hit and tries>1),
                attempts=tries,checks_late=int(probe>=boundary),received_tie=int(hit and issue==received))


def passed(runs):
    full = [line for line in runs if all(part['n'] for part in line)]
    check(len(full)==4)
    return {f:sum(all(5*r[f]>=4*r['n'] and 20*max(r['excluded'],r['accepted_excluded'])<=r['n']
                      for r in line) for line in full) for f in FIELDS}


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    attempts = defaultdict(Counter)
    delays = defaultdict(lambda:defaultdict(list))
    paired = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    runs = defaultdict(list)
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
                for part,(cpu,wall) in zip(('before','before_blocks','active','after_blocks','after'),
                                           readings,strict=True):
                    check(cpu>=0 and wall>0)
                    elapsed[key][part].update(cpu_ns=cpu,wall_ns=wall)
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
                    attempts[key][str(r[16])] += 1
                    timing = dict(before=r[0],after=r[1],block_before=r[2],block_after=r[3],
                                  arrive=r[5],probe=r[6],ready=r[7],issue=r[8],
                                  check_cost=r[17],active=r[7]-r[5],recorded=r[14],
                                  excess=r[7]-max(r[:4]),cut=min(p,*r[:4],r[7],run.LIMIT))
                    for metric,x in timing.items():
                        delays[key][metric].append(x)
                for (q,_,_),(left,right) in strata(refs,'inside').items():
                    if left and right:
                        for field in FIELDS:
                            stats = bounds(*([bool(values[j][field]) for j in side]
                                             for side in (left,right)))
                            for tag in ('all',f'q{q}'):
                                paired[key][tag][field].update(stats)
                runs[key].append(pieces)
    check(next(inputs,None) is None and not usage)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'])==(6088,93))
        check(paired[k]['all']['correct']['pairs']==524)
        for v in c.values():
            check(v['strict']==v['early_right']+v['inside_right']<=v['both_before'])
            check(v['shared_now']<=v['strict']<=v['on_time']<=v['eligible']<=v['correct'])
            check(v['shared_now']==v['shared_old']+v['gain']-v['loss'])
    return dict(calls=calls,pairs=paired,attempts=attempts,usage=elapsed,fields=FIELDS,runs=runs,
                full_pass={k:passed(v) for k,v in runs.items()},
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                seal=LOCK,scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
