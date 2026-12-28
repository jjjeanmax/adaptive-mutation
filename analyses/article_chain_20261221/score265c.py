"""Assess one nonblocking use before work ends. Late audits never earn credit."""
from base64 import b64decode
from collections import defaultdict, Counter
from pathlib import Path
import json
import sys
import zlib

import live265c as trial
import score265b as prior
from score264 import t, a, HERE, check, MODES, earlier, run, reference, groups, strata, bounds

DEST = HERE/'score265c.json'
LOCK = 'eba6cd0e0e5128ca497dbf9ea4435fc07ee9b4a518e11e91b2793e1f4011e12b'
FIELDS = ('correct','eligible','on_time','strict','shared_old','shared_now')


def read():
    check(a.c.digest(trial.DEST)==LOCK and prior.LOCK==trial.LAST)
    data = json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==trial.pins() and data['original_delivery'] is data['corporate'] is None)
    check(data['binary']==prior.read()['binary'])
    return data


def batches():
    records = read()['runs']
    prev = prior.read()['runs']
    for i,mode,size,rows,deadlines in prior.prior.comparison(prior.prior.read()['runs']):
        key = f'{i}/{mode}/{size}'
        old = list(run.unpack(prev.pop(key)))
        current = list(trial.unpack(records.pop(key)))
        limits = []
        for x,y,z,p in zip(rows,old,current,deadlines,strict=True):
            check(x[-3]==y[-3]==z[-4])
            limits.append(min(*p,*x[:2],*y[:2]))
        yield i,mode,size,current,old,limits
    check(not prev and not records)


def evaluate(row,old,prior_end,q):
    l,r,pos,arrive,probe,ready,issue,apply,end,sent,received,use,done,back,mask,here,chosen,hit = row
    truth = 1<<q
    eligible = hit and arrive<done<min(ready,run.LIMIT) and issue<received and chosen==truth
    boundary = min(l,r,ready,run.LIMIT)
    tight = min(boundary,prior_end)
    common = min(tight,old[3])
    start = max(arrive,old[2])
    previous = old[-1]==truth and old[4]<old[7] and start<old[9]<common
    now = eligible and start<done<common
    return dict(n=1,excluded=int(not mask&truth),accepted_excluded=int(not chosen&truth),
                correct=int(mask==truth),present=hit,missed=1-hit,
                eligible=int(eligible),on_time=int(eligible and done<boundary),
                strict=int(eligible and done<tight),shared_old=int(previous),shared_now=int(now),
                gain=int(now and not previous),loss=int(previous and not now),
                late_correct=int(not hit and mask==truth),
                slower_than_both=int(ready>max(l,r)),received_tie=int(hit and issue==received))


def passed(runs):
    full = [line for line in runs if all(part['n'] for part in line)]
    check(len(full)==4)
    return {f:sum(all(5*r[f]>=4*r['n'] and 20*max(r['excluded'],r['accepted_excluded'])<=r['n']
                      for r in line) for line in full) for f in FIELDS}


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    paired = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    runs = defaultdict(list)
    inputs = iter(batches())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        _,first = groups(refs)
        for mode in MODES:
            for size in trial.SIZES:
                ii,mm,ss,rows,old,limits = next(inputs)
                check((ii,mm,ss)==(i,mode,size))
                key = f'{mode}/{size}'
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
                    timing = dict(before=r[0],after=r[1],arrive=r[3],probe=r[4],ready=r[5],
                                  issue=r[6],check_cost=r[12]-r[4],active=r[5]-r[3],count=r[12],
                                  excess=r[5]-max(r[:2]),cut=min(p,*r[:2],r[5],run.LIMIT))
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
    check(next(inputs,None) is None)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'])==(6088,93))
        check(paired[k]['all']['correct']['pairs']==524)
        for v in c.values():
            check(v['shared_now']<=v['strict']<=v['on_time']<=v['eligible']<=v['correct'])
            check(v['shared_now']==v['shared_old']+v['gain']-v['loss'])
    return dict(calls=calls,pairs=paired,fields=FIELDS,runs=runs,
                full_pass={k:passed(v) for k,v in runs.items()},
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                seal=LOCK,scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
