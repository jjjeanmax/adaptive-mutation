"""Audit checked delivery via the unchanged rules of 269B, plus prior bounds."""
from base64 import b64decode
from pathlib import Path
import json
import sys
import zlib
from collections import Counter, defaultdict
from types import SimpleNamespace

import live270b as trial
import score269b as prior
from score268a import run
from score269b import HERE, a, t, check, FIELDS, MODES, reference, groups, strata, bounds, evaluate, passed, earlier
from stages268 import report

DEST = HERE/'score270b.json'
LOCK = 'f7fb08cd5cd94075333482f6f045f1b1bccca7d64f1998768b989106058152dd'
BINARY = '5f7d91988458dd0dce61e68aeea3bad59d4b65df4478f66178437a4ed27d8f7b'


def read():
    check(a.c.digest(trial.DEST)==LOCK and prior.LOCK==trial.LAST)
    data = json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==trial.pins() and data['original_delivery'] is data['corporate'] is None)
    check(data['binary']==prior.read()['binary'])
    check(data["delivery"]==BINARY)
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


def delay(cohort, current, previous):
    late = current[5]>100_000
    slow = previous is not None and previous[15]-previous[7]>=200_000
    cohort.update(n=1,late_arrive=int(late),slow_previous=int(slow),
                  late_after_slow=int(late and slow),late_first=int(late and previous is None))


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    attempts = defaultdict(Counter)
    delays = defaultdict(lambda:defaultdict(list))
    paired = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    runs = defaultdict(list)
    saved = read()
    usage,all_stamps = saved['usage'], saved['new_telemetry']
    new = defaultdict(lambda:dict(counts=Counter(),previous=Counter(),
                    shortfall=[],times=defaultdict(list)))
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
                extra = new[key]
                stamps = list(trial.unpack_telemetry(all_stamps.pop(f'{i}/{key}')))
                check(len(stamps)==len(rows))
                checks = [Counter() for q in range(6)]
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
                    pos,offer,poll,block = stamps[j]
                    check(pos==j+1==r[4] and 0<=offer<=r[8] and poll<=r[5])
                    check(not block or r[5]-poll>=trial.SPIN_NS)
                    d = extra['counts']
                    delay(d,r,rows[j-1] if j else None)
                    delay(extra['previous'],b,old[j-1] if j else None)
                    d.update(fallback=block,late_after_fallback=int(block and r[5]>100_000))
                    cut = min(*r[:4],r[7],p,run.LIMIT)
                    if r[-4]==1<<q:
                        checks[q].update(ready=int(max(r[5],r[8])<cut),
                              arrive_late=int(r[5]>=cut),issue_late=int(r[8]>=cut),
                              arrived_after_block=int(r[5]>=cut and block),
                              offer_late=int(offer>=cut))
                    for metric,v0 in dict(offer=offer,after_offer=r[8]-offer,
                                          back_cost=r[15]-r[7],wait=r[5]-poll).items():
                        extra['times'][metric].append(v0)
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
                if all(pieces):
                    for q,c in enumerate(pieces):
                        check(checks[q]['ready']==c['both_before'])
                        need = (4*c['n']+4)//5
                        if c['strict']<need or max(c['excluded'],c['accepted_excluded'])*20>c['n']:
                            extra['shortfall'].append(dict(i=i,q=q,need=need,n=c['n'],
                                            strict=c['strict'],**checks[q]))
                runs[key].append(pieces)
    check(next(inputs,None) is None and not usage and not all_stamps)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'])==(6088,93))
        check(paired[k]['all']['correct']['pairs']==524)
        for v in c.values():
            check(v['strict']==v['early_right']+v['inside_right']<=v['both_before'])
            check(v['shared_now']<=v['strict']<=v['on_time']<=v['eligible']<=v['correct'])
            check(v['shared_now']==v['shared_old']+v['gain']-v['loss'])
    out = dict(calls=calls,pairs=paired,attempts=attempts,usage=elapsed,fields=FIELDS,runs=runs,
                full_pass={k:passed(v) for k,v in runs.items()},
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                seal=LOCK,scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None)


    for extra in new.values():
        extra['times'] = {k:earlier.prev.describe(v) for k,v in extra['times'].items()}
    out['new_telemetry'] = new
    out.update(prior=prior.LOCK,
               earlier_method=a.c.digest(Path(prior.__file__)))
    stages = report(root,SimpleNamespace(read=read,batches=batches,trial=trial,LOCK=LOCK),True)
    check(all(stages['passed'][k]['done']==v['strict'] for k,v in out['full_pass'].items()))
    out['stages'] = stages
    return out


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
