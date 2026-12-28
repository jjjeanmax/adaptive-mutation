"""Audit checked delivery via the unchanged rules of 268A, plus prior bounds."""
from base64 import b64decode
from pathlib import Path
import json
import sys
import zlib
from collections import Counter, defaultdict
from types import SimpleNamespace

import live269b as trial
import score268a as prior
from score268a import HERE, a, t, check, FIELDS, MODES, reference, groups, strata, bounds, evaluate, passed, earlier
from stages268 import report

DEST = HERE/'score269b.json'
LOCK = '70407500c83bc31eeb5e4bc2805de3454406514560e5f23ae661f3e16cb53849'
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
                                  excess=r[7]-max(r[:4]),cut=min(p,*r[:4],r[7],prior.run.LIMIT))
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
    out = dict(calls=calls,pairs=paired,attempts=attempts,usage=elapsed,fields=FIELDS,runs=runs,
                full_pass={k:passed(v) for k,v in runs.items()},
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                seal=LOCK,scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None)


    out.update(prior=prior.LOCK,
               earlier_method=a.c.digest(Path(prior.__file__)))
    stages = report(root,SimpleNamespace(read=read,batches=batches,trial=trial,LOCK=LOCK),True)
    check(all(stages['passed'][k]['done']==v['strict'] for k,v in out['full_pass'].items()))
    out['stages'] = stages
    return out


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
