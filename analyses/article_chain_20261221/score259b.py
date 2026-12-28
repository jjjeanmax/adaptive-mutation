"""Score immutable local event records. No interpolation between clock domains."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live259b as run
from live259b import a, check, HERE, LIMIT, MODES, SIZES, live
from score259 import groups, reference, verify_or_write

LOCK = '26e24a66666b4ca6288a7692690d2b302aa344948c0300bb42b905b10d69cdae'
DEST = HERE/'score259b.json'
FIELDS = ('n','issued','excluded','local','paired','use_excluded')
TIMES = ('control_before','control_after','arrived','ready','issued',
         'received','valid','use','end','back')


def evidence():
    check(a.c.digest(run.DEST)==LOCK)
    archive = json.loads(zlib.decompress(b64decode(run.DEST.read_bytes().strip(),validate=True)))
    forecasts = json.loads(live.DEST.read_bytes())
    check(archive['pins']==run.pins() and forecasts['pins']==live.pins())
    check(archive['corporate'] is None and archive['original_delivery'] is None)
    check(forecasts['arms']==list(live.ARMS))
    for i in range(12):
        for mode in MODES:
            key = f'{i}/{mode}'
            issued = live.unpack(forecasts['records'].pop(key))
            for size in SIZES:
                rows = list(run.unpack(archive['runs'].pop(f'{key}/{size}')))
                check([r[-3] for r in rows]==[x[0] for x in issued])
                yield i,mode,size,rows
    check(not archive['runs'] and not forecasts['records'])


def evaluate(row,q):
    token,left,right,arrived,ready,issued,received,valid,use,end,back,mask,chosen,offered = row
    truth = 1<<q
    # A tie in the delivery chain is not proof of precedence.
    eligible = offered and issued<received and valid<use and end<LIMIT
    paired = eligible and valid<min(left,right)
    ok = mask==truth
    used = chosen==truth
    return dict(n=1,issued=int(ok),excluded=int(not mask&truth),
                issue_ambiguous=int(mask.bit_count()>1),
                offered=offered,verified=int(eligible),verified_both=int(paired),
                late=int(not offered),issued_by_ready=int(issued<ready),
                correct_issued_early=int(ok and issued<min(left,right)),
                correct_ready_early=int(ok and ready<min(left,right)),
                correct_received_early=int(ok and offered and received<min(left,right)),
                correct_valid_early=int(ok and offered and valid<min(left,right)),
                correct_written_early=int(ok and eligible and end<min(left,right)),
                end_late=int(end>=LIMIT),issued_tied_receipt=int(issued==received),valid_tied_use=int(valid==use),
                valid_tied_control=int(valid in (left,right)),
                valid_after_control=int(valid>min(left,right)),
                used=int(used),use_excluded=int(not chosen&truth),
                use_ambiguous=int(chosen.bit_count()>1),
                local=int(used and eligible),paired=int(used and paired))


def passed(runs):
    full = [rows for rows in runs if all(r[0] for r in rows)]
    check(len(runs)==12 and len(full)==4)
    return {FIELDS[j]:sum(all(5*r[j]>=4*r[0] and 20*r[2]<=r[0] and
                               20*r[5]<=r[0] for r in rows) for rows in full)
            for j in (1,3,4)}


def describe(values):
    seq = sorted(values)
    n = len(seq)
    return dict(middle_ns=seq[(n-1)//2:n//2+1],p95_ns=seq[(95*n-1)//100],max_ns=seq[-1])


def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    per_run = defaultdict(list)
    batches = iter(evidence())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        for mode in MODES:
            for size in SIZES:
                ii,mm,ss,rows = next(batches)
                check((ii,mm,ss)==(i,mode,size))
                key = f'{mode}/{size}'
                part = defaultdict(Counter)
                observations = []
                for j,(row,r) in enumerate(zip(rows,refs,strict=True)):
                    q = r[3]
                    cell = evaluate(row,q)
                    observations.append(cell)
                    for tag in ('all',f'q{q}'):
                        part[tag].update(cell)
                    if j in first:
                        part['first'].update(cell)
                    for name,delay in zip(TIMES,row[1:11],strict=True):
                        delays[key][name].append(delay)
                    delays[key]['ready_to_use'].append(row[8]-row[4])
                    if cell['offered']:
                        delays[key]['ready_to_valid'].append(row[7]-row[4])
                        delays[key]['valid_when_offered'].append(row[7])
                for q,x,y,_ in pairs:
                    check(refs[x][3]==0 and refs[y][3]==q)
                    for tag in ('pairs',f'pair_q{q}'):
                        part[tag].update({k:observations[x][k]*observations[y][k]
                                          for k in ('n','issued','used','local','paired')})
                for k,v in part.items():
                    calls[key][k].update(v)
                per_run[key].append([[part[f'q{q}'][field] for field in FIELDS] for q in range(6)])
    check(next(batches,None) is None)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'],c['pairs']['n'])==(6088,93,524))
        check(c['all']['paired']<=c['all']['local']<=c['all']['used']<=c['all']['issued'])
    return dict(calls=calls,full_pass={k:passed(v) for k,v in per_run.items()},
                delays={k:{n:describe(seq) for n,seq in v.items()} for k,v in delays.items()},
                per_run=per_run,fields=FIELDS,seal=LOCK,script=a.c.digest(Path(__file__)),
                primary_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
