"""Audit the sealed counter times against archived labels, without moving clocks."""
from base64 import b64decode
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib

import live264 as run
from live264 import a, check, HERE, LIMIT, MODES, SIZES, t
from pair_bounds264 import bounds, strata
import score259c as earlier
from score259 import intervals, opportunities, reference, groups

LOCK = 'f06bc770f2080a0f67d949cd8a8972a601b7e5ae8ec54421dff918cf51e2eeac'
DEST = HERE/'score264.json'
FIELDS = ('n','excluded','correct','written_local','written_remote',
          'strict_local','strict_remote')
TIMES = ('control1','control2','arrived','ready','issued','apply_local',
         'end_local','receive','apply_remote','end_remote','back')


def cell(row,q,previous):
    left,right,arrived,ready,issued,use,end,received,use2,end2,back,mask,here,there = row
    deadline = min(left,right,ready,LIMIT)
    tight = min(deadline,*previous)
    truth = 1<<q
    correct = mask==truth
    local = correct and here==truth
    remote = correct and there==truth
    return dict(n=1,excluded=int(not mask&truth),correct=int(correct),
                unknown=int(mask.bit_count()>1),first_limit=int(issued<deadline),
                timely_issued=int(correct and issued<deadline),
                local_before=int(end<deadline),remote_before=int(end2<deadline),
                written_local=int(local and end<deadline),
                written_remote=int(remote and end2<deadline),
                strict_local=int(local and end<tight),strict_remote=int(remote and end2<tight),
                local_excluded=int(not here&truth),remote_excluded=int(not there&truth))


def evidence():
    check(a.c.digest(run.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(run.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==run.pins() and data['original_delivery'] is data['corporate'] is None)
    masks = json.loads(t.DEST.read_bytes())['records']
    for i,shape,size,c,b in earlier.evidence():
        mode = shape if shape=='clean' else shape+'/0'
        key = f'{i}/{mode}'
        forecasts = t.unpack(masks[key])
        rows = list(run.unpack(data['runs'].pop(f'{key}/{size}')))
        check([r[-3] for r in rows]==[x[t.ARMS.index('joint')] for x in forecasts])
        prior = [(x[1],x[2],y[1],y[2]) for x,y in zip(c,b,strict=True)]
        check(len(rows)==len(prior))
        yield i,mode,size,rows,prior
    check(not data['runs'])


def passing(runs):
    full = [line for line in runs if all(part[0] for part in line)]
    check(len(full)==4)
    return {f:sum(all(5*r[j]>=4*r[0] and 20*r[1]<=r[0] for r in line) for line in full)
            for j,f in enumerate(FIELDS) if j>=2}


def tally(pieces,comparisons,refs,rows,prior,first):
    values = []
    for pos,(row,r,limit) in enumerate(zip(rows,refs,prior,strict=True)):
        q = r[3]
        outcome = cell(row,q,limit)
        values.append(outcome)
        for tag in ('all',f'q{q}'):
            pieces[tag].update(outcome)
        if pos in first:
            pieces['first'].update(outcome)
    for (q,_,_),(left,right) in strata(refs,'inside').items():
        if left and right:
            for field in FIELDS[2:]:
                stats = bounds(*([bool(values[j][field]) for j in side] for side in (left,right)))
                for tag in ('all',f'q{q}'):
                    comparisons[tag][field].update(stats)

def score(root):
    calls = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    paired = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    phases = defaultdict(Counter)
    windows = Counter()
    runs = defaultdict(list)
    batches = iter(evidence())
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        _,first = groups(refs)
        for mode in MODES:
            for size in SIZES:
                ii,mm,ss,rows,prior = next(batches)
                check((ii,mm,ss)==(i,mode,size))
                key = f'{mode}/{size}'
                pieces = defaultdict(Counter)
                tally(pieces,paired[key],refs,rows,prior,first)
                for name,part in pieces.items():
                    calls[key][name].update(part)
                runs[key].append([[pieces[f'q{q}'][f] for f in FIELDS] for q in range(6)])
                for row in rows:
                    for tag,x in zip(TIMES,row[:11],strict=True):
                        delays[key][tag].append(x)
                if size==SIZES[0]:
                    masks = [r[-3] for r in rows]
                    for kind,q,start,end,indices in intervals(rec,refs):
                        if kind!='change':
                            continue
                        entry = opportunities(refs,masks,indices,q,start,end,False)
                        for tag in ('all',f'q{q}'):
                            phases[f'{mode}/{tag}'].update(entry)
                    if mode=='clean':
                        for j,r in enumerate(refs):
                            windows.update(n=1,same=int(r[0]==r[9]),positive=int(r[0]<r[1]),
                                           correct_positive=int(r[0]<r[1] and masks[j]==1<<r[3]))
    check(next(batches,None) is None and windows['n']==6088)
    for k,c in calls.items():
        check((c['all']['n'],c['first']['n'])==(6088,93))
        check(paired[k]['all']['correct']['pairs']==524)
        check(phases[k.rsplit('/',1)[0]+'/all']['n']==108)
        for part in c.values():
            check(part['strict_remote']<=part['written_remote']<=part['written_local']
                  <=part['timely_issued']<=part['correct'])
            check(part['strict_remote']<=part['strict_local']<=part['written_local'])
    return dict(calls=calls,pairs=paired,fields=FIELDS,runs=runs,
                full_pass={k:passing(v) for k,v in runs.items()},
                delays={k:{n:earlier.prev.describe(v) for n,v in s.items()} for k,s in delays.items()},
                archive_changes=phases,archive_windows=windows,seal=LOCK,
                scorer=a.c.digest(Path(__file__)),corporate=None,original_delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
