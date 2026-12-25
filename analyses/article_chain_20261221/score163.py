"""Evaluate preserved timings for actually available masks, including misses."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import sys

import capture163 as t
from capture163 import p, r, LIMIT, ALL, HERE, read, save, digest, check, NAMES
from score157 import add, describe
from score160 import reference, matching, chronology, recover

TIME = '3f3f3375877833528f8bf698391b1b1133e39f0aeeff770a35d04f5064bd9b5b'


def validate(arm, mode, expected):
    (issued,published,sent,arrived,before,closed),events = arm
    check(mode in range(5) and 0<len(events)==len(expected)<=4096)
    check(all(type(x) is int for x in (sent,arrived,before,closed)) and
          0<=sent<=arrived<=before<=closed)
    if mode in (0,4):
        check(sent==arrived)
    if mode==3:
        check(type(issued) is type(published) is int and sent<=issued<=published<=before)
    elif mode>=2:
        check(type(issued) is int and 0<=issued<=sent and published is None)
    else:
        check(issued is published is None)
    prior = arrived
    for row,answer in zip(events,expected,strict=True):
        check(len(row)==12)
        for j,x in enumerate(row[:-2]):
            if mode<2 and 1<=j<=4:
                check(x is None)
            else:
                check(type(x) is int and prior<=x<=before)
                prior = x
        mask,present = row[10:]
        check(type(mask) is type(present) is int and present in (0,1))
        if mode<2:
            check(mask==present==0)
        elif present:
            check(issued<=row[1]<=row[2]<LIMIT and mask==answer)
        else:
            check(mask==ALL and (mode==3 or row[2]>=LIMIT))


def measurements():
    check(digest(HERE/'times163.json')==TIME and digest(HERE/'sealed161.json')==t.SEAL)
    data = read('times163')
    tape = read('sealed161')
    check(data['seed']==t.SEED and data['pins']==t.pins() and data['forecasts']==t.SEAL
          and tuple(data['names'])==NAMES)
    check(tape['model']==digest(HERE/'model161.json') and tape['names']==list(r.NAMES))
    rng = Random(t.SEED)
    for i in range(12):
        missing,*entry = tape['entries'][f'r08b/{i}']
        expected = recover(entry,2)[0]
        check(not missing)
        for n in t.SIZES:
            idx = 0
            groups = p.unpack(data['batches'].pop(f'{n}/{i}'))
            for order,arms in groups:
                permutation = list(range(5))
                rng.shuffle(permutation)
                check(permutation==order and len(arms)==5)
                width = len(arms[0][1])
                for mode,arm in enumerate(arms):
                    validate(arm,mode,expected[idx:idx+width])
                idx += width
            check(idx==len(expected))
            yield i,n,groups,expected
    check(not data['batches'])


def flags(zero,one,row,mode):
    control = zero if mode==4 else one
    start,applied,leave,first,_,_,use = row[1:8]
    live = bool(row[11] and start<applied<min(first,LIMIT,use))
    strict = live and applied<control[7]
    return dict(strict=strict, live=live, available=bool(row[11]),
                remote=live and applied<one[7], local=live and applied<zero[7],
                guaranteed=live and applied<control[0], possible=live and applied<control[5],
                callback=live and leave<control[7],
                u1=strict and start+2000<applied and applied+2000<min(first,LIMIT,use)
                   and applied+4000<control[7])


def count_miss(issued,published,row):
    if row[11]:
        return 'received'
    if row[2]>=LIMIT:
        return 'expired'
    if row[1]<issued:
        return 'issued_after_start'
    if row[1]<=published:
        return 'during_publish_window'
    return 'other_miss'


def evaluate(root):
    chronology.provenance(root)
    groups,runs,pairs,performance = (defaultdict(Counter) for _ in range(4))
    durations = defaultdict(lambda:defaultdict(list))
    earlier = read('score161')
    check(earlier['seal']==t.SEAL)
    clocks = measurements()
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        tags = chronology.ordering(run,stats=Counter())
        check(len(tags)==len(refs))
        matches = list(matching(refs,False))
        stamps = [time for time,g in groupby(p.m.incoming(run),lambda x:x[0])]
        widths = [len(list(g)) for _,g in groupby(refs,lambda row:row[0])]
        for n in t.SIZES:
            current,size,batches,expected = next(clocks)
            check((current,size)==(i,n) and [len(a[0][1]) for _,a in batches]==widths)
            idx = 0
            answers = defaultdict(list)
            for pos,(tick,(_,arms)) in enumerate(zip(stamps,batches,strict=True)):
                for k,mode in enumerate(NAMES):
                    name = f'{n}/{mode}'
                    (issue,published,sent,arrival,before,closed),events = arms[k]
                    delays = durations[name]
                    for field,value in dict(history_group=closed-before,whole_group=closed,
                                            issue=issue,published=published,sent=sent,
                                            arrival=arrival).items():
                        if value is not None:
                            delays[field].append(value)
                    stats = performance[name]
                    stats['groups']+=1
                    if pos+1<len(stamps) and closed>=stamps[pos+1]-tick:
                        stats['at_next_registration']+=1
                    for j,row in enumerate(events):
                        stats['n']+=1
                        delays['first_use'].append(row[7])
                        if k<2:
                            continue
                        q = refs[idx+j][3]
                        alt = refs[idx+j][4] if tags[idx+j]=='before' else q
                        zero,one = arms[0][1][j],arms[1][1][j]
                        control = zero if k==4 else one
                        f = flags(zero,one,row,k)
                        mask = row[10]
                        stats[count_miss(issue,published,row)]+=1
                        stats['missed_correct']+=int(not row[11] and expected[idx+j]==1<<q)
                        stats['missed_exclusion']+=int(not row[11] and not expected[idx+j] & (1<<q))
                        stats['ties']+=int(row[1]==row[2] or row[2]==row[4] or row[2]==control[7])
                        for test,ok in f.items():
                            stats[test]+=int(ok)
                            answers[name,test].append(ok and mask==1<<q)
                        for label,truth in (('primary',q),('ordered',alt)):
                            h = name+'/'+label
                            for group in ('all','q'+str(truth),'position'+str(j+1)):
                                counter = groups[h+'/'+group]
                                counter['delivery']+=row[11]
                                add(counter,mask,truth,f)
                            add(runs[h+'/'+str(i)],mask,truth,f)
                        delays['start'].append(row[1])
                        delays['sample'].append(row[2])
                        delays['first_row'].append(row[4])
                        if row[11]:
                            delays['applied'].append(row[2])
                            delays['margin'].append(control[7]-row[2])
                        delays['extra_use'].append(row[7]-control[7])
                idx+=len(arms[0][1])
            check(idx==len(refs))
            for (name,kind),v in answers.items():
                check(len(v)==idx)
                for q,left,right in matches:
                    for part in ('all',f'q{q}'):
                        match = pairs[name+'/'+part]
                        if kind=='strict':
                            match['n']+=1
                        match[kind]+=int(v[left] and v[right])
    check(i==11 and next(clocks,None) is None)
    for key,v in groups.items():
        check(v['guaranteed']<=v['possible']<=v['strict']<=v['live']<=v['right']<=v['n'])
        check(v['u1']<=v['strict'] and v['callback']<=v['strict'] and
              v['available']==v['right']<=v['delivery']<=v['n'])
        v['passed'] = v['strict']*5>=v['n']*4 and v['excluded']*20<=v['n']
        name,label,group = key.rsplit('/',2)
        if not group.startswith('position') and v['delivery']==v['n']:
            source = 'r08b' if label=='primary' else 'order'
            base = earlier['results'][source+'/repeat'][group]
            check([v[s] for s in ('n','right','excluded','ambiguous')]==
                  [base[s] for s in ('total','right','excluded','unknown')])
    comparison = {}
    for n in t.SIZES:
        for mode in NAMES[2:]:
            name = f'{n}/{mode}'
            stats = performance[name]
            v = groups[name+'/primary/all']
            check(stats['n']==6088 and pairs[name+'/all']['n']==328 and stats['groups']==5120
                  and v['right']+stats['missed_correct']==5766
                  and v['excluded']+stats['missed_exclusion']==88)
        for label in ('primary','ordered'):
            gain,exclusions = {},{}
            for q in ['all',*['q'+str(j) for j in range(6)]]:
                left,right = [groups[f'{n}/{m}/{label}/{q}'] for m in NAMES[2:4]]
                gain[q] = right['strict']-left['strict']
                exclusions[q] = right['excluded']-left['excluded']
            comparison[f'{n}/{label}'] = dict(gain=gain,exclusions=exclusions,
                improved=gain['all']>0 and min(gain.values())>=0 and max(exclusions.values())<=0)
    return dict(pins=[t.SEAL,TIME],groups=groups,runs=runs,pairs=pairs,
                performance=performance,comparison=comparison,corporate_validation=None,
                delays_ns={k:{field:describe(v) for field,v in terms.items()}
                           for k,terms in durations.items()})


if __name__=='__main__':
    save('score163',evaluate(Path(sys.argv[1])),sys.argv[2:])
