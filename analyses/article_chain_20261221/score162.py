"""Paired first-use timing, including a separate serial queue sensitivity."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import sys

import capture162 as t
import capture162b as b
SECOND = '22c8f93c34b7d5543bf3c93bae52bad8e9eedac577a8afc7408a23bbaba3ee18'
from capture162 import p, r, LIMIT, ALL, HERE, read, save, digest, check
from score157 import add, describe
from score160 import reference, matching, chronology, recover

TIME = '7a8a77a8886777b74c349b59588a03dd6c30f60eab1d06be622f227532c92648'
NAMES = ('serial_full', 'group_full', 'serial_first', 'group_first', 'cached_first')


def validate(arm, mode, width, batch):
    issued, events, before, closed = arm
    check(all(type(x) is int for x in (issued, before, closed)) and
          0 <= issued <= before <= closed and mode in range(7) and len(events)==width)
    prior = issued
    for pos,row in enumerate(events):
        check(len(row)==13)
        if pos and not batch:
            check(row[0]>prior)
        if batch:
            check(row[:2]==events[0][:2])
        for j,x in enumerate(row[:-1]):
            if mode<2 and 3<=j<=6:
                check(x is None)
            elif batch and j<2:
                check(type(x) is int and issued<=row[0]<=row[1]<=row[2])
            else:
                check(type(x) is int and prior<=x<=before)
                prior = x
        check(type(row[12]) is int and ((mode<2 and row[12]==0) or
                                       (mode>=2 and 1<=row[12]<=ALL)))
        if mode>=2 and row[4]>=LIMIT:
            check(row[12]==ALL)


def carry(previous, elapsed, gap):
    check(min(previous,elapsed,gap)>=0)
    return max(0,previous+elapsed-gap)


def flags(plain, serial, row, batch, lag=0, baseline_lag=0, serial_lag=0):
    start,applied,leave,first,_,_,use = row[3:10]
    live = start<applied<min(first,LIMIT-lag,use)
    delta = applied+lag-baseline_lag
    strict = live and delta<plain[9]
    return dict(strict=strict, local=live, guaranteed=live and delta<plain[2],
                possible=live and delta<plain[7], serial=live and applied+lag<serial[9]+serial_lag,
                matched=live and applied+lag<(plain[9]+baseline_lag if batch else serial[9]+serial_lag),
                leave_before_use=live and leave+lag-baseline_lag<plain[9],
                u1=strict and start+2000<applied and applied+2000<min(first,LIMIT-lag,use)
                   and delta+4000<plain[9])


def grouped(mode, corrected):
    return mode in ((1,3,5,6) if corrected else (1,3,5))


def measurements(corrected):
    stem,sha,program = ('times162b', SECOND, b) if corrected else ('times162', TIME, t)
    check(digest(HERE/(stem+'.json'))==sha and digest(HERE/'sealed161.json')==t.SEAL)
    data = read(stem)
    tape = read('sealed161')
    check(data['seed']==t.SEED and data['pins']==program.pins() and data['forecasts']==t.SEAL)
    check(tape['model']==digest(HERE/'model161.json') and tape['names']==list(r.NAMES))
    rng = Random(t.SEED)
    for i in range(12):
        missing,*entry = tape['entries'][f'r08b/{i}']
        expected = recover(entry,2)[0]
        check(not missing)
        for n in t.SIZES:
            idx = 0
            info,groups = p.unpack(data['batches'].pop(f'{n}/{i}'))
            check(info[2]==256 and 0<=info[3]<=256)
            for order,arms in groups:
                permutation = list(range(7))
                rng.shuffle(permutation)
                check(permutation==order and len(arms)==7)
                width = len(arms[0][1])
                check(0<width<=4096)
                for mode,arm in enumerate(arms):
                    validate(arm,mode,width,grouped(mode,corrected))
                    if mode>=2:
                        for j,row in enumerate(arm[1]):
                            check(row[12]==(expected[idx+j] if row[4]<LIMIT else ALL))
                idx += width
            check(idx==len(expected))
            yield i,n,groups,info
    check(not data['batches'])


def evaluate(root, corrected):
    chronology.provenance(root)
    groups,runs,pairs,performance = (defaultdict(Counter) for _ in range(4))
    durations = defaultdict(lambda:defaultdict(list))
    earlier = read('score161')
    check(earlier['seal']==t.SEAL)
    clocks = measurements(corrected)
    cache = {}
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        tags = chronology.ordering(run,stats=Counter())
        check(len(tags)==len(refs))
        matches = list(matching(refs,False))
        stamps = [time for time,g in groupby(p.m.incoming(run),lambda x:x[0])]
        widths = [len(list(g)) for _,g in groupby(refs,lambda row:row[0])]
        for n in t.SIZES:
            current,size,batches,info = next(clocks)
            check((current,size)==(i,n) and [len(a[0][1]) for _,a in batches]==widths)
            cache[f'{n}/{i}'] = info
            idx = 0
            lag = [0]*7
            answers = defaultdict(list)
            for pos,(tick,(_,arms)) in enumerate(zip(stamps,batches,strict=True)):
                if pos:
                    gap = tick-stamps[pos-1]
                    check(gap>0)
                    lag = [carry(x,prior[3],gap) for x,prior in zip(lag,batches[pos-1][1])]
                for k,mode in enumerate(('control_serial','control_group',*NAMES)):
                    name = f'{n}/{mode}'
                    issue,events,before,closed = arms[k]
                    delays = durations[name]
                    delays['inference_group'].append(issue)
                    delays['history_group'].append(closed-before)
                    delays['whole_group'].append(closed)
                    delays['lag'].append(lag[k])
                    stats = performance[name]
                    stats['queued_groups']+=int(lag[k]>0)
                    for j,row in enumerate(events):
                        stats['n']+=1
                        delays['first_use'].append(row[9])
                        if k<2:
                            continue
                        q = refs[idx+j][3]
                        alt = refs[idx+j][4] if tags[idx+j]=='before' else q
                        plain,serial = arms[1][1][j],arms[0][1][j]
                        batch = grouped(k,corrected)
                        f = flags(plain,serial,row,batch)
                        w = flags(plain,serial,row,batch,lag[k],lag[1],lag[0])
                        result = row[-1]
                        delayed = ALL if row[4]+lag[k]>=LIMIT else result
                        stats['expired']+=int(row[4]>=LIMIT)
                        stats['expired_queued']+=int(row[4]+lag[k]>=LIMIT)
                        stats['ties']+=int(row[3]==row[4] or row[4]==row[6] or row[4]==plain[9])
                        for test,ok in f.items():
                            stats[test]+=int(ok)
                            answers[name,test].append(ok and result==1<<q)
                        answers[name,'queued'].append(w['strict'] and delayed==1<<q)
                        for label,truth,mask,tests in (('primary',q,result,f),('ordered',alt,result,f),
                                                       ('queued',q,delayed,w)):
                            h = name+'/'+label
                            for group in ('all','q'+str(truth),'position'+str(j+1)):
                                add(groups[h+'/'+group],mask,truth,tests)
                            add(runs[h+'/'+str(i)],mask,truth,tests)
                        delays['applied'].append(row[4])
                        delays['margin'].append(plain[9]-row[4])
                        delays['first_row'].append(row[6])
                        delays['arrival'].append(row[1])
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
    comparison = {}
    for key,v in groups.items():
        check(v['guaranteed']<=v['possible']<=v['strict']<=v['local']<=v['right']<=v['n'])
        check(v['u1']<=v['strict'] and v['leave_before_use']<=v['strict'])
        v['passed'] = v['strict']*5>=v['n']*4 and v['excluded']*20<=v['n']
        name,label,group = key.rsplit('/',2)
        if label!='queued' and not group.startswith('position') and not performance[name]['expired']:
            source = 'r08b' if label=='primary' else 'order'
            base = earlier['results'][source+'/repeat'][group]
            check([v[s] for s in ('n','right','excluded','ambiguous')]==
                  [base[s] for s in ('total','right','excluded','unknown')])
    for n in t.SIZES:
        for mode in NAMES:
            name = f'{n}/{mode}'
            check(performance[name]['n']==6088 and pairs[name+'/all']['n']==328 and
                  len(durations[name]['history_group'])==5120)
        for label in ('primary','ordered','queued'):
            gain = {}
            for q in ['all',*['q'+str(j) for j in range(6)]]:
                left,right = [groups[f'{n}/{m}/{label}/{q}']['strict'] for m in (NAMES[0],NAMES[-1])]
                gain[q] = right-left
            field = 'expired_queued' if label=='queued' else 'expired'
            matched = not any(performance[f'{n}/{m}'][field] for m in NAMES)
            comparison[f'{n}/{label}'] = dict(gain=gain,no_expiry=matched,
                improved=matched and gain['all']>0 and min(gain.values())>=0)
    return dict(pins=[t.SEAL,SECOND if corrected else TIME],groups=groups,runs=runs,pairs=pairs,
                performance=performance,cache=cache,comparison=comparison,corporate_validation=None,
                delays_ns={k:{field:describe(v) for field,v in terms.items()}
                           for k,terms in durations.items()})


if __name__=='__main__':
    save('score162',{name:evaluate(Path(sys.argv[1]),ok)
                     for name,ok in (('initial',False),('corrected',True))},sys.argv[2:])
