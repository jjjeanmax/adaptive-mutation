"""Paired latency to entry, first row and first use on generated reads."""
from collections import Counter,defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import sys

import capture161t as t
from capture161t import p,r,LIMIT,ALL,HERE,read,save,digest,check
from score157 import add,describe
from score160 import reference,matching,chronology,recover

TIME = 'deabf29cb0b7228b2a4fc3449fa3de06d804085ada644bfb6c1d98fb8688dac7'
NAMES = ('direct','prepared')


def validate(arm,mode,width):
    issued,events = arm
    check(type(issued) is int and issued>=0 and mode in range(4) and len(events)==width)
    prior = issued
    for row in events:
        check(len(row)==13)
        for j,x in enumerate(row[:-1]):
            absent = (not mode and 3<=j<=6) or (mode==1 and j==4)
            if absent:
                check(x is None)
            else:
                check(type(x) is int and x>=prior)
                prior = x
        check(type(row[12]) is int and ((mode<2 and row[12]==0) or
                                       (mode>=2 and 1<=row[12]<=ALL)))
        if mode>=2 and row[4]>=LIMIT:
            check(row[12]==ALL)


def flags(plain,traced,row):
    start,applied,leave,first,_,_,use = row[3:10]
    live = start<applied<min(first,LIMIT,use)
    # Both paired times are elapsed from intake of their own complete group.
    strict = live and applied<plain[9]
    return dict(strict=strict, local=live, guaranteed=live and applied<plain[2],
                possible=live and applied<plain[7], traced=live and applied<traced[6],
                leave_before_use=live and leave<plain[9],
                u1=strict and start+2000<applied and applied+2000<min(first,LIMIT,use)
                   and applied+4000<plain[9])


def measurements():
    check(digest(HERE/'times161.json')==TIME and digest(HERE/'sealed161.json')==t.SEAL)
    data = read('times161')
    tape = read('sealed161')
    check(data['seed']==t.SEED and data['pins']==t.pins() and data['forecasts']==t.SEAL)
    check(tape['model']==digest(HERE/'model161.json') and tape['names']==list(r.NAMES))
    rng = Random(t.SEED)
    for i in range(12):
        missing,*entry = tape['entries'][f'r08b/{i}']
        expected = recover(entry,2)[0]
        check(not missing)
        for n in t.SIZES:
            idx = 0
            groups = p.unpack(data['batches'].pop(f'{n}/{i}'))
            for order,updates,arms in groups:
                permutation = list(range(4))
                rng.shuffle(permutation)
                check(permutation==order and len(arms)==4 and len(updates)==2 and
                      all(type(x) is int and x>=0 for x in updates))
                width = len(arms[0][1])
                check(0<width<=4096)
                for mode,arm in enumerate(arms):
                    validate(arm,mode,width)
                for j in range(width):
                    for mode in (2,3):
                        row = arms[mode][1][j]
                        check(row[12]==(expected[idx+j] if row[4]<LIMIT else ALL))
                idx += width
            check(idx==len(expected))
            yield i,n,groups
    check(not data['batches'])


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
        widths = [len(list(g)) for _,g in groupby(refs,lambda row:row[0])]
        for n in t.SIZES:
            current,size,batches = next(clocks)
            check((current,size)==(i,n) and [len(a[0][1]) for _,_,a in batches]==widths)
            for k,mode in enumerate(NAMES):
                idx = 0
                name = f'{n}/{mode}'
                stats = performance[name]
                delays = durations[name]
                answers = defaultdict(list)
                for order,updates,arms in batches:
                    issue,events = arms[2+k]
                    delays['inference_group'].append(issue)
                    delays['history_group'].append(updates[k])
                    for j,row in enumerate(events):
                        plain,traced = arms[0][1][j],arms[1][1][j]
                        f = flags(plain,traced,row)
                        q = refs[idx][3]
                        alt = refs[idx][4] if tags[idx]=='before' else q
                        result = row[-1]
                        stats['n']+=1
                        stats['expired']+=int(row[4]>=LIMIT)
                        stats['ties']+=int(row[3]==row[4] or row[4]==row[6] or row[4]==plain[9])
                        for test,ok in f.items():
                            stats[test]+=int(ok)
                            answers[test].append(ok and result==1<<q)
                        for label,truth in (('primary',q),('ordered',alt)):
                            h = name+'/'+label
                            for group in ('all','q'+str(truth),'position'+str(j+1)):
                                add(groups[h+'/'+group],result,truth,f)
                            add(runs[h+'/'+str(i)],result,truth,f)
                        for field,value in dict(applied=row[4],first_row=row[6],first_use=row[9],
                                     margin=plain[9]-row[4],plain_start=plain[2],
                                     plain_execute=plain[7],plain_use=plain[9],traced_row=traced[6],
                                     first_after_entry=row[6]-row[3],callback=row[5]-row[3],
                                     extra_use=row[9]-plain[9],arrival=row[1]).items():
                            delays[field].append(value)
                        idx+=1
                check(idx==len(refs))
                for q,left,right in matches:
                    for part in ('all',f'q{q}'):
                        match = pairs[name+'/'+part]
                        match['n']+=1
                        for kind,v in answers.items():
                            match[kind]+=int(v[left] and v[right])
    check(i==11 and next(clocks,None) is None)
    comparison = {}
    for key,v in groups.items():
        check(v['guaranteed']<=v['possible']<=v['strict']<=v['local']<=v['right']<=v['n'])
        check(v['u1']<=v['strict'] and v['leave_before_use']<=v['strict'])
        v['passed'] = v['strict']*5>=v['n']*4 and v['excluded']*20<=v['n']
        name,label,group = key.rsplit('/',2)
        if not group.startswith('position') and not performance[name]['expired']:
            source = 'r08b' if label=='primary' else 'order'
            base = earlier['results'][source+'/repeat'][group]
            check([v[s] for s in ('n','right','excluded','ambiguous')]==
                  [base[s] for s in ('total','right','excluded','unknown')])
    for n in t.SIZES:
        for mode in NAMES:
            name = f'{n}/{mode}'
            check(performance[name]['n']==6088 and pairs[name+'/all']['n']==328 and
                  len(durations[name]['history_group'])==5120)
        for label in ('primary','ordered'):
            gain = {}
            for q in ['all',*['q'+str(j) for j in range(6)]]:
                left,right = [groups[f'{n}/{m}/{label}/{q}']['strict'] for m in NAMES]
                gain[q] = right-left
            matched = not any(performance[f'{n}/{m}']['expired'] for m in NAMES)
            comparison[f'{n}/{label}'] = dict(gain=gain,all_on_time=matched,
                improved=matched and gain['all']>0 and min(gain.values())>=0)
    return dict(pins=[t.SEAL,TIME],groups=groups,runs=runs,pairs=pairs,performance=performance,
                comparison=comparison,corporate_validation=None,
                delays_ns={k:{field:describe(v) for field,v in terms.items()}
                           for k,terms in durations.items()})


if __name__=='__main__':
    save('score161t',evaluate(Path(sys.argv[1])),sys.argv[2:])
