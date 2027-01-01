"""Audit 433B. The outcome comes from fresh SQLite replays on observed data."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import permutations, product
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify432b import replay
LINKS = ('ok','drop','late','old_task','old_rev','old_epoch')
METHODS = ('control','static','async','onsite')


def check(ok):
    if not ok:
        raise ValueError('433B inconsistent evidence')


def target(mask,stored):
    return tuple(not stored and mask==x for x in (1,2))


def predicted(mask,change):
    return {'keep':mask,'cancel':0,'swap':(0,2,1,3)[mask]}[change]


def categories(case):
    _,_,change,point,link = case
    return ('all',link,change,change+'/'+link,link+'/'+str(point),
            ('stable' if change=='keep' else 'changed')+'/'+link)


def measure(bucket,truth,guess,strict,local):
    for w,y in enumerate(truth):
        reply = guess[w] if guess is not None else None
        label = 'yes' if y else 'no'
        right = reply is y
        bucket['n_'+label] += 1
        bucket['correct_'+label] += int(right)
        bucket['wrong_'+label] += int(not right and reply is not None)
        bucket['unknown_'+label] += int(reply is None)
        bucket['strict_'+label] += int(strict and right)
        bucket['local_'+label] += int(local and right)


def score(rows):
    groups,signals = defaultdict(Counter),defaultdict(Counter)
    facts = Counter()
    pairs = defaultdict(Counter)
    seen,orders = set(),{}
    with closing(sqlite3.connect(':memory:',isolation_level=None)) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE sink(rev INTEGER PRIMARY KEY,total INTEGER,author INTEGER)')
        for k,(task,block,value,case,order,arms) in enumerate(rows):
            check(task==k+2 and (block,case) not in seen and 0<=block<24)
            seen.add((block,case))
            check(orders.setdefault(block,order)==order)
            initial,stored,change,point,link = case
            state,ref,_,_,_ = arms[0]
            before,key,accepted,inputs,fills,totals = state
            check(before==((task,2,1),initial,bool(stored)))
            check(key==(task,2,1+int(change!='keep')))
            check(accepted==predicted(initial,change))
            check(inputs==[[(0,2,value+10),(1,2,value+11)]]*2)
            check(totals==([(2,2*value+21,-1)] if stored else fills))
            use_order = (block//2%2,1-block//2%2)
            truths = []
            for bits in (initial,accepted):
                y = replay(db,inputs,bits,stored,use_order)
                check(not y[0])
                truths.append(tuple(bool(y[3]) and not y[3-(1<<w)] for w in (0,1)))
                check(truths[-1]==target(bits,stored))
            check(y[3]==fills)
            facts.update(sets=1,replays=8,written=int(bool(fills)),
                         changed_workers=sum(x!=y for x,y in zip(*truths)))
            successes = {}
            for m,(record,t,first,final,reg) in enumerate(arms):
                check(record==state)
                origin,ready,times,change_at,begin,selected,use,publish = t
                check(origin<=ready<=change_at<=begin<=selected<=use)
                for opening,read,end in times:
                    check(ready<=opening<=read<=end<=begin)
                check(sorted(r[-1] for r in times)[point-1]<=change_at)
                check(first==((before[0],truths[0]) if m else None))
                delivery = m==2 and change!='keep' and link!='drop'
                inline = m==3 and change!='keep'
                check(len(reg)==int(delivery) and (publish is not None)==(delivery or inline))
                if inline:
                    check(change_at<=publish<=begin)
                if delivery:
                    (packet,arrival,received), = reg
                    check(change_at<=publish<=arrival<=received)
                    check((publish>=use) if link=='late' else (publish<=begin))
                    if link.startswith('old'):
                        expected = list(key)
                        expected[LINKS.index(link)-3] -= 1
                        check(packet==(tuple(expected),truths[0]) and final is None)
                    else:
                        check(packet==(key,truths[1]))
                        if final is not None:
                            check(final==packet and received<=selected)
                        if link=='late':
                            check(final is None)
                if not m:
                    check(final is None)
                    continue
                if m==1 or (m==2 and change=='keep'):
                    check(final==first)
                elif m==3:
                    check(final==(key,truths[1]))
                elif not delivery:
                    check(final is None)
                if m==2 and change!='keep':
                    for tag in (link,link+'/'+str(point),change+'/'+link):
                        signals[tag].update(n=1,delivered=int(delivery),
                            arrived_in_time=int(delivery and arrival<use),
                            before_use=int(delivery and received<use),
                            by_selection=int(delivery and received<begin),
                            accepted=int(final is not None),
                            ignored_invalid=int(delivery and link.startswith('old')),
                            later=int(delivery and received>=use))
                fast = ready-origin<250_000_000
                hit = ready
                if inline:
                    hit = publish
                if m==2 and change!='keep':
                    hit = received if final is not None else selected
                local = hit<use and hit-origin<250_000_000
                strict = local and hit-origin<ref[6]-ref[0] and hit-change_at<ref[6]-ref[3]
                successes[m] = tuple(bool(strict and final and final[1][w]==truths[1][w])
                                     for w in (0,1))
                for tag in categories(case):
                    prefix = tag+'/'+METHODS[m]
                    measure(groups[prefix],truths[1],final[1] if final else None,strict,local)
                    if tag=='all':
                        for w in (0,1):
                            start = ready<times[w][0] and fast
                            strict_first = start and ready-origin<ref[2][w][0]-ref[0]
                            y = 'yes' if truths[0][w] else 'no'
                            bucket = groups['initial/'+METHODS[m]]
                            bucket['n_'+y] += 1
                            bucket['local_'+y] += int(start)
                            bucket['strict_'+y] += int(strict_first)
            for tag in ('all',link,link+'/'+str(point)):
                for a,b in ((1,2),(1,3),(2,3)):
                    bucket = pairs[tag+'/'+METHODS[a]+'-'+METHODS[b]]
                    for x,z in zip(successes[a],successes[b]):
                        bucket['both' if x and z else 'gain' if z else 'loss' if x else 'neither'] += 1
    check(set(orders.values())==set(permutations(range(4))))
    return dict(counts=dict(groups),facts=facts,signals=dict(signals),pairs=dict(pairs))


def verify():
    doc = json.loads((HERE/'results433b.json').read_bytes())
    seal = json.loads((HERE/'seal433b.json').read_bytes())
    check(doc['seal']==seal and seal['blocks']==6912 and seal['repeats']==24)
    facts = Counter()
    groups,signals = defaultdict(Counter),defaultdict(Counter)
    for case in product(range(4),range(2),('keep','swap','cancel'),(1,2),LINKS):
        bits,stored,change,point,link = case
        end = predicted(bits,change)
        current,future = target(bits,stored),target(end,stored)
        facts.update(sets=24,replays=192,written=24*int(not stored and end!=0),
                     changed_workers=24*sum(x!=y for x,y in zip(current,future)))
        if change!='keep':
            for key in (link,link+'/'+str(point),change+'/'+link):
                signals[key].update(n=24,delivered=24*int(link!='drop'),
                                    ignored_invalid=24*int(link.startswith('old')))
        for method in METHODS[1:]:
            first = groups['initial/'+method]
            for y in current:
                first['n_yes' if y else 'n_no'] += 24
            guess = current if method=='static' else future
            if method=='async' and change!='keep':
                guess = None
            for tag in categories(case):
                g = groups[tag+'/'+method]
                for w,y in enumerate(future):
                    label = 'yes' if y else 'no'
                    g['n_'+label] += 24
                    g['wrong_'+label] += 24*int(guess is not None and guess[w]!=y)
                    g['max_'+label] += 24*int(guess is not None or link=='ok')
                    g['min_'+label] += 24*int(guess is not None and guess[w]==y)
    check(doc['facts']==facts and set(doc['counts'])==set(groups))
    check(set(doc['signals'])==set(signals))
    for k,g in signals.items():
        v = doc['signals'][k]
        check(all(v[f]==n for f,n in g.items()))
        check(v['delivered']==v['before_use']+v['later'])
        check(v['by_selection']<=v['before_use']<=v['arrived_in_time']<=v['delivered']<=v['n'])
        if 'ok' in k:
            check(v['accepted']<=v['delivered'])
        else:
            check(v['accepted']==0)
        if 'late' in k:
            check(v['later']==v['n'])
    for k,g in groups.items():
        v = doc['counts'][k]
        for label in ('yes','no'):
            # Counter never creates a key for an absent class (e.g. cancellation).
            # Only tolerate a missing counter if the independent design has zero rows.
            def count(name):
                key = name+'_'+label
                return v[key] if g['n_'+label] else v.get(key,0)
            check(count('n')==g['n_'+label])
            check(0<=count('strict')<=count('local')<=count('n'))
            if not k.startswith('initial/'):
                check(count('wrong')==g['wrong_'+label])
                check(count('correct')+count('unknown')+count('wrong')==count('n'))
                check(g['min_'+label]<=count('correct')<=g['max_'+label])
                check(count('local')<=count('correct'))
        if k.startswith(('initial/','all/')):
            print(k,v)
    for link in LINKS:
        v = doc['counts']['changed/'+link+'/async']
        check(v['correct_yes']+v['correct_no']==2*doc['signals'][link]['accepted'])
    check(len(doc['pairs'])==57)
    for k,item in doc['pairs'].items():
        tag,methods = k.rsplit('/',1)
        for method,change in zip(methods.split('-'),('loss','gain')):
            row = doc['counts'][tag+'/'+method]
            check(sum(item.values())==row['n_yes']+row['n_no'])
            check(item.get('both',0)+item.get(change,0)==row['strict_yes']+row['strict_no'])
    print(facts)


if __name__=='__main__':
    verify()
