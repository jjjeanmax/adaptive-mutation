"""434. Paired within-record replay after the timing seal. No phase labels."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from sink434 import setup, apply

FIELDS = ('n','correct','excluded','uncertain','local','before_read','before_use',
          'deadline','strict','strict_use','all','hidden_role_pair','earlier')
LIMIT = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('invalid comparison')


def quantile(values):
    data = sorted(values)
    return [data[(len(data)*p-1)//100] for p in (50,95,100)]


def replay(db,p,value):
    base = apply(db,p,(value,value))
    check(base[:2]==((value,value),p[0]))
    truth = []
    for i,values in enumerate(((value+1,value),(value,value+1))):
        changed = apply(db,p,values)
        check(changed[:2]==(values,p[0]))
        truth.append(int(base[1]) if base[2]!=changed[2] else 0)
    return base,tuple(truth)


def score(rows,arms,links,design,smoke):
    db = setup()
    group = defaultdict(lambda:[0]*len(FIELDS))
    latency = defaultdict(list)
    distinct = Counter()
    cohorts = Counter()
    same = defaultdict(dict)
    for block,case,value,m,key,prev,program,first,order,runs in rows:
        old,new,src,flip,swap,replace,link = case
        cohorts[block,case] += 1
        check(sorted(order)==sorted(arms) and list(runs)==order)
        before,past = replay(db,prev,value)
        actual,truth = replay(db,program,value)
        check(before==first and apply(db,program,(value,value),rollback=True) is None)
        check(truth==tuple(new if bool(src&(1<<i))!=bool(flip) else 0 for i in range(2)))
        check(past==tuple(old if src&(1<<i) else 0 for i in range(2)))
        check(actual[2][0]==value*sum(bool(x) for x in truth))
        if truth.count(0)==1:
            same[block,old,new,flip,swap,replace,link][truth]=actual
        distinct[link,truth.count(0)] += 1
        cs,cb,cr,cp,cm,cu,ce,cw = runs['control']
        check(cp is None)
        for arm in arms:
            start,t0,ready,pred,messages,use,end,written = runs[arm]
            check(start<=t0<=ready<=use<=end and actual==written)
            for i,(job,port,raw,arrival,read,done) in enumerate(messages):
                check(job==key and port==i and raw==value and ready<=arrival<=read<=done<=use)
                if arm=='control':
                    continue
                masks,local,stamp = pred
                check(ready<=local<=stamp and len(masks)==2)
                check(all(type(x) is int and 1<=x<=63 for x in masks))
                if arm=='history':
                    check(masks[0]==masks[1])
                target = 1<<truth[i]
                match = masks[i]==target
                excluded = (masks[i]&target)==0
                ref = cm[i][4]
                on_time = stamp-t0<=LIMIT
                early = stamp<read and stamp-t0<ref-cb and stamp-start<ref-cs
                prior_use = stamp<use and stamp-t0<cu-cb and stamp-start<cu-cs
                accepted = on_time and early and prior_use
                # Both authorization states give the very same receiver input.
                # If use is material, labels for "outside remit" differ.
                good_pair = (not truth[i]) and masks[i]==1
                values = (1,match,excluded,not match and not excluded,local<read,
                          stamp<read,stamp<use,on_time,match and accepted,
                          match and on_time and prior_use,masks[i]==63,good_pair,accepted)
                for tag in ('all','e'+str(truth[i]),'move'+str(int(past[i]!=truth[i])),
                            'worker'+str(swap),'new'+str(replace),
                            'one' if truth.count(0)==1 else 'other',
                            'work'+str(replace)+'change'+str(int(past[i]!=truth[i]))):
                    total = group[link,arm,tag]
                    for j,v in enumerate(values):
                        total[j] += v
                latency[link,arm,'ready'].append(stamp-t0)
                latency[link,arm,'margin'].append(min(read-stamp,ref-cb-(stamp-t0),ref-cs-(stamp-start)))
                latency[link,arm,'shift'].append((read-t0)-(ref-cb))
                if arm in ('linear','probe','structural','bound') and link=='full':
                    check(masks==runs['linear'][3][0] or arm=='structural')
    db.close()
    if not smoke:
        check(len(cohorts)==len(design)*len(arms))
        check(all(cohorts[b,c]==1 for b,c in product(range(len(arms)),design)))
        check(4*len(same)==len(rows))
        for pair in same.values():
            check(len(pair)==2 and len(set(pair.values()))==1)
    result = dict(fields=FIELDS,groups={'/'.join(k):v for k,v in group.items()},
                  equal_result_pairs=len(same),
                  quantiles_ns={'/'.join(k):quantile(v) for k,v in latency.items()},
                  effects={'%s/%d'%k:v for k,v in distinct.items()})
    return result


def verify(doc):
    from capture434 import ARMS, LINKS, DESIGN
    groups = doc['groups']
    n = len(ARMS)*len(DESIGN)
    check(doc['seal']['blocks']==n and doc['equal_result_pairs']==n//4)
    check(doc['fields']==list(FIELDS))
    for link,arm in product(LINKS,ARMS[1:]):
        prefix = link+'/'+arm+'/'
        total = groups[prefix+'all']
        check(total[0]==2*n//len(LINKS))
        for tags in [('e'+str(i) for i in range(6)), ('move0','move1'), ('one','other'),
                     ('new0','new1'), ('worker0','worker1'),
                     ('work%dchange%d'%(i,j) for i,j in product(range(2),repeat=2))]:
            check(total==list(map(sum,zip(*(groups[prefix+t] for t in tags)))))
        for key,row in groups.items():
            if not key.startswith(prefix):
                continue
            count,ok,ex,unc,local,read,use,deadline,strict,strict_use,all_,pair,early = row
            check(ok+ex+unc==count and all(0<=x<=count for x in row))
            check(strict<=strict_use<=min(ok,use,deadline))
            check(strict<=early<=min(read,deadline) and read<=local and read<=use and all_<=unc)
            if key.endswith('/one'):
                check(pair<=count//2)
            if key.endswith(tuple('/e'+str(i) for i in range(1,6))):
                check(pair==0)
            if arm=='bound' or arm in ('linear','probe','side') and link=='full':
                check(ok==count)
            if arm in ('linear','probe','side') and link=='old':
                check(all_==count)
            if arm in ('linear','probe','side') and link=='loss':
                check(unc==count and all_==0)
        print(link,arm,total[:4],total[8:10])


if __name__=='__main__':
    check(sys.argv[1:]==['--verify'])
    doc = json.loads((HERE/'results434.json').read_bytes())
    check(doc['seal']==json.loads((HERE/'seal434.json').read_bytes()))
    verify(doc)
