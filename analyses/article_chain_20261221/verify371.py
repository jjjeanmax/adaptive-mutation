"""Aggregate consistency and paired necessary conditions. No local archives."""
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(suffix,rev):
    result = json.loads((HERE/f'results371{suffix}.json').read_bytes())
    seal = json.loads((HERE/f'seal371{suffix}.json').read_bytes())
    require(result['seal']==seal and seal['program']==rev)
    return result


def same(total,parts):
    for arm,values in total.items():
        check = Counter()
        for part in parts:
            require(set(part)==set(total) and set(part[arm])==set(values))
            check.update(part[arm])
        require(dict(check)==values)


def audit(results,partial=False):
    for d in results.values():
        for v in d.values():
            require(all(type(i) is int and i>=0 for i in v.values()))
            require(0<=v['strict']<=v['own']<=v['exact']<=v['n'])
            if partial:
                require(v['exact']+v['uncertain']+v['excluded']==v['n'])
            else:
                require(v['exact']+v['wrong']+v['multiple']+v['absent']==v['n'])
                require(v['wrong']<=v['excluded']<=v['wrong']+v['multiple'])


def paired_bound(n):
    # At most one phase can gain an exact answer in any still-identical pair.
    # Such an answer always excludes the other member, even if it is late.
    minimum = (4*n+4)//5
    maximum = n//20
    # Compare independently by a finite enumeration in the relaxed model.
    # If m pairs distinguish, both sides can be right on those m pairs.
    possible = []
    for m in range(n+1):
        need = max(minimum-m,0)
        if need<=maximum and need*2<=n-m:
            possible.append(m)
    require(min(possible)==minimum-maximum)
    return minimum,maximum,min(possible)


def verify():
    a = load('','9bf47057c4fc53f736f60aef67774b678de359c9')
    b = a['by']
    require(a['seal']['blocks']==2304 and a['matched']==a['ceiling']==1152)
    require(a['classes']==372)
    audit(b | {'all':a['all']})
    for groups in [('q0','q3'),('full','lost401','resumed'),('0ms','1ms'),
                   ('stable','switched'),('aligned','crossed'),
                   ('stable/aligned','stable/crossed','switched/aligned','switched/crossed')]:
        same(a['all'],[b[g] for g in groups])
    for q in (0,3):
        same(b[f'q{q}'],[b[f'{v}/q{q}'] for v in ('full','lost401','resumed')])
        for v in ('full','lost401','resumed'):
            same(b[f'{v}/q{q}'],[b[f'{v}/{p}ms/q{q}'] for p in (0,1)])
            for p in (0,1):
                group = f'{v}/{p}ms/q'
                for arm,stats in b[group+str(q)].items():
                    other = b[group+str(3-q)][arm]
                    require(stats['n']==192 and stats['exact']<=other['excluded'])
    require(b['full/q0']['guard370']['excluded']==b['full/q3']['guard370']['exact']==384)
    require(b['switched']['previous']['excluded']==b['stable']['previous']['exact']==1152)
    require(paired_bound(192)==(154,9,145) and paired_bound(1152)==(922,57,865))
    partial = load('b','93fd03432f24aa406b5311e74f7158d03ba93894')
    require(partial['seal']['blocks']==768)
    t = partial['by']
    audit(t,True)
    for label in ('applied/','next/'):
        for parts in [('stable','changed'),('local_first=0','local_first=1'),('0','512','8192')]:
            same(t[label+'all'],[t[label+k] for k in parts])
        for k in ('0','512','8192'):
            for parts in [('stable','changed'),('q0','q3')]:
                same(t[label+k],[t[label+k+'/'+x] for x in parts])
        for arm in ('local','queue','loss','both','stale'):
            d = t[label+'all'][arm]
            require(d['n']==768 and d['uncertain']=={'both':768,'stale':768,'loss':192}.get(arm,0))
    require(t['applied/all']['local']['exact']==768 and t['next/changed']['local']['excluded']==384)
    require(t['applied/all']['local']['strict']==509 and t['next/all']['local']['strict']==254)
    print('OK 371: 1152 matched pairs, 6 x 192, >=145 distinctions per cell.')
    print('OK 371B: 768 paired cases, 509 timely identifications, 254 timely forecasts.')


if __name__=='__main__':
    verify()
